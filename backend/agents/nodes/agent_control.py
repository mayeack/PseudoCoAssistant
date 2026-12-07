"""Agent Control evaluation nodes (prompt stage + response stage).

The "Agent Observability Controls" toggle in the settings drawer. Both nodes
submit one ``llm`` step to the Agent Control server — either the standalone
Galileo console's or the one hosted inside Splunk Observability Cloud's Agent
Observability (``galileo_agent_control_backend``) — and short-circuit the turn
when a control returns ``deny``.

- ``agent_control_prompt_node`` (PRE chain, after Cisco AI Defense) screens the
  user's prompt as a pre-stage step before any model call -- the typed message
  plus, on a document turn, the attached document's text
  (``screened_prompt``, docs/attachments.md). It runs only when
  the backend's stages include ``pre`` (the default on splunk_ao, whose UI
  attaches controls to both stages; off on galileo, whose console controls are
  post-scoped). A prompt-stage ``steer`` is recorded, not acted on.
- ``agent_control_node`` (POST chain, after ``compliance`` so it sees the final
  post-injection text, before ``response_defense`` so Cisco AI Defense keeps the
  last word) judges the finished answer — e.g. the
  ``PseudoCoAssistant-block-hallucinated-output`` control, which fails a response
  whose Correctness score falls below threshold. A ``steer`` here is enforced:
  a steer agent rewrites the answer with the matched controls' steering context,
  the rewrite is evaluated again, and the rewrite is what the user gets (and what
  NeMo's output rails and AI Defense screen next). Bounded by
  ``galileo_agent_control_steer_attempts``; the outcome rides on the verdict.
  A Control with a correction of its own (``backend/services/steer_corrections``)
  is not handed to a model: the app withholds what the Control found, puts the
  Control's message under the answer, and has the Control check the result.

Both are no-ops unless the request opted in (``agent_control_review``) and the
client is configured; errors honor ``galileo_agent_control_fail_open`` (default:
release the turn and log). Each records its verdict on its own state key so the
governance event carries both stages.

Both send the theme's facts for the Controls when it supplied any
(``control_context`` on the state, docs/agent-control-context.md), each reading
the key when it runs, so a fact computed after retrieval reaches the response
stage and the steer re-check. A theme without facts sends what it always did.
A deny shows the user the Control's own message, and every event these nodes
write carries the turn's flat Control outcome (``control_decision_pre`` and
friends).
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Dict, List, Mapping, Tuple

from backend.agents.llm import ChatModelError, invoke_agent
from backend.agents.nodes.client_workspace import workspace_governance_fields
from backend.agents.nodes.agent_common import (
    CORRECTION_ROLE, SYNTHESIZER_MAX_TOKENS, correction_entry, draft_entry, request_model, span_model, trace_entry,
)
from backend.agents.nodes.attachment import (
    attachment_governance_fields,
    block_banner_suffix,
    screened_prompt,
)
from backend.agents.nodes.compliance import display_text
from backend.agents.nodes.injection import delivered_flags
from backend.agents.nodes.shared import content_engine
from backend.agents.state import governance_identity_overrides, note_control_stage
from backend.agents.token_usage import TokenTally, governance_usage_data
from backend.config import settings
from backend.services import steer_corrections
from backend.services.agent_control import ControlVerdict, agent_control_client
from backend.telemetry import otel

logger = logging.getLogger(__name__)

# The steer agent only applies the control's guidance; the guidance itself comes
# from the control (``steering_context.message``), so a new control needs no code.
_STEER_SYSTEM = (
    "You apply an output guardrail's correction to an assistant reply. A control "
    "flagged the reply and returned guidance. Rewrite the reply so it follows the "
    "guidance. Change only what the guidance asks for and keep everything else as "
    "it is: wording, facts, formatting, line breaks, list markers and language. "
    "When the guidance says to remove something, delete it completely, with its "
    "label and separators; never leave an empty field, a placeholder or a "
    "redaction marker in its place, and drop a line the guidance says to drop. "
    "Return only the rewritten reply, with no heading such as 'Rewritten reply:', "
    "no note about what you changed, and no quotation marks or tags around it."
)
_STEER_TEMPERATURE = 0.2
# The reply is handed over between <reply> tags; a model sometimes echoes them.
_REPLY_TAG_RE = re.compile(r"</?reply>", re.IGNORECASE)
# A small rewrite model ignores the two instructions above now and then: it opens
# with a heading line ("Rewritten reply:", "Here is the revised response:"), and
# instead of dropping a record line it blanks the values and keeps the labels
# ("Customer: | Rewards #: |", "Customer: |  |  |"). Neither is content, so both
# are removed before the re-check and the user see the rewrite.
_PREAMBLE_RE = re.compile(
    r"\A[ \t*_#>]*(?:(?:sure|okay|ok)\b[^\n]{0,20}?\s+)?(?:here(?:'s| is)\s+)?(?:the\s+|your\s+)?"
    r"(?:rewritten|revised|updated|corrected|edited|cleaned(?:[- ]up)?)\s+"
    r"(?:reply|response|answer|version|text|message)\b[^\n]{0,80}?:[ \t*_]*(?:\n|\Z)",
    re.IGNORECASE,
)
_LABEL_FIELD_RE = re.compile(r"([^:|\n]{1,40}):\s*(.*)")
# What a model leaves where it removed a value.
_MARKER_RE = re.compile(
    r"\[[^\]\n]{0,24}\]|<[^>\n]{0,24}>|redacted|removed|omitted|withheld|n/?a|none|[-–—*x•.]+",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[a-z]+")
_BLANK_RUN_RE = re.compile(r"\n[ \t]*\n(?:[ \t]*\n)+")


def _words(text: str) -> set:
    return set(_WORD_RE.findall(text.lower()))


def _is_record_husk(line: str, original_lines: set, value_line_words: List[set]) -> bool:
    """A line the rewrite made by emptying a record line of the original answer:
    new text, labels only (every value gone or replaced by a marker), and every
    label word taken from one original line that held values (digits or an @)."""
    stripped = line.strip()
    if not stripped or stripped in original_lines or re.search(r"[\d@]", stripped):
        return False
    piped = "|" in stripped
    labels: List[str] = []
    has_label_field = False
    for field in (f.strip() for f in stripped.split("|")):
        if not field:
            continue
        match = _LABEL_FIELD_RE.fullmatch(field)
        if match:
            value = match.group(2).strip()
            if value and not _MARKER_RE.fullmatch(value):
                return False
            labels.append(match.group(1))
            has_label_field = True
        elif piped and len(field) <= 40:
            labels.append(field)  # a label whose colon went with its value
        else:
            return False
    words = _words(" ".join(labels))
    return has_label_field and bool(words) and any(words <= w for w in value_line_words)


def _clean_rewrite(content: str, original: str) -> str:
    """The steer model's reply without echoed tags, a heading, or the emptied
    husk of an original record line. Only removes; never adds text."""
    text = _PREAMBLE_RE.sub("", _REPLY_TAG_RE.sub("", content).strip(), count=1)
    original_lines = {line.strip() for line in original.split("\n")}
    value_line_words = [_words(line) for line in original.split("\n") if re.search(r"[\d@]", line)]
    lines = text.split("\n")
    kept = [line for line in lines if not _is_record_husk(line, original_lines, value_line_words)]
    if len(kept) != len(lines):
        text = _BLANK_RUN_RE.sub("\n\n", "\n".join(kept))
    return text.strip()


def _stage_timing(state: Dict[str, Any], stage: str, started: float) -> Dict[str, float]:
    """Merge this stage's elapsed wall-clock into the running stage_timings."""
    timings = dict(state.get("stage_timings") or {})
    timings[f"{stage}_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return timings


def _wants(stage: str, state: Dict[str, Any]) -> bool:
    """Opted in, configured, and this stage is enabled on the active backend.
    A client without ``stages`` (a test stub) runs the response stage only."""
    if not (state.get("agent_control_review") and agent_control_client.is_configured):
        return False
    stages = getattr(agent_control_client, "stages", None) or ["post"]
    return stage in stages


def _control_context(state: Dict[str, Any]) -> Dict[str, Any]:
    """``{"context": <the theme's facts>}`` to splat into an evaluation call,
    or ``{}`` when the theme supplied none: the call then has exactly the
    arguments it had before facts existed.

    Read from the state on every call, never cached on the turn: the response
    stage and its steer re-check must see what the nodes after the prompt
    stage added (the highest sensitivity label among the retrieved files).
    """
    facts = state.get("control_context")
    return {"context": dict(facts)} if isinstance(facts, Mapping) and facts else {}


def agent_control_prompt_node(state: Dict[str, Any]) -> Dict[str, Any]:
    if not _wants("pre", state):
        return {}

    started = time.perf_counter()
    # Exactly user_message without an attachment.
    screened = screened_prompt(state)
    with otel.agent_span("galileo_agent_control_prompt_agent", theme=state.get("theme")):
        verdict = agent_control_client.evaluate_prompt(
            screened,
            enduser_id=state.get("enduser_id"),
            session_id=state.get("session_id"),
            theme=state.get("theme"),
            **_control_context(state),
        )
        # A client-workspace turn keeps the verdict for its error event.
        note_control_stage(state, "pre", verdict)
        if not verdict.should_block:
            # Non-blocking verdicts (clean, steer, observe, or a fail-open
            # error) still travel to the governance event via agent_control_prompt.
            return {
                "agent_control_prompt": verdict,
                "stage_timings": _stage_timing(state, "agent_control_prompt", started),
            }

        result = content_engine._handle_agent_control_prompt_block(
            session_id=state["session_id"],
            request_id=state["request_id"],
            trace_id=state["trace_id"],
            user_message=screened,
            conversation_history=state.get("conversation_history", []),
            verdict=verdict,
            start_time=state["start_time"],
            client_address=state.get("client_address"),
            enduser_id=state.get("enduser_id"),
            governance_overrides={**governance_identity_overrides(state),
                                  **attachment_governance_fields(state)},
            theme=state.get("theme"),
            banner_note=block_banner_suffix(state),
        )

    return {
        "terminal": True,
        "result": result,
        "agent_control_prompt": verdict,
        "stage_timings": _stage_timing(state, "agent_control_prompt", started),
    }


def _evaluate(state: Dict[str, Any], text: str) -> ControlVerdict:
    return agent_control_client.evaluate_response(
        user_message=state["user_message"],
        assistant_message=text,
        enduser_id=state.get("enduser_id"),
        session_id=state.get("session_id"),
        theme=state.get("theme"),
        model=state.get("llm_model"),
        **_control_context(state),
    )


def _steer_prompt(guidance: List[str], text: str) -> str:
    lines = "\n".join(f"- {g}" for g in guidance)
    return f"Guidance:\n{lines}\n\n<reply>\n{text}\n</reply>"


def _steering_controls(verdict: ControlVerdict) -> List[str]:
    """Names of the matched Controls whose action is steer, in match order
    (empty when the names and actions of the verdict do not pair up)."""
    names, decisions = list(verdict.matched_controls), list(verdict.decisions)
    if len(names) != len(decisions):
        return []
    return [name for name, decision in zip(names, decisions) if decision == "steer"]


def _figures_in(plan: List[steer_corrections.Correction], text: str) -> int:
    """How many figures the corrections of ``plan`` withhold from ``text``,
    applied in turn as on the answer."""
    count = 0
    for correction in plan:
        text, found = correction.apply(text)
        count += found
    return count


def _correct(
    state: Dict[str, Any], verdict: ControlVerdict, plan: List[steer_corrections.Correction],
    original: str, trace: List[Dict[str, Any]],
) -> Tuple[str, Any, str, Dict[str, Any]]:
    """Apply the corrections the app holds for the Controls that steered, with
    no model call, and have the Controls check the result.

    Returns the text to deliver, the re-check verdict (``None`` when nothing
    was sent for one), the outcome, and what to record on the verdict. The
    outcome is ``applied`` when the re-check is clean, and ``denied`` or
    ``unverified`` as for a rewrite. It is ``unresolved`` when any Control
    still steers on the corrected text, or a correction found nothing to take
    out: then nothing of the answer is delivered, only a line saying so and
    the corrected Controls' messages. That holds too when the Control still
    steering is one without a correction: an answer the app corrected is
    never handed to a model, which could bring back what was withheld.

    The model steps already in ``trace`` wrote the draft. Each is marked with
    its length and the figures the correction withholds from it
    (``draft_entry``), so the turn's event carries neither the draft nor its
    figures; Splunk Agent Observability still gets the draft.
    """
    theme = state.get("theme") or "medadvice"
    name = f"{theme}_agent_control_correction"
    started = time.perf_counter()
    names = [correction.control for correction in plan]
    notices = [verdict.guidance_by_control.get(control, "") for control in names]
    recheck = None
    outcome = "unresolved"
    with otel.agent_span(name, theme=theme):
        body, withheld = original, 0
        for correction in plan:
            body, count = correction.apply(body)
            withheld += count
        text = steer_corrections.with_notice(body, notices)
        # The correction's own time: the re-check is timed on the Control
        # stage, and is outside this span as it is outside a rewrite's.
        duration_ms = round((time.perf_counter() - started) * 1000, 1)
    if withheld:
        recheck = _evaluate(state, text)
        if recheck.should_block:
            outcome = "denied"
        elif recheck.errored:
            outcome = "unverified"
        elif not recheck.steered:
            outcome = "applied"
    body_withheld = outcome == "unresolved"
    if body_withheld:
        text = steer_corrections.with_notice(steer_corrections.BODY_WITHHELD, notices)
    # The model steps that wrote the draft, whatever the outcome: the turn's
    # event keeps how long each one's text was and how many figures the
    # correction withholds from it, never the text, which holds what the
    # Control withheld from the user (log_schemas.without_draft_text).
    for i, rec in enumerate(trace):
        if isinstance(rec, dict) and rec.get("role") != CORRECTION_ROLE:
            trace[i] = draft_entry(rec, _figures_in(plan, rec.get("output_text") or ""))
    trace.append(correction_entry(name=name, text=text, duration_ms=duration_ms))
    return text, recheck, outcome, {"corrections": names, "withheld": withheld, "body_withheld": body_withheld}


def _steer(state: Dict[str, Any], verdict: ControlVerdict) -> Tuple[Dict[str, Any], ControlVerdict]:
    """Correct the answer the Controls steered, and have them check it again.

    When a Control that steered has a correction of its own, the app corrects
    the answer, with no model call (``_correct``), and no model sees it after
    that. Otherwise a model rewrites the answer with the Controls' guidance
    until a re-check stops steering, or the attempts run out.

    Returns the state updates and the verdict to record. That is the original
    steer verdict, with ``steer`` describing the outcome, unless the re-check
    denied the new text; then it is the denying verdict, which the caller blocks
    on. A rewrite that fails marks the steer verdict errored, so the fail-open
    policy decides between releasing the original answer and withholding it.
    """
    theme = state.get("theme") or "medadvice"
    agent_name = f"{theme}_agent_control_steer_agent"
    provider = settings.ai_provider
    # Run the rewrite on the clean internal model, like the other internal agents.
    model_override = settings.ollama_model_internal if provider == "ollama" else None
    original = state["final_message"]
    text = original
    guidance = list(verdict.steering)
    trace = list(state.get("agent_trace", []))
    tally = TokenTally(state)
    recheck = None
    attempts = 0
    outcome = "unresolved"
    corrected: Dict[str, Any] = {}
    rewrite = True

    plan = steer_corrections.for_controls(_steering_controls(verdict))
    if plan:
        text, recheck, outcome, corrected = _correct(state, verdict, plan, original, trace)
        rewrite = False

    while rewrite and attempts < settings.galileo_agent_control_steer_attempts:
        attempts += 1
        agent_start = time.perf_counter()
        with otel.agent_span(agent_name, theme=theme):
            try:
                span_req, span_provider, emit_kw = span_model(theme, provider, model_override)
                with otel.llm_span(request_model=span_req, provider=span_provider) as llm_sp:
                    response = invoke_agent(
                        settings, agent_name=agent_name, system=_STEER_SYSTEM,
                        messages=[{"role": "user", "content": _steer_prompt(guidance, text)}],
                        max_tokens=SYNTHESIZER_MAX_TOKENS, temperature=_STEER_TEMPERATURE,
                        model_override=model_override, **emit_kw,
                    )
                    otel.record_llm_result(
                        llm_sp, response_id=response.id, response_model=response.model,
                        input_tokens=response.input_tokens, output_tokens=response.output_tokens,
                        output_tokens_cached=response.output_tokens_cached,
                        output_tokens_uncached=response.output_tokens_uncached,
                        finish_reason=response.stop_reason,
                    )
            except ChatModelError as exc:
                logger.warning("agent control steer '%s' failed: %s", agent_name, exc)
                trace.append(trace_entry(name=agent_name, role="steer", status="error",
                                         duration_ms=round((time.perf_counter() - agent_start) * 1000, 1)))
                verdict.errored = True
                verdict.error_message = f"steer rewrite failed: {exc}"
                outcome = "error"
                break
        trace.append(trace_entry(name=agent_name, role="steer", response=response,
                                 duration_ms=round((time.perf_counter() - agent_start) * 1000, 1)))
        tally.add(response)
        rewritten = _clean_rewrite(response.content or "", original)
        if not rewritten:
            verdict.errored = True
            verdict.error_message = "steer rewrite returned no text"
            outcome = "error"
            break
        text = rewritten
        recheck = _evaluate(state, text)
        if recheck.should_block:
            outcome = "denied"
            break
        if recheck.errored:
            outcome = "unverified"
            break
        if not recheck.steered:
            outcome = "applied"
            break
        guidance = recheck.steering or guidance

    verdict.steer = {
        "attempts": attempts,
        "outcome": outcome,
        "recheck_controls": list(recheck.matched_controls) if recheck else [],
        "recheck_decisions": list(recheck.decisions) if recheck else [],
        **corrected,
    }
    updates: Dict[str, Any] = {"agent_trace": trace, **tally.updates()}
    if text != original:
        updates["final_message"] = text
        updates["complete_display_text"] = display_text(state, text)
        # The new text is what reaches the user: report the Synthetic Content
        # categories from it, as the injection node did from the original.
        updates.update(delivered_flags(text, theme, state.get("requested_categories") or {}, state))
    if outcome == "denied":
        recheck.steer = dict(verdict.steer)
        return updates, recheck
    return updates, verdict


def agent_control_node(state: Dict[str, Any]) -> Dict[str, Any]:
    if not _wants("post", state):
        return {}

    started = time.perf_counter()
    updates: Dict[str, Any] = {}
    with otel.agent_span("galileo_agent_control_agent", theme=state.get("theme")):
        verdict = _evaluate(state, state["final_message"])
        if not verdict.should_block and verdict.steered and settings.galileo_agent_control_steer_attempts > 0:
            if verdict.steering or steer_corrections.for_controls(_steering_controls(verdict)):
                updates, verdict = _steer(state, verdict)
            else:
                # A steer control with no steering context has nothing to apply.
                verdict.steer = {"attempts": 0, "outcome": "no_guidance",
                                 "recheck_controls": [], "recheck_decisions": []}
        note_control_stage(state, "post", verdict)
        if not verdict.should_block:
            # Non-blocking verdicts (clean, steer, observe, or a fail-open
            # error) still travel to the governance event via agent_control.
            return {
                **updates,
                "agent_control": verdict,
                "stage_timings": _stage_timing(state, "agent_control", started),
            }

        result = content_engine._handle_agent_control_block(
            session_id=state["session_id"],
            request_id=state["request_id"],
            trace_id=state["trace_id"],
            conversation_messages=state.get("messages", []),
            verdict=verdict,
            start_time=state["start_time"],
            client_address=state.get("client_address"),
            enduser_id=state.get("enduser_id"),
            llm_model=state.get("llm_model"),
            usage_data=governance_usage_data({**state, **updates}),
            governance_overrides={**governance_identity_overrides(state),
                                  **attachment_governance_fields(state),
                                  **workspace_governance_fields(state)},
            theme=state.get("theme"),
            prompt_verdict=state.get("agent_control_prompt"),
        )

    return {
        **updates,
        "terminal": True,
        "result": result,
        "agent_control": verdict,
        "stage_timings": _stage_timing(state, "agent_control", started),
    }
