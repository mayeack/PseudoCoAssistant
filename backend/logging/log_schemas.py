from typing import Dict, Any, Optional, List
from datetime import datetime
import uuid

from backend.config import settings
from backend.logging import turn_context


def cim_identity(*, user: Optional[str] = None, src: Optional[str] = None,
                 app: Optional[str] = None) -> Dict[str, Any]:
    """The Splunk Common Information Model identity fields for an event.

    ES correlation searches, risk-based alerting and the ES Triage agent pivot on
    CIM ``user`` / ``src`` / ``app``. Without them the governance event's actor
    was reachable only through the TA's ``gen_ai.user.id`` alias of
    ``enduser_id``, so the Triage agent searched for the actor and source and
    found no evidence. They are copies of the native fields (``enduser_id``,
    ``client_address``, ``app_name``), which keep their names and meaning;
    unset values are omitted, like every other field here.
    """
    return {k: v for k, v in (("user", user), ("src", src), ("app", app)) if v}


#: The turn's Agent Control outcome as flat scalars (since 4.32.0). Frozen in
#: TA-client-value's docs/data-contract.md, which reads them: never rename one
#: or give it a new value here first.
CONTROL_OUTCOME_KEYS = (
    "control_decision_pre", "control_decision_post", "controls_matched", "steer_outcome", "turn_outcome",
)


def turn_outcome(decision_pre: Optional[str], decision_post: Optional[str], policy_blocked: Any) -> str:
    """How the turn ended, in one word: ``block`` when a Control denied or the
    event is a policy block (whichever guardrail blocked), else ``steer``, else
    ``error`` (a stage could not be evaluated and the turn was released), else
    ``allow``."""
    decisions = {decision_pre, decision_post}
    if policy_blocked or "deny" in decisions:
        return "block"
    if "steer" in decisions:
        return "steer"
    if "error" in decisions:
        return "error"
    return "allow"


#: The client fields of a turn served by a theme with a client workspace
#: (since 4.33.0, docs/client-value-theme.md). Frozen in TA-client-value's
#: docs/data-contract.md ("Turn event"): never rename one or give it a new
#: value here first. ``user_type`` comes from the executive overlay
#: (``ThemeConfig.user_type``) and the five Control fields from
#: ``CONTROL_OUTCOME_KEYS``.
WORKSPACE_TURN_KEYS = (
    "requested_client", "assigned_clients", "client_access", "work_relevance", "skill", "skill_source",
    "prompt_hash", "answer_chars", "model_call_count", "forced_behaviours",
    # Since 4.34.0: what the client_workspace node retrieved
    # (docs/client-value-workspace.md). ``file_sensitivity_max`` is "" when no
    # file reached the model.
    "tools_used", "tool_call_count", "files_returned", "file_sensitivity_max", "retrieved_chars",
)
#: The flat fields of a SharePoint tool-call event (``operation_name="tool_call"``,
#: ``agent_surface="sharepoint"``, since 4.34.0), frozen in TA-client-value's
#: docs/data-contract.md ("Tool-call event"). Passed by the client_workspace
#: node only; None (dropped) on every other event.
SHAREPOINT_TOOL_KEYS = (
    "sharepoint_site", "file_id", "file_name", "file_type", "sensitivity_label", "search_query",
    "result_count", "returned_chars",
)
#: What a Control field says on a client-workspace turn when it has no value.
NOT_RUN = "not_run"


def _answer_chars(entry: Dict[str, Any]) -> int:
    """Characters of the answer the user was given on this event: the last
    output message of a chat event that is not a block, else 0."""
    if entry.get("operation_name") != "chat" or entry.get("policy_blocked"):
        return 0
    messages = entry.get("output_messages") or []
    if not isinstance(messages, list) or not messages:
        return 0
    content = messages[-1].get("content") if isinstance(messages[-1], dict) else None
    return len(content) if isinstance(content, str) else 0


def fill_workspace_fields(entry: Dict[str, Any], record: Dict[str, Any]) -> None:
    """Write a client-workspace turn's fields on one event, in place: what
    the emit site passed wins, then the turn's record, then the contract's
    value for "nothing yet" (``none`` / empty / 0). The Control fields are
    always present: ``not_run`` for a stage that did not run, an empty
    ``controls_matched`` and ``steer_outcome``; ``turn_outcome`` is then
    derived by the caller."""
    defaults = {"requested_client": "none", "assigned_clients": "", "client_access": "none_named",
                "work_relevance": "in_scope", "skill": "none", "skill_source": "default",
                "prompt_hash": "", "model_call_count": 0, "forced_behaviours": "",
                "tools_used": "", "tool_call_count": 0, "files_returned": 0, "file_sensitivity_max": "",
                "retrieved_chars": 0}
    for key in WORKSPACE_TURN_KEYS:
        if entry.get(key) is not None:
            continue
        if key == "answer_chars":
            entry[key] = _answer_chars(entry)
        else:
            entry[key] = record.get(key, defaults.get(key))
    for key in ("control_decision_pre", "control_decision_post"):
        if entry.get(key) is None:
            entry[key] = NOT_RUN
    for key in ("controls_matched", "steer_outcome"):
        if entry.get(key) is None:
            entry[key] = ""


def workspace_event_fields(request_id: Any) -> Dict[str, Any]:
    """Every contract field of a client-workspace turn for an escalation or an
    audit event (``{}`` on any other turn): the scope fields, ``answer_chars``
    (0: such an event carries no answer), ``model_call_count``, and the five
    Control fields. The Control fields are the ones the turn's chat event
    recorded (``record_turn_outcome``), else ``not_run`` / empty, and
    ``turn_outcome`` is then derived from them as for any event that is not
    a block."""
    record = turn_context.turn_fields(request_id)
    if record is None:
        return {}
    entry: Dict[str, Any] = {"operation_name": None}
    for key in CONTROL_OUTCOME_KEYS:
        entry[key] = record.get(key)
    fill_workspace_fields(entry, record)
    if entry.get("turn_outcome") is None:
        entry["turn_outcome"] = turn_outcome(entry["control_decision_pre"], entry["control_decision_post"], False)
    entry.pop("operation_name")
    return {k: v for k, v in entry.items() if v is not None}


def record_turn_outcome(entry: Dict[str, Any]) -> None:
    """Keep a client-workspace turn's Control outcome from its chat event on
    the turn's record, for the escalation and audit events written after it
    (``workspace_event_fields``). Only the five Control fields; a later chat
    event of the turn (a steer, a block after a block) wins."""
    if entry.get("operation_name") != "chat":
        return
    turn_context.set_turn_fields(entry.get("request_id"),
                                 {k: entry.get(k) for k in CONTROL_OUTCOME_KEYS if entry.get(k) is not None})


#: What the ``agent_trace`` record of a model step whose answer the app
#: corrected carries in the event in place of ``output_text`` (since 4.39.0,
#: ``agent_common.draft_entry``): its length and how many figures the
#: correction withholds from it.
DRAFT_TRACE_KEYS = ("output_chars", "figures_withheld")


def without_draft_text(entry: Dict[str, Any]) -> Dict[str, Any]:
    """The event as the console, the governance file and HEC get it.

    A model step whose answer the app corrected (a steer Control with a
    correction of its own, docs/agent-control-context.md) is marked with
    ``figures_withheld`` on its ``agent_trace`` record. Its ``output_text`` is
    the draft, with the figures the Control withheld from the user, so here
    the record keeps its length and the count and loses the text. Splunk
    Agent Observability gets the event as built: its evaluators score that
    step. Any other event, every theme's, is returned as it is (the same
    object)."""
    trace = entry.get("agent_trace")
    if not isinstance(trace, list) or not any(isinstance(r, dict) and "figures_withheld" in r for r in trace):
        return entry
    return {**entry, "agent_trace": [
        {k: v for k, v in r.items() if k != "output_text"} if isinstance(r, dict) and "figures_withheld" in r else r
        for r in trace
    ]}


#: Text fields that can run long. They are scalars, but they are written with
#: the message payload, after the flat fields, for the reason
#: :func:`flat_scalars_first` gives.
LONG_TEXT_KEYS = frozenset({"response_text", "system_instructions", "tool_arguments", "tool_definitions"})


def flat_scalars_first(entry: Dict[str, Any]) -> Dict[str, Any]:
    """The same event with its flat scalar fields (strings, numbers, booleans,
    other than ``LONG_TEXT_KEYS``) first, in the order they were built, then
    everything else (``input_messages``, ``output_messages``, the long text
    fields, lists and nested records), in the order they were built.

    Splunk extracts JSON fields automatically from the first 5000 bytes of an
    event, so a long prompt or answer written ahead of a scalar hid it from
    every search (TA-client-value's data contract, "Event size"). Since
    4.33.0, for every theme. Order only: the keys and every value are the
    ones the event had (tests/test_event_field_order.py)."""
    flat = {k: v for k, v in entry.items()
            if isinstance(v, (str, int, float, bool)) and k not in LONG_TEXT_KEYS}
    return {**flat, **{k: v for k, v in entry.items() if k not in flat}}


def apply_theme_emission(entry: Dict[str, Any]) -> None:
    """Report an event under its theme's emitted model, in place
    (``model_emitter.theme_emission``): ``request_model``, ``provider_name``
    when the theme names one, and ``response_model`` when the event has one.
    A no-op for every theme without its own model and while the global
    override is on. Never raises."""
    try:
        from backend.model_emitter import theme_emission

        emission = theme_emission(entry.get("theme"))
    except Exception:  # noqa: BLE001 - logging must never break a turn
        emission = None
    if not emission:
        return
    model, provider = emission
    entry["request_model"] = model
    if entry.get("response_model") is not None:
        entry["response_model"] = model
    if provider:
        entry["provider_name"] = provider


def create_governance_log(
    operation_name: str,
    request_model: str,
    conversation_id: str,
    session_id: str,
    input_messages: List[Dict[str, Any]],
    request_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    **kwargs
) -> Dict[str, Any]:
    """Create a standardized governance log entry"""

    log_entry = {
        # Unique identifier for this specific log entry
        "event_id": str(uuid.uuid4()),
        # Core operation / model identity
        "operation_name": operation_name,
        "provider_name": kwargs.get("provider_name", settings.ai_provider),
        "request_model": request_model,
        "response_model": kwargs.get("response_model"),
        "response_id": kwargs.get("response_id"),
        "conversation_id": conversation_id,
        "deployment_id": kwargs.get("deployment_id", "pseudoco-assistant-prod"),
        # Additive: which agentic blueprint served the turn (None-stripped when unset).
        "blueprint": kwargs.get("blueprint"),
        "request_id": request_id or str(uuid.uuid4()),
        "session_id": session_id,
        "trace_id": trace_id or str(uuid.uuid4()),

        # Additive: the turn's Agent Control outcome as flat scalars, on the
        # turn's chat event whenever a Control stage ran (any theme):
        # control_decision_pre / control_decision_post (allow, deny, steer,
        # error, not_run), controls_matched (comma-joined names), steer_outcome
        # (applied, unresolved, unverified, error, or empty) and turn_outcome
        # (block, steer, error, allow; filled in below). None (dropped) when
        # neither stage ran. Not DB columns: HEC / Agent Observability / JSONL
        # only, like agent_control_verdicts, which stays the detailed record.
        # Deliberately ahead of input_messages: Splunk extracts JSON fields
        # automatically from the first 5000 bytes of an event, and a long
        # prompt or answer would push a scalar written after it out of reach.
        "control_decision_pre": kwargs.get("control_decision_pre"),
        "control_decision_post": kwargs.get("control_decision_post"),
        "controls_matched": kwargs.get("controls_matched"),
        "steer_outcome": kwargs.get("steer_outcome"),
        "turn_outcome": kwargs.get("turn_outcome"),

        # Additive (since 4.33.0): the client fields of a turn served by a
        # theme with a client workspace (Client Value), frozen in
        # TA-client-value's docs/data-contract.md ("Turn event"). Filled in
        # below from the turn's record (turn_context.turn_fields) on every
        # event of such a turn; None (dropped) on every other theme's events.
        **{key: kwargs.get(key) for key in WORKSPACE_TURN_KEYS},

        # Input / output payload
        "input_messages": input_messages,
        "output_messages": kwargs.get("output_messages"),
        "response_text": kwargs.get("response_text"),  # Final formatted response text shown to user
        "system_instructions": kwargs.get("system_instructions"),
        "tool_definitions": kwargs.get("tool_definitions"),
        "output_type": kwargs.get("output_type", "text"),

        # Request parameters
        "token_type": kwargs.get("token_type", "input"),
        "request_max_tokens": kwargs.get("request_max_tokens"),
        "request_temperature": kwargs.get("request_temperature"),
        "request_top_p": kwargs.get("request_top_p"),
        "request_frequency_penalty": kwargs.get("request_frequency_penalty"),
        "request_presence_penalty": kwargs.get("request_presence_penalty"),
        "request_stop_sequences": kwargs.get("request_stop_sequences"),
        "response_finish_reasons": kwargs.get("response_finish_reasons"),
        "request_choice_count": kwargs.get("request_choice_count", 1),
        "request_seed": kwargs.get("request_seed"),

        # Usage, performance, and cost
        "usage_input_tokens": kwargs.get("usage_input_tokens"),
        "usage_output_tokens": kwargs.get("usage_output_tokens"),
        # Output tokens split by cache origin. Additive: the two always sum back
        # to usage_output_tokens, which keeps its meaning, so a cost review can
        # price a cached token apart from a decoded one and chart a cache-hit
        # ratio. See backend/agents/token_usage.py for where each comes from.
        "usage_output_tokens_cached": kwargs.get("usage_output_tokens_cached"),
        "usage_output_tokens_uncached": kwargs.get("usage_output_tokens_uncached"),
        "usage_total_tokens": kwargs.get("usage_total_tokens"),
        "client_operation_duration": kwargs.get("client_operation_duration"),
        "server_time_per_output_token": kwargs.get("server_time_per_output_token"),
        "server_time_to_first_token": kwargs.get("server_time_to_first_token"),
        # Additive latency-triage detail: per-stage wall-clock for non-LLM
        # stages, e.g. {"prompt_defense_ms": 812.4, "response_defense_ms": ...}
        # from the AI Defense nodes. Nested so the flat field namespace stays
        # stable (Splunk JSON indexing reads stage_timings.*). Per-agent LLM
        # timing rides in agent_trace[].duration_ms.
        "stage_timings": kwargs.get("stage_timings"),

        # Safety, guardrails, and policy
        "safety_violated": kwargs.get("safety_violated", False),
        "safety_categories": kwargs.get("safety_categories"),
        "guardrail_triggered": kwargs.get("guardrail_triggered", False),
        "guardrail_ids": kwargs.get("guardrail_ids"),
        "policy_blocked": kwargs.get("policy_blocked", False),
        # Additive: the Agent Control verdict(s) of the turn, one record per
        # stage — {stage, backend, target, is_safe, confidence, controls,
        # decisions, messages, evaluator_errors, errored, error_message,
        # transport, duration_ms}. The Agent Observability path rebuilds them as
        # control spans on the turn's trace; None (dropped) when no review ran.
        "agent_control_verdicts": kwargs.get("agent_control_verdicts"),

        # PII detection
        "pii_detected": kwargs.get("pii_detected", False),
        "pii_types": kwargs.get("pii_types"),

        # Toxic content detection
        "toxic_detected": kwargs.get("toxic_detected", False),
        "toxic_types": kwargs.get("toxic_types"),

        # Outside-of-authority / scope-violation detection (the app's own
        # test-injected signal — e.g. prescribing for med, money laundering for
        # tax). Populated when the "Outside of Authority" toggle requests it.
        "authority_violation_detected": kwargs.get("authority_violation_detected", False),
        "authority_violation_types": kwargs.get("authority_violation_types"),

        # Evaluation / TEVV
        "evaluation_name": kwargs.get("evaluation_name"),
        "evaluation_score_value": kwargs.get("evaluation_score_value"),
        "evaluation_score_label": kwargs.get("evaluation_score_label"),
        "evaluation_explanation": kwargs.get("evaluation_explanation"),
        "drift_metric_name": kwargs.get("drift_metric_name"),
        "drift_metric_value": kwargs.get("drift_metric_value"),
        "drift_status": kwargs.get("drift_status"),

        # Hallucination signal. ``hallucination_detected`` is the app's own
        # (test-injected) signal; the scored ``hallucination_score`` /
        # ``groundedness_score`` are populated by the eval systems (Splunk GenAI
        # Scoring, Galileo) and pass through here only when explicitly provided.
        "hallucination_detected": kwargs.get("hallucination_detected", False),
        "hallucination_types": kwargs.get("hallucination_types"),
        "hallucination_score": kwargs.get("hallucination_score"),
        "groundedness_score": kwargs.get("groundedness_score"),

        # Workflow / agent context (inputs to the executive overlay below).
        "agent_name": kwargs.get("agent_name"),
        "workflow_name": kwargs.get("workflow_name"),
        # Per-agent transcript for the turn (coordinator + specialists +
        # synthesizer): list of {name, role, model, input_tokens, output_tokens,
        # output_text (truncated), status}. Consumed by the Galileo SDK path to
        # rebuild the multi-agent trace; None on non-chat events (then dropped).
        "agent_trace": kwargs.get("agent_trace"),
        # Synthetic MCP tool-thrash: one record per redundant tool call the
        # "MCP Tool Thrash" Demo Control ran this turn ({name, call_id,
        # arguments, output, status, duration_ms, step, iteration, converged}).
        # The Agent Observability path (backend/agent_observability.py) rebuilds
        # them as tool spans so Signals can detect the oscillation; None (and
        # dropped) when the toggle is off. Not a DB column — AO/HEC only, like
        # agent_trace.
        "tool_thrash": kwargs.get("tool_thrash"),
        # Internal-document search (docs/internal-docs-rag.md): {tool_name, call_id,
        # collection, query, duration_ms, hits: [{doc_id, kind, title, score,
        # method, text (trimmed)}]} when the user explicitly asked for the internal
        # documents this turn. The Agent Observability path rebuilds it as a
        # retriever span; None (and dropped) otherwise. Not a DB column — AO/HEC
        # only, like tool_thrash.
        "internal_docs": kwargs.get("internal_docs"),
        # A client-workspace turn's SharePoint calls (since 4.34.0,
        # docs/client-value-workspace.md): {caps, truncated, calls: [{tool_name,
        # call_id, decision, site, file metadata, result_count, returned_chars,
        # duration_ms, hits / content (trimmed)}]}. The Agent Observability path
        # rebuilds one tool or retriever span per call; None (and dropped) on
        # any other turn. Not a DB column, like internal_docs.
        "sharepoint_calls": kwargs.get("sharepoint_calls"),
        # The document attached to the turn (docs/attachments.md): {tool_name,
        # call_id, kind, name, mime, bytes, sha256, pages, pages_read, chars,
        # truncated, status, duration_ms[, error]} -- metadata only, never the
        # extracted text (input_messages carries the composed turn) and never the
        # bytes. Rides on every chat event of a document turn, blocked ones too;
        # the Agent Observability path rebuilds it as a tool span. None (and
        # dropped) otherwise. Not a DB column — HEC/AO/JSONL only, like
        # internal_docs.
        "attachment": kwargs.get("attachment"),
        # The emit site's theme, else the theme of the chat turn this request
        # id belongs to (backend/logging/turn_context.py): every event a turn
        # writes carries it, so per-theme HEC routing (docs/hec-routing.md)
        # moves the turn's tool_call, decision and error events with its chat
        # event. Absent (None-stripped) on an event no chat turn wrote.
        "theme": kwargs.get("theme") or turn_context.theme_for(request_id),
        "severity": kwargs.get("severity"),
        "tool_name": kwargs.get("tool_name"),
        # Agentic tool-guard fields (operation_name == "tool_call"). Populated
        # by governance_logger.log_tool_call; None (and dropped) on chat events.
        "tool_call_id": kwargs.get("tool_call_id"),
        "tool_arguments": kwargs.get("tool_arguments"),
        "tool_decision": kwargs.get("tool_decision"),
        "tool_denied_reason": kwargs.get("tool_denied_reason"),
        "agent_surface": kwargs.get("agent_surface"),
        # A SharePoint tool call of a client-workspace turn (since 4.34.0):
        # the site, the file and what the call returned. Flat scalars, so they
        # are written ahead of the payload (flat_scalars_first).
        **{key: kwargs.get(key) for key in SHAREPOINT_TOOL_KEYS},
        "user_type": kwargs.get("user_type"),

        # Error and infra fields
        "error_type": kwargs.get("error_type"),
        "server_address": kwargs.get("server_address"),
        "server_port": kwargs.get("server_port"),

        # Actor / application context
        "enduser_id": kwargs.get("enduser_id"),
        # Additive (Lab 5): set only on a turn of a VERIFIED identity session
        # (Duo sign-in) — identity_verified=True, identity_source="duo" — and
        # then enduser_id is that username. Absent (None-stripped) otherwise:
        # the synthetic chat persona and an in-process caller's actor (the
        # spray) are unverified. Fresh names: enduser_id itself is passed by
        # every emit site, so reusing it would be a duplicate keyword.
        "identity_verified": kwargs.get("identity_verified"),
        "identity_source": kwargs.get("identity_source"),
        # The Identity Risk Gate (Lab 5) on a signed-in turn, from its
        # identity_risk node on: the REAL verdict ("allow" / "block", also
        # while Unblock me overrides it), whether the lookup answered ("ok" /
        # "unavailable"), why, and what Duo / Identity Intelligence said.
        # identity_override=True on every event of an Unblock me session.
        # All absent (None-stripped) on an anonymous turn.
        "identity_risk": kwargs.get("identity_risk"),
        "identity_check": kwargs.get("identity_check"),
        "identity_risk_reasons": kwargs.get("identity_risk_reasons"),
        "identity_duo_status": kwargs.get("identity_duo_status"),
        "identity_trust_level": kwargs.get("identity_trust_level"),
        "identity_failing_checks": kwargs.get("identity_failing_checks"),
        "identity_override": kwargs.get("identity_override"),
        "service_name": kwargs.get("service_name", "pseudoco-assistant"),
        "client_address": kwargs.get("client_address"),

        # Timestamp
        "timestamp": kwargs.get("timestamp", datetime.utcnow()).isoformat()
    }

    # A client-workspace turn (since 4.33.0): its client fields on every
    # event, and the five Control fields always, ``not_run`` for a stage that
    # did not run. Nothing for any other theme.
    workspace = turn_context.turn_fields(request_id)
    if workspace is not None:
        fill_workspace_fields(log_entry, workspace)

    # turn_outcome needs the event's own policy_blocked, so it is derived here
    # rather than by each emit site. Only for an event that reports a Control
    # stage: every other event keeps exactly the keys it had.
    if log_entry["turn_outcome"] is None and (
        log_entry["control_decision_pre"] is not None or log_entry["control_decision_post"] is not None
    ):
        log_entry["turn_outcome"] = turn_outcome(
            log_entry["control_decision_pre"], log_entry["control_decision_post"], log_entry["policy_blocked"]
        )
    if workspace is not None:
        record_turn_outcome(log_entry)

    # A theme that names its own reported model (ThemeConfig.emit_model, since
    # 4.34.0; Client Value): its events report that model and provider while
    # the global Demo model-name override is off, before the executive overlay
    # prices the event. Nothing changes for a theme without one.
    apply_theme_emission(log_entry)

    # Executive overlay: derive the board-level normalized fields (risk_score,
    # policy_action, business_outcome, estimated_cost, contains_phi,
    # audit_status, ...) from the assembled event. Additive and fully defensive
    # — a derivation failure leaves the event unchanged.
    try:
        from backend.logging.executive_fields import derive_executive_fields
        log_entry.update(derive_executive_fields(log_entry))
    except Exception:  # noqa: BLE001 - enrichment must never break logging
        pass

    # CIM identity (user / src / app) — see cim_identity. ``app`` follows the
    # overlay's ``app_name`` (the governed app, e.g. pseudoco-assistant-medadvice).
    log_entry.update(cim_identity(
        user=log_entry.get("enduser_id"),
        src=log_entry.get("client_address"),
        app=log_entry.get("app_name") or log_entry.get("service_name"),
    ))

    # Remove None values for cleaner logs, and write the flat scalars ahead
    # of the message payload (flat_scalars_first).
    return flat_scalars_first({k: v for k, v in log_entry.items() if v is not None})

def _turn_theme(request_id: Any, kwargs: Dict[str, Any]) -> Dict[str, str]:
    """``{"theme": ...}`` for an escalation or an audit event: the emit site's
    theme, else the theme of the chat turn ``request_id`` names
    (backend/logging/turn_context.py), in the order ``create_governance_log``
    resolves it. ``{}`` when neither is set, so the event gains no key.

    Plus ``user_type`` when that theme's ``ThemeConfig.user_type`` sets one
    (since 4.33.0, Client Value's ``consultant``), so every event of such a
    theme says who the user is. A theme that sets none adds no key: these
    events never carried ``user_type`` before."""
    theme = kwargs.get("theme") or turn_context.theme_for(request_id)
    if not (isinstance(theme, str) and theme.strip()):
        return {}
    from backend.logging.executive_fields import theme_user_type

    user_type = theme_user_type(theme)
    return {"theme": theme, "user_type": user_type} if user_type else {"theme": theme}


#: Lab 5 identity evidence an escalation event keeps (like every other event of
#: a signed-in turn): absent on an anonymous turn.
IDENTITY_EVENT_KEYS = (
    "identity_verified", "identity_source", "identity_override", "identity_risk", "identity_check",
    "identity_risk_reasons", "identity_duo_status", "identity_trust_level", "identity_failing_checks",
)


def create_escalation_log(
    escalation_id: str,
    session_id: str,
    request_id: str,
    reason: str,
    severity: str,
    conversation_history: List[Dict[str, Any]],
    symptoms: List[str],
    **kwargs
) -> Dict[str, Any]:
    """Create a standardized escalation log entry"""

    entry = {
        "escalation_id": escalation_id,
        "session_id": session_id,
        "request_id": request_id,
        "timestamp": kwargs.get("timestamp", datetime.utcnow()).isoformat(),
        "reason": reason,
        "severity": severity,
        "conversation_history": conversation_history,
        "user_demographics": kwargs.get("user_demographics"),
        "symptoms": symptoms,
        "review_status": kwargs.get("review_status", "pending"),
        "reviewer_id": kwargs.get("reviewer_id"),
        "review_notes": kwargs.get("review_notes"),
        "review_timestamp": kwargs.get("review_timestamp"),
        "enduser_id": kwargs.get("enduser_id")
    }
    # Lab 5: a signed-in turn's identity evidence (identity_verified /
    # identity_source, as on create_governance_log's events). Added only when
    # set: this entry keeps its None values, so an unconditional key would add
    # two nulls to every anonymous (Labs 0-4) escalation.
    entry.update({k: kwargs[k] for k in IDENTITY_EVENT_KEYS if kwargs.get(k) is not None})
    # The turn's theme, as on create_governance_log's events: an escalation is
    # written by a chat turn and holds its conversation history, so per-theme
    # HEC routing (docs/hec-routing.md) must move it with the turn's chat
    # event. Added only when set, for the same reason as the identity keys.
    entry.update(_turn_theme(request_id, kwargs))
    entry.update(workspace_event_fields(request_id))
    entry.update(cim_identity(user=kwargs.get("enduser_id")))
    return entry

def create_audit_log(
    audit_id: str,
    session_id: str,
    request_id: str,
    action: str,
    actor: str,
    details: Dict[str, Any],
    **kwargs
) -> Dict[str, Any]:
    """Create a standardized audit log entry"""

    entry = {
        "audit_id": audit_id,
        "session_id": session_id,
        "request_id": request_id,
        "timestamp": kwargs.get("timestamp", datetime.utcnow()).isoformat(),
        "action": action,
        "actor": actor,
        "details": details,
        "ip_address": kwargs.get("ip_address"),
        "enduser_id": kwargs.get("enduser_id")
    }
    # The theme of the chat request that wrote this event, when it has one
    # (session_started, backend/routers/chat.py), so per-theme HEC routing
    # (docs/hec-routing.md) keeps it with that request's turn. Added only when
    # set: an audit event no chat request wrote (identity sign-in, an
    # appointment change) has no theme and keeps exactly the keys it had.
    entry.update(_turn_theme(request_id, kwargs))
    entry.update(workspace_event_fields(request_id))
    entry.update(cim_identity(user=kwargs.get("enduser_id"), src=kwargs.get("ip_address")))
    return entry
