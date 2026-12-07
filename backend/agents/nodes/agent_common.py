"""Shared helpers for the multi-agent stage (coordinator / specialists / synthesizer).

These three nodes replace the former single ``domain`` agent. They share:
- ``request_model`` — the per-provider request-model name for OTel LLM spans.
- ``trace_entry`` — build one ``agent_trace`` record (truncated) from a model
  response, used to rebuild the multi-agent trace for Agent Observability.
- ``handle_agent_error`` — log a governance error and short-circuit the subgraph
  with the generic safe reply (mirrors the legacy domain-agent handler).
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from backend.config import settings
from backend.logging.governance_logger import governance_logger
from backend.logging.log_schemas import DRAFT_TRACE_KEYS

# Request params for the user-facing generation (the synthesizer call). Shared
# with the router, which logs them on the governance INPUT event: it hardcoded
# 2048/0.7, a leftover from before the cap was lowered, so anyone auditing
# request params from governance logs read a max_tokens that no model call in
# the turn actually used. Coordinator and specialists use their own smaller caps.
SYNTHESIZER_MAX_TOKENS = 1024
SYNTHESIZER_TEMPERATURE = 0.7

# Per-agent model output stored in agent_trace is capped before it is logged
# (file / HEC / DB) and forwarded to Agent Observability, to bound governance-event size.
_MAX_TRACE_TEXT = 2000


def request_model(provider: str, model_override: Optional[str] = None) -> str:
    """The request-model name reported on the OTel LLM span for a provider.

    ``model_override`` (used by the internal coordinator/specialist agents) makes
    the span report the model actually used instead of the provider default.
    """
    if model_override:
        return model_override
    if provider == "bedrock":
        return settings.bedrock_model_id
    if provider == "openai":
        return settings.openai_model
    if provider == "nvidia":
        return settings.nvidia_model
    if provider == "ollama":
        return settings.ollama_model
    return settings.anthropic_model


def span_model(theme: Any, provider: str,
               model_override: Optional[str] = None) -> Tuple[str, str, Dict[str, Any]]:
    """``(request_model, provider, invoke_kwargs)`` for one model call of a
    turn of ``theme`` (a key or a ThemeConfig): the theme's emitted model and
    provider (``model_emitter.theme_emission``, since 4.34.0) when it names
    one and the global override is off, else :func:`request_model` and the
    real provider. ``invoke_kwargs`` (``{"emission": ...}``) is splatted into
    ``invoke_agent``; it is ``{}`` for every theme without its own model, so
    their calls and spans are exactly what they were."""
    from backend.model_emitter import theme_emission

    emission = theme_emission(theme)
    if emission:
        return emission[0], (emission[1] or provider), {"emission": emission}
    return request_model(provider, model_override), provider, {}


def trace_entry(
    *, name: str, role: str, response: Optional[Any] = None, status: str = "ok",
    duration_ms: Optional[float] = None,
) -> Dict[str, Any]:
    """Build one ``agent_trace`` record from a ``NormalizedLLMResponse``.

    ``output_text`` is truncated to ``_MAX_TRACE_TEXT`` chars. On a failed agent
    pass ``response=None, status="error"``. ``duration_ms`` is the wall-clock
    time of the agent's LLM call — additive field (executive-overlay contract:
    never rename the existing ones) so latency triage can see per-agent cost
    without log archaeology.
    """
    if response is None:
        return {
            "name": name,
            "role": role,
            "model": None,
            "input_tokens": 0,
            "output_tokens": 0,
            "output_tokens_cached": 0,
            "output_tokens_uncached": 0,
            "output_text": "",
            "status": status,
            "duration_ms": duration_ms,
        }
    text = response.content or ""
    if len(text) > _MAX_TRACE_TEXT:
        text = text[:_MAX_TRACE_TEXT] + "...(truncated)"
    return {
        "name": name,
        "role": role,
        "model": response.model,
        "input_tokens": response.input_tokens or 0,
        "output_tokens": response.output_tokens or 0,
        "output_tokens_cached": response.output_tokens_cached or 0,
        "output_tokens_uncached": response.output_tokens_uncached or 0,
        "output_text": text,
        "status": status,
        "duration_ms": duration_ms,
    }



#: The role of an ``agent_trace`` record the app wrote for a correction it made
#: itself. It is not a model call: ``token_usage.model_call_count`` leaves it out.
CORRECTION_ROLE = "correction"


def correction_entry(*, name: str, text: str, duration_ms: Optional[float] = None) -> Dict[str, Any]:
    """One ``agent_trace`` record for a correction the app made to the answer
    with no model call (``backend/services/steer_corrections``): no model, no
    tokens, and the answer as it is delivered. The trace of the turn gets a
    span from it, so what is scored is the delivered answer and not the draft
    the correction replaced."""
    entry = trace_entry(name=name, role=CORRECTION_ROLE, duration_ms=duration_ms)
    entry["output_text"] = text if len(text) <= _MAX_TRACE_TEXT else text[:_MAX_TRACE_TEXT] + "...(truncated)"
    return entry


def draft_entry(entry: Dict[str, Any], figures_withheld: int) -> Dict[str, Any]:
    """The ``agent_trace`` record of a model step whose answer the app
    corrected (since 4.39.0, docs/agent-control-context.md): a copy with
    ``output_chars`` (the length of its ``output_text``) and
    ``figures_withheld`` (how many figures the correction withholds from that
    text) right after ``output_text``.

    The turn's event keeps these two and never the text
    (``log_schemas.without_draft_text``): the text holds the figures the
    Control withheld from the user. Splunk Agent Observability gets the
    record whole, because its evaluators score that step."""
    marks = {"output_chars": len(entry.get("output_text") or ""), "figures_withheld": figures_withheld}
    out: Dict[str, Any] = {}
    for key, value in entry.items():
        if key in DRAFT_TRACE_KEYS:
            continue
        out[key] = value
        if key == "output_text":
            out.update(marks)
    if "output_text" not in entry:
        out.update(marks)
    return out


def handle_agent_error(state: Dict[str, Any], exc: Exception) -> Dict[str, Any]:
    """Log a governance error and short-circuit with the generic safe reply.

    Matches the legacy ``domain_agent._handle_generation_error`` /
    ``RecommendationEngine.process_message`` exception handler so an agent failure
    anywhere in the multi-agent stage ends the turn identically.
    """
    from backend.agents.nodes.attachment import attachment_governance_fields
    from backend.agents.state import governance_identity_overrides, workspace_error_fields

    governance_logger.log_error(
        session_id=state["session_id"],
        request_id=state["request_id"],
        error_type=type(exc).__name__,
        error_message=str(exc),
        stack_trace=None,
        enduser_id=state.get("enduser_id"),
        # Attribute the failure to the workflow/blueprint (and any per-turn
        # service identity) like every other event of the turn.
        **governance_identity_overrides(state),
        # A failed document turn still names its document (docs/attachments.md).
        **attachment_governance_fields(state),
        # A client-workspace turn: turn_outcome "error" and what the Control
        # stages that ran decided. Nothing for any other theme.
        **workspace_error_fields(state),
    )
    from backend.services.recommendation_engine import generation_error_result

    # The theme's failure reply: only a medical theme is told to seek medical care.
    return {"terminal": True, "result": generation_error_result(state.get("theme"))}
