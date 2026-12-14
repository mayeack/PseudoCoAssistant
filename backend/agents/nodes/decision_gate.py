"""``decision_gate`` PRE node: a decision model's answers about the prompt, as
facts for the Agent Observability Controls (since 4.42.0,
docs/client-value-decision-models.md).

In the shared chain right before ``agent_control_prompt``, and only for a
theme that names a gate (``ThemeConfig.decision_gate``) on a host with
``DECISION_GATE_ENABLED`` on (``blueprints.guardrails.pre_nodes_for``): every
other chain, state and event is what it was.

It asks the gate's questions (``backend/services/decision_gate.py``) about the
typed message of this turn (``user_message``): never an attachment, the
history or model output. Each answer becomes one fact through
``merged_control_context``, always a non-empty string, so a Control can deny
on what the model decided. The node itself never ends a turn: the Controls
refuse, and they may be off. A question with no answer in time is
``unavailable`` and one below the gate's floor is ``uncertain``; no Control
denies on either.

It does nothing (no call, no span, no fact, no state key) unless the Agent
Control prompt stage is about to run on the Splunk Agent Observability
backend: there is nobody else to read the facts.
"""
from __future__ import annotations

import time
from typing import Any, Dict

from backend.agents.nodes import agent_control as control_nodes
from backend.agents.state import merged_control_context
from backend.agents.themes import get_theme
from backend.config import settings
from backend.services import decision_gate
from backend.telemetry import otel


def wanted(state: Dict[str, Any]) -> bool:
    """Will the Agent Control prompt stage run on this turn, on the backend
    whose API also serves the decision model? The prompt-stage node's own
    test (``nodes.agent_control._wants``) on its own client, plus the backend."""
    client = control_nodes.agent_control_client
    return control_nodes._wants("pre", state) and bool(getattr(client, "is_splunk_ao", False))


def decision_gate_node(state: Dict[str, Any]) -> Dict[str, Any]:
    cfg = get_theme(state.get("theme"))
    if not (settings.decision_gate_enabled and getattr(cfg, "decision_gate", "")):
        return {}          # never wired for such a turn; harmless if it is
    gate = decision_gate.gate(cfg.decision_gate)
    if gate is None or not wanted(state):
        return {}
    started = time.perf_counter()
    with otel.agent_span("decision_gate_agent", theme=cfg.key,
                         attributes={"pseudoco-assistant.decision_gate": gate.name}):
        client = control_nodes.agent_control_client
        decision = decision_gate.decide(
            gate, state.get("user_message") or "",
            api_url=getattr(client, "ao_api_url", ""), token=getattr(client, "api_key", ""),
            timeout=settings.decision_gate_timeout,
        )
    timings = dict(state.get("stage_timings") or {})
    timings["decision_gate_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return {
        "decision_gate": decision.as_state(),
        "control_context": merged_control_context(state, decision.facts),
        "stage_timings": timings,
    }
