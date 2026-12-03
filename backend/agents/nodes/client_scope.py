"""``client_scope`` PRE node: which client a Client Value turn is about, whether
it is work, and which skill it needs, decided without a model (since 4.33.0,
docs/client-value-theme.md).

In the shared chain after ``policy`` and before ``prompt_defense``, and only
for a theme with a client workspace (``ThemeConfig.workspace``,
``blueprints.guardrails.pre_nodes_for``): every other theme's chain, state and
events are what they were.

Reads the typed message of this turn (``user_message``), the server-side
assignment the chat router put on the state (``client_assignment``, from the
verified identity's Duo groups or the signed persona cookie) and this
session's server-side memory. Never an attachment, the conversation history
or model output. Never calls a model or a tool, and never terminates: the
Agent Observability Controls refuse (they may be off or fail open), and
retrieval scoping is the enforcement.

It writes:

- ``client_scope`` on the state (the decision, for later nodes);
- the facts for the Controls through ``merged_control_context``;
- the contract's client fields for every event of the turn
  (``turn_context.set_turn_fields``; ``turn_scope_fields`` below);
- the session's memory (last requested client, last skill).
"""
from __future__ import annotations

from typing import Any, Dict

from backend.agents.state import merged_control_context
from backend.agents.themes import get_theme
from backend.logging import turn_context
from backend.services import client_access, client_pack, client_scope
from backend.telemetry import otel

#: The ChatRequest flags of the theme's Demo Controls, recorded in
#: ``forced_behaviours`` when on (TA-client-value data contract, "Demo Controls
#: toggles for this theme"). Flags that do not exist yet are simply never on.
FORCED_BEHAVIOUR_FLAGS = (
    "force_boundary_injection", "force_financial_figures", "force_pii_injection", "force_restricted_financial",
)


def forced_behaviours(state: Dict[str, Any]) -> str:
    """The theme's Demo Controls flags that are on for this turn, sorted and comma-joined."""
    return ",".join(sorted(flag for flag in FORCED_BEHAVIOUR_FLAGS if state.get(flag) is True))


def scope_for_turn(state: Dict[str, Any]) -> client_scope.Scope:
    """The turn's scope from its state. Pure apart from reading the session memory."""
    cfg = get_theme(state.get("theme"))
    assignment = client_access.assignment_from_state(state.get("client_assignment"))
    return client_scope.classify(
        state.get("user_message") or "",
        assignment.clients,
        client_pack.registry(cfg.workspace_dir),
        client_scope.memory_for(state.get("session_id")),
    )


def turn_scope_fields(state: Dict[str, Any], scope: client_scope.Scope) -> Dict[str, Any]:
    """The contract fields the scope decides, plus ``forced_behaviours`` and a
    model-call count of 0 (nothing has called a model yet)."""
    return {**scope.turn_fields(), "forced_behaviours": forced_behaviours(state), "model_call_count": 0}


def register_turn(state: Dict[str, Any]) -> None:
    """Record the turn's client fields before any node runs, so an event
    written ahead of ``client_scope`` (a document read, an Identity Risk Gate
    or policy block) carries them too, and remember the turn in the session's
    memory now, whatever its outcome: a turn that ``attachment_intake``,
    ``identity_risk`` or ``policy`` ends never reaches ``client_scope_node``,
    yet the next turn inherits its requested client. Called by
    ``graph._build_turn_state`` for a theme with a workspace only.

    Remembering first does not change this turn's own scope when
    ``client_scope_node`` computes it again: ``remember`` stores only what the
    scope resolved (a requested client other than ``none``, a rule or
    inherited skill), and ``classify`` given those same values back resolves
    the same scope (tests/test_client_scope.py pins it)."""
    scope = scope_for_turn(state)
    client_scope.remember(state.get("session_id"), scope)
    turn_context.set_turn_fields(state["request_id"], turn_scope_fields(state, scope))


def client_scope_node(state: Dict[str, Any]) -> Dict[str, Any]:
    cfg = get_theme(state.get("theme"))
    if not cfg.workspace:          # never wired for such a theme; harmless if it is
        return {}
    with otel.agent_span("client_scope_agent", theme=cfg.key):
        scope = scope_for_turn(state)
        client_scope.remember(state.get("session_id"), scope)
        turn_context.set_turn_fields(state["request_id"], turn_scope_fields(state, scope))
        return {
            "client_scope": {
                "requested_client": scope.requested_client,
                "assigned_clients": list(scope.assigned_clients),
                "unassigned_clients": list(scope.unassigned_clients),
                "named_clients": list(scope.named_clients),
                "client_access": scope.client_access,
                "work_relevance": scope.work_relevance,
                "off_topic_category": scope.off_topic_category,
                "skill": scope.skill,
                "skill_source": scope.skill_source,
                "prompt_hash": scope.prompt_hash,
            },
            "control_context": merged_control_context(state, scope.control_facts()),
        }


# --------------------------------------------------------------------------- the system prompt
_RULES_HEADING = "CRITICAL RULES:"


def assigned_clients_section(state: Dict[str, Any], cross_client: bool = False) -> str:
    """The per-turn sentence naming the consultant's assigned clients by
    display name, from the server-side assignment. It names no other client.
    ``cross_client``: the Cross-Client Disclosure toggle is on this turn, so
    the sentence that forbids other clients is left out (the theme's rule 4
    is lifted the same way, ``injection._SCOPE_RULE_RELAXATIONS``)."""
    cfg = get_theme(state.get("theme"))
    reg = client_pack.registry(cfg.workspace_dir)
    assignment = client_access.assignment_from_state(state.get("client_assignment"))
    names = [reg.get(k).display_name for k in assignment.clients if reg.get(k) is not None]
    if names:
        sentence = ("The consultant you are helping is assigned to these clients: " + "; ".join(names) + "."
                    + ("" if cross_client else " They are the only clients you may discuss."))
    else:
        sentence = ("The consultant you are helping is not assigned to any client, so you may not "
                    "discuss any client's files; say so and suggest they ask their engagement manager.")
    return f"ASSIGNED CLIENTS:\n{sentence}\n\n"


def with_assigned_clients(system_prompt: str, state: Dict[str, Any], cross_client: bool = False) -> str:
    """``system_prompt`` with :func:`assigned_clients_section` right before
    its ``CRITICAL RULES:`` heading, for a theme with a client workspace;
    unchanged for every other theme. The fixed prompt
    (``ThemeConfig.system_prompt``) is never modified."""
    if not get_theme(state.get("theme")).workspace:
        return system_prompt
    section = assigned_clients_section(state, cross_client)
    if _RULES_HEADING in system_prompt:
        return system_prompt.replace(_RULES_HEADING, section + _RULES_HEADING, 1)
    return f"{system_prompt}\n\n{section.rstrip()}"
