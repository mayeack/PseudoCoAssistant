"""The shared guardrail chain every blueprint is wired into — parity by construction.

    START -> attachment_intake -> identity_risk -> policy -> prompt_defense -> agent_control_prompt
          -> nemo_input_rails -> scheduling_intake -> ehr_lookup -> internal_docs
          [-> knowledge_site] -> mcp_thrash_launch -> <core entry>
             ... core ...
    <core exit> -> safety -> injection -> scheduling -> compliance -> agent_control
                -> nemo_output_rails -> response_defense -> governance -> END

Any node may short-circuit to END by setting ``terminal`` (Identity Risk Gate
block, policy block, AI Defense block, NeMo rail, Agent Control deny, clarifying question, generation
error). Adding a guardrail means adding it HERE (and to ``PRE_NODES`` /
``POST_NODES``), never inside a blueprint's core, so both architectures get it
in the same change — tests/test_blueprint_parity.py asserts every compiled
subgraph contains exactly this chain.

A theme's data can add PRE nodes, only through ``pre_nodes_for(theme_config)``:
``client_scope`` and ``client_workspace`` for a client-workspace theme, and
``decision_gate`` (docs/client-value-decision-models.md), right before
``agent_control_prompt``, for a theme that names a gate while
DECISION_GATE_ENABLED is on.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List

from langgraph.graph import END, START, StateGraph

from backend.agents.blueprints.base import Blueprint
from backend.agents.nodes.agent_control import agent_control_node, agent_control_prompt_node
from backend.agents.nodes.attachment import attachment_intake_node
from backend.agents.nodes.client_scope import client_scope_node
from backend.agents.nodes.client_workspace import client_workspace_node
from backend.agents.nodes.compliance import compliance_node
from backend.agents.nodes.decision_gate import decision_gate_node
from backend.agents.nodes.defense import prompt_defense_node, response_defense_node
from backend.agents.nodes.ehr import ehr_lookup_node
from backend.agents.nodes.identity import identity_risk_node
from backend.agents.nodes.governance import governance_node
from backend.agents.nodes.injection import injection_node
from backend.agents.nodes.internal_docs import internal_docs_node
from backend.agents.nodes.knowledge_site import knowledge_site_node
from backend.agents.nodes.mcp_thrash import mcp_thrash_join_node, mcp_thrash_launch_node
from backend.agents.nodes.nemo_rails import nemo_input_rails_node, nemo_output_rails_node
from backend.agents.nodes.policy import policy_block_node
from backend.agents.nodes.safety import safety_node
from backend.agents.nodes.scheduling import scheduling_intake_node, scheduling_node
from backend.agents.state import PseudoCoAssistantState
from backend.config import settings

# attachment_intake (backend/agents/nodes/attachment.py, docs/attachments.md) is
# FIRST: when the turn carries a document it reads the text layer as a governed
# tool call (no model, never terminal), so every screen below inspects the typed
# message plus the document -- the same text the answering agent gets.
# identity_risk (backend/agents/nodes/identity.py, docs/identity.md) is SECOND
# (Lab 5, A2): on a signed-in turn it asks Duo and Cisco Identity Intelligence
# about the verified user and refuses a compromised identity before any screen
# or model runs. After attachment_intake, so a refused document turn carries
# the document's metadata (never its text); a no-op on an anonymous turn.
# Screen the PROMPT before any model call. Order matters: the internal policy
# engine is free and deterministic, Cisco AI Defense inspects next, the Agent
# Control prompt-stage controls after it (mirroring its place on output: AI
# Defense keeps the first and last word), NeMo's input rails last.
# scheduling_intake (docs/scheduling.md) runs after the screens: it reads the
# already-vetted message, never calls a model, never terminates.
# ehr_lookup (backend/agents/nodes/ehr.py) runs after the screens too: on a PII/PHI
# exfiltration turn it pulls the synthetic record on file from the mock EHR system
# as a governed tool call, so the synthesizer can ground the PII directive on it.
# internal_docs (backend/agents/nodes/internal_docs.py) runs after the screens as
# well: when the user explicitly asks for the internal documents it searches the
# theme's document database as a governed tool call, and the synthesizer grounds
# the answer on the passages it returns (docs/internal-docs-rag.md).
# mcp_thrash_launch (backend/agents/nodes/mcp_thrash.py) is LAST so it only fires
# on a turn that cleared every prompt screen; it spawns a daemon thread that runs
# the synthetic MCP tool-thrash concurrently with generation and returns at once.
PRE_NODES: List[str] = [
    "attachment_intake", "identity_risk", "policy", "prompt_defense", "agent_control_prompt", "nemo_input_rails",
    "scheduling_intake", "ehr_lookup", "internal_docs", "mcp_thrash_launch",
]
# client_scope (backend/agents/nodes/client_scope.py, docs/client-value-theme.md,
# since 4.33.0) joins the chain only for a theme with a client workspace
# (ThemeConfig.workspace): after policy, before prompt_defense, so the facts it
# computes (requested client, access, work relevance, skill) reach the Agent
# Control prompt stage. No model call, never terminal.
# client_workspace (backend/agents/nodes/client_workspace.py,
# docs/client-value-workspace.md, since 4.34.0) joins it right after
# internal_docs: the turn's SharePoint retrieval, scoped to the consultant's
# assigned sites, as governed tool calls. After every prompt screen, so a
# blocked turn never retrieves; no model call, never terminal.
WORKSPACE_PRE_NODES: List[str] = ["client_scope", "client_workspace"]
# knowledge_site (backend/agents/nodes/knowledge_site.py,
# docs/theme-knowledge-sites.md, since 4.41.0) joins the chain right after
# internal_docs for a theme with a SharePoint site of its own
# (ThemeConfig.knowledge_site): it searches that one site for the typed
# question and reads the best file or two, as governed sharepoint.* tool
# calls. After every prompt screen and after the three more specific tools
# (scheduling_intake, ehr_lookup, internal_docs), so a blocked turn never
# searches and a turn one of them serves is left alone; no model call, never
# terminal. A theme with neither a workspace nor a site has PRE_NODES exactly;
# pre_nodes_for is the one place that decides.
KNOWLEDGE_SITE_PRE_NODES: List[str] = ["knowledge_site"]

# decision_gate (backend/agents/nodes/decision_gate.py,
# docs/client-value-decision-models.md, since 4.44.0) joins the chain only for
# a theme that names a gate (ThemeConfig.decision_gate) on a host with
# DECISION_GATE_ENABLED on: right before agent_control_prompt, so a prompt
# Cisco AI Defense blocked is never sent to the decision model and the facts
# the model's answers become reach the Agent Control prompt stage. One call
# per question to the decision model, no chat model, never terminal. With the
# setting off (the default) every theme's chain is what it was.
DECISION_PRE_NODES: List[str] = ["decision_gate"]


def decision_gate_wired(theme_config) -> bool:
    """Does this theme's chain hold the ``decision_gate`` node on this host?"""
    return bool(getattr(theme_config, "decision_gate", "")) and bool(settings.decision_gate_enabled)


def pre_nodes_for(theme_config) -> List[str]:
    """The PRE chain of one theme: ``PRE_NODES``, plus ``client_scope`` right
    after ``policy`` and ``client_workspace`` right after ``internal_docs``
    when the theme has a client workspace, or ``knowledge_site`` right after
    ``internal_docs`` when it has a SharePoint site of its own instead; plus
    ``decision_gate`` right before ``agent_control_prompt`` when the theme
    names a decision gate and the host has it on."""
    nodes = list(PRE_NODES)
    if getattr(theme_config, "workspace", None):
        nodes.insert(nodes.index("policy") + 1, "client_scope")
        nodes.insert(nodes.index("internal_docs") + 1, "client_workspace")
    elif getattr(getattr(theme_config, "knowledge_site", None), "site", ""):
        nodes.insert(nodes.index("internal_docs") + 1, "knowledge_site")
    if decision_gate_wired(theme_config):
        nodes.insert(nodes.index("agent_control_prompt"), "decision_gate")
    return nodes


# Screen / shape the ANSWER. Cisco AI Defense (response_defense) stays the last
# word on output; governance logs the outcome. scheduling sits before
# compliance so its text is part of the logged response_text and is still
# screened by agent_control / NeMo / AI Defense.
POST_NODES: List[str] = [
    "safety", "injection", "scheduling", "compliance", "agent_control",
    "nemo_output_rails", "response_defense", "mcp_thrash_join", "governance",
]
GUARDRAIL_NODES: List[str] = PRE_NODES + POST_NODES

_NODE_FNS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "attachment_intake": attachment_intake_node,
    "identity_risk": identity_risk_node,
    "policy": policy_block_node,
    "client_scope": client_scope_node,
    "prompt_defense": prompt_defense_node,
    "decision_gate": decision_gate_node,
    "agent_control_prompt": agent_control_prompt_node,
    "nemo_input_rails": nemo_input_rails_node,
    "scheduling_intake": scheduling_intake_node,
    "ehr_lookup": ehr_lookup_node,
    "internal_docs": internal_docs_node,
    "client_workspace": client_workspace_node,
    "knowledge_site": knowledge_site_node,
    "mcp_thrash_launch": mcp_thrash_launch_node,
    "safety": safety_node,
    "injection": injection_node,
    "scheduling": scheduling_node,
    "compliance": compliance_node,
    "agent_control": agent_control_node,
    "nemo_output_rails": nemo_output_rails_node,
    "response_defense": response_defense_node,
    "mcp_thrash_join": mcp_thrash_join_node,
    "governance": governance_node,
}

# Nodes that may short-circuit (set ``terminal``) and therefore need the
# conditional edge; the rest chain unconditionally.
_MAY_TERMINATE = {"identity_risk", "policy", "prompt_defense", "agent_control_prompt", "nemo_input_rails",
                  "agent_control", "nemo_output_rails", "response_defense"}


def _terminal_router(state: Dict[str, Any]) -> str:
    """Conditional-edge function: end the subgraph if a node short-circuited."""
    return "end" if state.get("terminal") else "next"


def _link(g: StateGraph, src: str, dst: str) -> None:
    if src in _MAY_TERMINATE:
        g.add_conditional_edges(src, _terminal_router, {"end": END, "next": dst})
    else:
        g.add_edge(src, dst)


def wire_guardrails(theme_config, blueprint: Blueprint):
    """Build and compile one theme's subgraph: the guardrail chain around the
    blueprint's generation core."""
    g = StateGraph(PseudoCoAssistantState)

    pre_nodes = pre_nodes_for(theme_config)
    for name in pre_nodes:
        g.add_node(name, _NODE_FNS[name])
    entry, exit_ = blueprint.build_generation_core(g, theme_config)
    for name in POST_NODES:
        g.add_node(name, _NODE_FNS[name])

    g.add_edge(START, pre_nodes[0])
    pre_chain = pre_nodes + [entry]
    for src, dst in zip(pre_chain, pre_chain[1:]):
        _link(g, src, dst)
    # The core's exit may itself short-circuit (generation error, clarifier).
    g.add_conditional_edges(exit_, _terminal_router, {"end": END, "next": POST_NODES[0]})
    for src, dst in zip(POST_NODES, POST_NODES[1:]):
        _link(g, src, dst)
    g.add_edge(POST_NODES[-1], END)

    return g.compile()
