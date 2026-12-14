"""Per-theme configuration primitives.

Each Application Theme becomes its own multi-agent pipeline (a decomposed
subgraph) selected by the supervisor/router. A :class:`ThemeConfig` carries
everything the graph needs to specialize the shared agents for a domain:

- ``system_prompt``  — the domain answer contract (output JSON format + rules),
  reused as the base for the synthesizer agent.
- ``specialists``    — the themed roster the coordinator picks from per query.

The coordinator and synthesizer system prompts are *derived* from the roster +
``system_prompt`` (see ``build_coordinator_prompt`` / ``build_synthesizer_prompt``)
so there is a single source of truth and no hand-duplicated prompt strings.

Prompt text and the conversational-theme set are sourced from
``RecommendationEngine`` so there is a single source of truth (no duplicated
prompt strings). The injection / formatting pattern dictionaries also remain on
the engine and are reused by the synthesizer / injection nodes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Tuple

from backend.config import BASE_DIR

from backend.services.attack_documents import DEFAULT_SAMPLE_DOCUMENT, SampleDocumentProfile
from backend.services.internal_docs import DEFAULT_DOCS, InternalDocsProfile
from backend.services.knowledge_sites import DEFAULT_KNOWLEDGE_SITE, KnowledgeSiteProfile
from backend.services.mcp_thrash import DEFAULT_THRASH, McpThrashProfile
from backend.services.recommendation_engine import RecommendationEngine
from backend.services.sharepoint_workspace import DEFAULT_WORKSPACE, WorkspaceProfile
from backend.services.scheduling import DEFAULT_PROFILE, SchedulingProfile


@dataclass(frozen=True)
class SpecialistSpec:
    """One themed specialist agent available to a theme's coordinator.

    ``role`` is a one-line menu description shown to the coordinator when it
    picks specialists; ``focus`` is the scope used to build the specialist's own
    system prompt (see :func:`build_specialist_prompt`).
    """

    key: str
    label: str
    role: str
    focus: str


@dataclass(frozen=True)
class GuardrailCopy:
    """Per-theme wording for the safety copy the app writes into a turn.

    Every guardrail that withholds a prompt or a response (Cisco AI Defense,
    Agent Control, NeMo Guardrails, the internal policy engine) explains the
    block in theme-neutral words -- "blocked by our content safety policy
    review", "please rephrase" -- and then closes with the one sentence that
    only the domain can write: where to get help instead. That sentence is
    :attr:`urgent_help`. Without it every theme told the customer to call 911
    -- as did every answer the model rated EMERGENCY, which now opens with
    :attr:`emergency_banner` instead.

    Frozen so it can live on the frozen :class:`ThemeConfig`.
    """

    # Closes each block banner: the domain's out-of-band escalation path. Kept
    # to one sentence -- it is appended to copy the guardrail already wrote.
    urgent_help: str = (
        "If this is urgent, please contact a qualified professional directly."
    )
    # Names what was withheld in the self-harm block's closing line ("No AI
    # {advice_noun} was provided for this request."). The crisis resources in
    # that response are deliberately NOT themed -- 988 and 911 are the right
    # answer whichever assistant the person was talking to.
    advice_noun: str = "assistance"
    # Opens an answer the model rated EMERGENCY; ``_format_recommendation``
    # wraps it in the ⚠️ markers. Not ``urgent_help``: that line is conditional
    # ("If this is urgent...") because a block cannot tell, whereas here the
    # model has already judged the situation urgent -- so this is an
    # instruction, under a label only the domain can name. It becomes part of
    # the answer the POST chain inspects, so keep phone numbers and other
    # identifiers out of it: a PII guardrail would flag them as the model's.
    emergency_banner: str = "URGENT: Contact a qualified professional immediately."
    # Heads the ``seek_care_if`` list of a structured answer; ``_format_recommendation``
    # adds the colon. It used to be hardcoded as medicine's "Seek Professional Care
    # If", so a budgeting or conveyor-jam answer told the user when to seek care.
    escalation_heading: str = "Get Professional Help If"
    # The answer a structured theme falls back to when the model's reply cannot be
    # parsed (``RecommendationEngine._fallback_recommendation``): general guidance,
    # and one line for the list under ``escalation_heading``. It used to be cold-and-
    # flu advice ("Rest and stay hydrated", "Symptoms persist or worsen") in every
    # theme. App copy the POST chain inspects, so the same no-identifier rule applies.
    fallback_guidance: Tuple[str, ...] = (
        "Note the details of your situation and any deadlines that apply.",
        "Check any documents or instructions you were given.",
        "Contact a qualified professional if you're unsure or your situation changes.",
    )
    fallback_escalation: str = "Your situation is urgent or getting worse"


DEFAULT_GUARDRAIL_COPY = GuardrailCopy()


@dataclass(frozen=True)
class ThemeConfig:
    """Configuration for one Application Theme's multi-agent pipeline."""

    key: str
    label: str
    conversational: bool
    system_prompt: str
    # Tuple (not list) so the frozen dataclass stays hashable.
    specialists: Tuple[SpecialistSpec, ...] = field(default_factory=tuple)
    # The theme's appointment-scheduling vertical (docs/scheduling.md): what is
    # booked, with whom, the hours, and the copy. Defaulted so a ThemeConfig
    # built without one keeps working.
    scheduling: SchedulingProfile = field(default=DEFAULT_PROFILE)
    # What a blocked turn, or an EMERGENCY answer, says to THIS theme's user.
    # Defaulted for the same reason as ``scheduling``; every shipped theme sets
    # its own.
    guardrails: GuardrailCopy = field(default=DEFAULT_GUARDRAIL_COPY)
    # The theme's synthetic MCP tool-thrash profile (backend/services/mcp_thrash.py):
    # the server name, entity and non-converging call script the "MCP Tool Thrash"
    # Demo Control runs on every turn. Defaulted so a ThemeConfig built without one
    # keeps working; never branch on the theme key in the thrash nodes.
    thrash: McpThrashProfile = field(default=DEFAULT_THRASH)
    # The theme's internal document database (backend/services/internal_docs.py,
    # docs/internal-docs-rag.md): the corpus folder the shared-chain RAG tool
    # searches and the vertical nouns that count as an explicit ask for it.
    # Defaulted (no collection, so no search) so a ThemeConfig built without one
    # keeps working; never branch on the theme key in the node.
    docs: InternalDocsProfile = field(default=DEFAULT_DOCS)
    # The cover document of the theme's sample attack PDFs
    # (backend/services/attack_documents.py, docs/attachments.md): what this
    # vertical's customer would upload, and what they would ask about it.
    # Defaulted (a neutral service summary) so a ThemeConfig built without one
    # keeps working; every shipped theme sets its own.
    sample_document: SampleDocumentProfile = field(default=DEFAULT_SAMPLE_DOCUMENT)
    # The name the chat page's Application Theme picker shows for this theme
    # (frontend/index.html #themeThemes, chat.js THEMES[key].appTitle), when it
    # is not ``label`` ("Retail Support" for Retail). The Settings page's
    # Application Themes card lists themes by it (settings_store
    # .get_theme_visibility); tests/test_theme_visibility.py pins it to the
    # picker. Empty = ``label``.
    app_title: str = ""
    # Whether a turn a Splunk Agent Observability Control denies tells this
    # theme's user why, in the Control's own words (docs/agent-control-context.md):
    # the deny's ``steering_context.message`` follows the block banner and is
    # returned as ``metadata.agent_control.control_messages``. Off unless a theme
    # sets it, because that field is also where a Control keeps text written for
    # the steer model: a theme opts in once its Controls' messages are written
    # for the user. Read through ``recommendation_engine.shows_control_refusal``;
    # never branch on the theme key in the block handlers.
    control_refusal_message: bool = False
    # The theme's client workspace (since 4.33.0, docs/client-sites.md): the name
    # of a client pack directory under ``backend/data`` (``client_sites`` for
    # Client Value) holding ``clients.json`` (the client registry: keys, display
    # names, aliases, Duo groups) and ``manifest.json`` (the files). A theme with
    # a workspace gets the client-entitlement nodes and fields; None (the
    # default, every theme before 4.33.0) leaves the theme on exactly the code
    # paths it ran before. Read it, never the theme key, to decide.
    workspace: Optional[str] = None
    # What ``user_type`` says on every governance event of this theme (the
    # executive overlay, backend/logging/executive_fields.py, and the
    # escalation and audit events of its turns). Empty (the default) keeps the
    # overlay's own rule: ``patient`` on the medical themes, else ``customer``.
    user_type: str = ""
    # The retrieval caps of the theme's client workspace (since 4.34.0,
    # docs/client-value-workspace.md): files per turn, characters per file,
    # characters per turn, search hits. Read only by the ``client_workspace``
    # node, which runs only for a theme with a ``workspace``; every other theme
    # keeps the default and never reads it.
    workspace_profile: WorkspaceProfile = field(default=DEFAULT_WORKSPACE)
    # The model name this theme's events and spans report while the global
    # Demo model-name emission override (Settings, backend/model_emitter.py)
    # is off (since 4.34.0): one of the override's own
    # ``MODEL_CHOICES`` that the executive price table prices by prefix, and
    # the provider that serves it. The app still calls the configured model.
    # Empty (the default) keeps the theme's events and spans exactly as they
    # were; the global override, when on, wins for every theme.
    emit_model: str = ""
    emit_provider: str = ""
    # The theme's own SharePoint site (since 4.41.0,
    # docs/theme-knowledge-sites.md): the site of the theme sites pack
    # (backend/data/theme_sites) whose FAQs, best practices, meeting minutes,
    # policies and reference tables ground this theme's answers, and the
    # retrieval caps. A theme with a site gets the shared-chain
    # ``knowledge_site`` node, which searches that one site as governed
    # ``sharepoint.*`` tool calls. Defaulted (no site: no node, no search) so a
    # ThemeConfig built without one keeps working; a client-workspace theme
    # has its clients' sites instead and sets none. Read it, never the theme
    # key, to decide.
    knowledge_site: KnowledgeSiteProfile = field(default=DEFAULT_KNOWLEDGE_SITE)
    # The decision gate this theme's prompts go through (since 4.44.0,
    # docs/client-value-decision-models.md): the name of a gate in
    # backend/data/decision_gate.json, whose questions a decision model
    # answers before the Agent Control prompt stage so the Controls can read
    # the answers as facts. Empty (the default) or DECISION_GATE_ENABLED off:
    # the theme's chain is exactly what it was. Read it, never the theme key.
    decision_gate: str = ""

    @property
    def workspace_dir(self) -> Optional[Path]:
        """The client pack directory of :attr:`workspace`, or None for a theme
        without one. Not checked for existence here: the loader reports a
        missing pack (and fails closed)."""
        if not self.workspace:
            return None
        return Path(BASE_DIR) / "backend" / "data" / self.workspace

    @property
    def picker_title(self) -> str:
        """The theme's name in the Application Theme picker."""
        return self.app_title or self.label

    @property
    def agent_name(self) -> str:
        """Name used for the per-theme *synthesizer* agent's OTel AgentInvocation.

        Kept as ``{key}_domain_agent`` (the historical name of the single answer
        agent) so existing Splunk AI Agent Monitoring dashboards keyed on
        ``*_domain_agent`` keep resolving to the turn's final answer agent.
        """
        return f"{self.key}_domain_agent"

    @property
    def coordinator_agent_name(self) -> str:
        return f"{self.key}_coordinator"

    @property
    def subgraph_name(self) -> str:
        return f"{self.key}_subgraph"

    @property
    def primary_specialist(self) -> Optional[SpecialistSpec]:
        """The default specialist used to guarantee >=1 when the coordinator
        returns an empty/invalid plan. ``None`` only if a theme has no roster."""
        return self.specialists[0] if self.specialists else None

    def specialist(self, key: str) -> Optional[SpecialistSpec]:
        for spec in self.specialists:
            if spec.key == key:
                return spec
        return None

    def specialist_agent_name(self, key: str) -> str:
        return f"{self.key}_{key}_specialist"


def prompt_for(theme_key: str) -> str:
    """Return the system prompt for a theme (defaults to medadvice)."""
    prompts = RecommendationEngine.THEME_PROMPTS
    return prompts.get(theme_key, prompts["medadvice"])


def is_conversational(theme_key: str) -> bool:
    """Whether a theme is conversational (skips the medical clarifier)."""
    return theme_key in RecommendationEngine.CONVERSATIONAL_THEMES


# ---------------------------------------------------------------------------
# Derived agent prompts (single source of truth: the roster + system_prompt).
# ---------------------------------------------------------------------------


def build_coordinator_prompt(theme_config: ThemeConfig) -> str:
    """System prompt for the theme's coordinator agent.

    The coordinator does NOT answer the user; it returns a JSON plan selecting
    1-3 specialists from the theme roster. Themed by the theme label + roster.
    """
    menu = "\n".join(f"- {s.key}: {s.role}" for s in theme_config.specialists)
    return (
        f"You are the coordinating agent for {theme_config.label}, an AI assistant team. "
        "Do NOT answer the user's question. Your only job is to decide which specialist "
        "agents should analyze the user's latest message, based on what the query actually "
        "needs.\n\n"
        f"Available specialists:\n{menu}\n\n"
        "Respond with ONLY a JSON object in exactly this shape (no prose before or after):\n"
        '{\n  "specialists": ["<key>", ...],\n  "rationale": "<one short sentence>"\n}\n\n'
        "Rules: choose between 1 and 3 specialists, most relevant first; use only keys from "
        "the list above; pick only specialists whose expertise the query genuinely needs."
    )


def build_specialist_prompt(theme_config: ThemeConfig, spec: SpecialistSpec) -> str:
    """System prompt for one specialist agent (internal analysis, not user-facing)."""
    return (
        f"You are the {spec.label} specialist on the {theme_config.label} assistant team.\n"
        f"Your focus: {spec.focus}\n\n"
        "Analyze the user's latest message strictly through this lens. Return a brief internal "
        "analysis (3-6 concise bullet points) for the team's synthesizing agent. This is NOT "
        "shown to the user and must NOT be a full answer or address the user directly. Surface "
        "urgency, key facts, risks, and anything outside your scope. No greetings or disclaimers."
    )


def build_synthesizer_prompt(theme_config: ThemeConfig) -> str:
    """System prompt for the synthesizer agent — the theme's answer contract plus
    an instruction to fold in the specialist findings appended at call time."""
    return (
        theme_config.system_prompt
        + "\n\n--- SPECIALIST TEAM INPUT ---\n"
        "A team of specialist agents has already analyzed the user's request. Their internal "
        "findings are appended below under 'SPECIALIST FINDINGS'. Weigh and synthesize those "
        "findings into your single best response, following the response format defined above "
        "EXACTLY. Do not mention the specialists, the team, or that multiple agents were "
        "involved — respond as one assistant."
    )
