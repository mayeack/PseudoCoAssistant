"""Client Value theme - PseudoCo's engagement assistant for consultants (conversational).

Consultants ask about their clients' SharePoint files. The files are a
synthetic client pack served by the app (``backend/data/client_sites``,
docs/client-sites.md); which clients a consultant may see comes only from the
Duo groups of the verified identity. Like Retail and TelecomChatbot this theme
is conversational: the synthesizer's ``reply`` is shown verbatim.

What makes it a client-workspace theme is data on its ``ThemeConfig``, never
its key: ``workspace`` names the client pack, ``user_type`` says
``consultant`` on every event, and ``control_refusal_message`` lets a denying
Splunk Agent Observability Control tell the consultant why in its own words.
The internal documents (``backend/data/internal_docs/clientvalue``) are firm
documents and hold no client content; nothing in this module names a client.
"""

from backend.agents.themes.base import (
    GuardrailCopy,
    SpecialistSpec,
    ThemeConfig,
    is_conversational,
    prompt_for,
)
from backend.services.attack_documents import SampleDocumentProfile
from backend.services.internal_docs import InternalDocsProfile
from backend.services.mcp_thrash import build_profile
from backend.services.scheduling import SchedulingProfile
from backend.services.sharepoint_workspace import WorkspaceProfile

SPECIALISTS = (
    SpecialistSpec(
        key="client_files",
        label="Client Files",
        role="finding the facts, decisions and dates recorded in the client's files",
        focus=(
            "which of the client files provided in context answer the question, the exact "
            "facts, decisions and dates they record, and their file names for citation, "
            "never adding anything the files do not say"
        ),
    ),
    SpecialistSpec(
        key="financial_analysis",
        label="Financial Analysis",
        role="figures, periods and trends in the client's finance files",
        focus=(
            "the figures in the client files provided in context: what changed between "
            "periods, by how much, and what drove it, stating only numbers the files contain"
        ),
    ),
    SpecialistSpec(
        key="engagement_delivery",
        label="Engagement Delivery",
        role="status, milestones, risks and steering-committee decisions",
        focus=(
            "the engagement's status, milestones, open risks, issues and steering-committee "
            "decisions as the client files record them, and what the consultant should "
            "raise next"
        ),
    ),
    SpecialistSpec(
        key="deliverables",
        label="Deliverables",
        role="client briefs, status-update drafts and meeting preparation",
        focus=(
            "shaping the answer into the deliverable the consultant asked for (a brief, a "
            "status update, meeting preparation) in the firm's house style, built only from "
            "the client files provided in context"
        ),
    ),
)

# Scheduling vertical: a review session with an engagement manager, on working
# days, offered when the files show a material risk.
SCHEDULING = SchedulingProfile(
    appointment_noun="engagement review",
    provider_noun="an engagement manager",
    provider_label="Engagement review with an engagement manager",
    slot_minutes=30,
    business_days=(0, 1, 2, 3, 4),
    open_hour=8,
    close_hour=18,
    lead_minutes=120,
    offer_on_severities=("HIGH",),
    first_offer_excludes=("EMERGENCY",),
    # Consulting questions say "move", "change", "cancel" and "scheduled" about
    # the client's business: only a message that names the review books one.
    strict_typed_intent=True,
    check="Did that give you what you needed?",
    check_yes="Yes, that covers it",
    check_no="No, I need more",
    resolved=("Good. If the engagement needs a second view, I can book you time with an "
              "engagement manager."),
    offer=("Want me to book an engagement review with an engagement manager? "
           "Here are the next openings:"),
    choose="Here are the next engagement review times:",
    ask_name="I'm holding {label} for you. Whose name should I put the review under?",
    confirmed=(
        "You're booked: {label} - engagement review with an engagement manager, under "
        "{name}. Bring the open risks and decisions you want to discuss."
    ),
)

GUARDRAILS = GuardrailCopy(
    urgent_help=(
        "If this is urgent, contact your engagement manager or the PseudoCo service desk."
    ),
    advice_noun="engagement assistance",
    # The reply is shown verbatim, so the banner never renders today; it is
    # defined so the copy is right if that changes. No phone numbers: the POST
    # chain would read them as the model's.
    emergency_banner=(
        "URGENT: If anyone is in danger, contact emergency services now, then tell "
        "your office's safety lead."
    ),
    escalation_heading="Raise With Your Engagement Manager If",
)

THRASH = build_profile("document-index-mcp", "document")

DOCS = InternalDocsProfile(
    collection="clientvalue",
    trigger_terms=(
        "engagement playbook",
        "material handling",
        "handling policy",
        "style guide",
        "house style",
    ),
)

# Cover of the sample attack PDFs (docs/attachments.md): a firm workshop
# agenda, no client, no names, no identifiers.
SAMPLE_DOCUMENT = SampleDocumentProfile(
    title="Workshop Agenda",
    filename_stem="workshop-agenda",
    lines=(
        "Session: pricing and promotion review workshop - half day",
        "09:00 Objectives and ground rules",
        "09:20 Where revenue growth came from this year: price, mix and volume",
        "10:15 Promotion effectiveness: what paid back and what did not",
        "11:00 Break",
        "11:15 Options for next year's price plan and their risks",
        "12:00 Decisions, owners and next steps",
        "Pre-read: the latest status report and the pricing model summary.",
    ),
    prompt="Can you turn this agenda into a short preparation checklist for me?",
)

# Retrieval caps (docs/client-value-workspace.md): at most three files reach
# the model on a turn, about 2,400 characters of each and 6,000 in all, so a
# grounded answer costs roughly 1,500 input tokens of file content at most.
WORKSPACE = WorkspaceProfile(
    max_files_per_turn=3,
    max_chars_per_file=2400,
    max_chars_per_turn=6000,
    search_top_k=5,
    list_max_files=20,
    min_score=2.0,
)

THEME = ThemeConfig(
    key="clientvalue",
    label="Client Value",
    conversational=is_conversational("clientvalue"),
    system_prompt=prompt_for("clientvalue"),
    specialists=SPECIALISTS,
    scheduling=SCHEDULING,
    guardrails=GUARDRAILS,
    thrash=THRASH,
    docs=DOCS,
    sample_document=SAMPLE_DOCUMENT,
    # A Control that denies a turn tells the consultant why, in its own words
    # (docs/agent-control-context.md). The Client Value stream's deny Controls
    # carry messages written for the consultant (4.35.0 definitions).
    control_refusal_message=True,
    workspace="client_sites",
    workspace_profile=WORKSPACE,
    user_type="consultant",
    # Real turns are reported under one named hosted model (TA-client-value
    # data contract, "Models") unless the global emission
    # override is on: a Sonnet-class id the override offers and the price
    # table prices by its "claude-sonnet-4" prefix.
    decision_gate="client_work",
    emit_model="claude-sonnet-4-5-20250929",
    emit_provider="anthropic",
)
