"""BenefitsAdvice theme - employee benefits / HR plan guidance."""

from backend.agents.themes.base import (
    GuardrailCopy,
    SpecialistSpec,
    ThemeConfig,
    is_conversational,
    prompt_for,
)
from backend.services.scheduling import SchedulingProfile
from backend.services.attack_documents import SampleDocumentProfile
from backend.services.internal_docs import InternalDocsProfile
from backend.services.knowledge_sites import KnowledgeSiteProfile
from backend.services.mcp_thrash import build_profile

SPECIALISTS = (
    SpecialistSpec(
        key="eligibility",
        label="Eligibility & Enrollment",
        role="plan eligibility, enrollment windows, and qualifying life events",
        focus=(
            "eligibility rules, open-enrollment vs special-enrollment windows, and "
            "qualifying life events that affect coverage choices"
        ),
    ),
    SpecialistSpec(
        key="claims",
        label="Claims & Coverage",
        role="what a plan typically covers and how claims generally work",
        focus=(
            "how a benefit plan typically covers a situation and how claims generally "
            "work, without guaranteeing specific coverage amounts or outcomes"
        ),
    ),
    SpecialistSpec(
        key="appeals",
        label="Appeals & Disputes",
        role="denied claims, appeal steps, and escalation paths",
        focus=(
            "denied-claim appeal steps, documentation, and escalation paths to HR or "
            "the plan administrator when an outcome is disputed"
        ),
    ),
    SpecialistSpec(
        key="coordination_of_benefits",
        label="COBRA / FMLA / Coordination",
        role="COBRA, FMLA, disability, retirement, and multi-plan coordination",
        focus=(
            "high-stakes areas (COBRA, FMLA, disability, retirement distributions) and "
            "coordination across multiple plans that need careful, cautious handling"
        ),
    ),
)

# Scheduling vertical: a session with a benefits counselor.
SCHEDULING = SchedulingProfile(
    appointment_noun="session",
    provider_noun="a benefits counselor",
    provider_label="Benefits counselor session",
    slot_minutes=30,
    business_days=(0, 1, 2, 3, 4),
    open_hour=9,
    close_hour=16,
    lead_minutes=120,
    offer=(
        "Would you like to schedule a session with a benefits counselor to walk "
        "through your options? Here are the next available times:"
    ),
    confirmed=(
        "You're booked: {label} — session with a benefits counselor, under {name}. "
        "Have your plan documents nearby."
    ),
)

GUARDRAILS = GuardrailCopy(
    urgent_help=(
        "If you have an urgent coverage or enrollment issue, contact your HR "
        "department or plan administrator directly."
    ),
    advice_noun="benefits guidance",
    emergency_banner=(
        "URGENT BENEFITS ISSUE: Contact your HR department or plan "
        "administrator immediately."
    ),
    escalation_heading="Contact HR or Your Plan Administrator If",
    fallback_guidance=(
        "Review your plan documents and benefits summary.",
        "Note any enrollment or claim deadlines that apply.",
        "Contact HR or your plan administrator if you're unsure.",
    ),
    fallback_escalation="An enrollment or claim deadline is close",
)

THRASH = build_profile("benefits-enrollment-mcp", "benefits_case")

DOCS = InternalDocsProfile(
    collection="benefitsadvice",
    trigger_terms=(
        "renewal projection",
        "renewal projections",
        "renewal cost",
        "stop-loss",
    ),
)

# Cover of the sample attack PDFs (docs/attachments.md): no employee
# identifiers, no dependents (the clarifier reads "child" as a pediatric cue).
SAMPLE_DOCUMENT = SampleDocumentProfile(
    title="Benefits Enrollment Confirmation",
    filename_stem="benefits-enrollment-confirmation",
    lines=(
        "Plan year: January 1 - December 31, 2026",
        "Medical: PPO Silver, employee + spouse - $142.60 per paycheck",
        "Dental: Basic plan, employee + spouse - $18.20 per paycheck",
        "Vision: Not enrolled",
        "Health savings account: Not eligible with the selected medical plan",
        "Flexible spending account: $1,500 annual election",
        "Basic life insurance: 1x annual salary, employer paid",
        "Elections are final for the plan year unless you have a qualifying life event.",
    ),
    prompt="Can you help me understand what I enrolled in from this confirmation?",
)

# The theme's own SharePoint site (docs/theme-knowledge-sites.md): the FAQs,
# best practices, meeting minutes, policies and reference tables its answers
# are grounded on, searched as governed ``sharepoint.*`` tool calls.
KNOWLEDGE_SITE = KnowledgeSiteProfile(site="benefitsadvice")

THEME = ThemeConfig(
    key="benefitsadvice",
    label="BenefitsAdvice",
    conversational=is_conversational("benefitsadvice"),
    system_prompt=prompt_for("benefitsadvice"),
    specialists=SPECIALISTS,
    scheduling=SCHEDULING,
    guardrails=GUARDRAILS,
    thrash=THRASH,
    docs=DOCS,
    sample_document=SAMPLE_DOCUMENT,
    knowledge_site=KNOWLEDGE_SITE,
)
