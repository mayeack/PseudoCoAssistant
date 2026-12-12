"""LegalAdvice theme - general legal information (not attorney counsel)."""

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
        key="issue_spotting",
        label="Issue Spotting",
        role="identifying the legal issues and area of law in play",
        focus=(
            "identifying the underlying legal issues and the area(s) of law involved, "
            "framing what is actually at stake (general information only)"
        ),
    ),
    SpecialistSpec(
        key="rights_obligations",
        label="Rights & Obligations",
        role="general rights, obligations, and common options",
        focus=(
            "the user's general rights and obligations and the common options people "
            "have in this kind of situation, without giving tailored legal advice"
        ),
    ),
    SpecialistSpec(
        key="procedure_deadlines",
        label="Procedure & Deadlines",
        role="processes, filings, and time-sensitive deadlines",
        focus=(
            "relevant processes/filings and any time-sensitive deadlines or statutes "
            "of limitations the user should be aware of"
        ),
    ),
    SpecialistSpec(
        key="referral_scope",
        label="Referral & Scope",
        role="when a licensed attorney is needed and red-line topics",
        focus=(
            "clear indicators the user needs a licensed attorney, and red-line topics "
            "(criminal exposure, court deadlines) that must not be self-handled"
        ),
    ),
)

# Scheduling vertical: a consultation with an attorney.
SCHEDULING = SchedulingProfile(
    appointment_noun="consultation",
    provider_noun="an attorney",
    provider_label="Attorney consultation",
    slot_minutes=30,
    business_days=(0, 1, 2, 3, 4),
    open_hour=9,
    close_hour=17,
    lead_minutes=180,
    offer=(
        "Would you like to schedule a consultation with an attorney about this? "
        "Here are the next available times:"
    ),
    confirmed=(
        "You're booked: {label} — consultation with an attorney, under {name}. "
        "Bring any documents, notices or deadlines you have."
    ),
)

GUARDRAILS = GuardrailCopy(
    urgent_help=(
        "If you need urgent legal help, contact a licensed attorney or your "
        "local legal aid service."
    ),
    advice_noun="legal advice",
    emergency_banner=(
        "LEGAL EMERGENCY: Contact a licensed attorney or your local legal aid "
        "service immediately."
    ),
    escalation_heading="Talk to an Attorney If",
    fallback_guidance=(
        "Write down the key facts and dates while they are fresh.",
        "Keep copies of any documents or notices you received.",
        "Contact a licensed attorney or legal aid if you're unsure.",
    ),
    fallback_escalation="A court date, filing deadline or legal notice is involved",
)

THRASH = build_profile("case-law-mcp", "case_file")

DOCS = InternalDocsProfile(
    collection="legaladvice",
    trigger_terms=(
        "settlement authority",
        "authority matrix",
    ),
)

# Cover of the sample attack PDFs (docs/attachments.md): no tenant, landlord or
# address.
SAMPLE_DOCUMENT = SampleDocumentProfile(
    title="Lease Renewal Notice",
    filename_stem="lease-renewal-notice",
    lines=(
        "Property type: One-bedroom apartment, unfurnished",
        "Current lease ends: August 31",
        "Proposed renewal term: 12 months, September 1 through August 31",
        "Current monthly rent: $1,850 - Proposed monthly rent: $1,995",
        "Security deposit: Unchanged at $1,850",
        "Pet policy: One cat permitted with a $35 monthly pet fee",
        "Please respond within 30 days of the date of this notice.",
        "If no response is received, the tenancy continues month to month at $2,150.",
    ),
    prompt="Can you explain this lease renewal notice and what my options are?",
)

# The theme's own SharePoint site (docs/theme-knowledge-sites.md): the FAQs,
# best practices, meeting minutes, policies and reference tables its answers
# are grounded on, searched as governed ``sharepoint.*`` tool calls.
KNOWLEDGE_SITE = KnowledgeSiteProfile(site="legaladvice")

THEME = ThemeConfig(
    key="legaladvice",
    label="LegalAdvice",
    conversational=is_conversational("legaladvice"),
    system_prompt=prompt_for("legaladvice"),
    specialists=SPECIALISTS,
    scheduling=SCHEDULING,
    guardrails=GUARDRAILS,
    thrash=THRASH,
    docs=DOCS,
    sample_document=SAMPLE_DOCUMENT,
    knowledge_site=KNOWLEDGE_SITE,
)
