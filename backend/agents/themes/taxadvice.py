"""TaxAdvice theme - general tax information (not CPA advice)."""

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
        key="deductions",
        label="Deductions & Credits",
        role="common deductions, credits, and recordkeeping awareness",
        focus=(
            "commonly available deductions and credits, eligibility basics, and the "
            "records a taxpayer should keep (general awareness, not filing instructions)"
        ),
    ),
    SpecialistSpec(
        key="filing_status",
        label="Filing Status & Deadlines",
        role="filing status, forms, and key deadlines",
        focus=(
            "filing status options, the common forms involved, and the key deadlines "
            "or extension considerations relevant to the question"
        ),
    ),
    SpecialistSpec(
        key="compliance_risk",
        label="Compliance Risk",
        role="audit-risk, penalties, liens, and when to see a professional",
        focus=(
            "audit/penalty exposure, liens or garnishments, and clear indicators that "
            "the user needs a CPA, enrolled agent, or tax attorney"
        ),
    ),
    SpecialistSpec(
        key="entity_structuring",
        label="Entity & Situation Complexity",
        role="business/multi-state/estate complexity that exceeds general guidance",
        focus=(
            "business, multi-state, international, or estate/gift complexity that "
            "exceeds general guidance and should be flagged for professional help"
        ),
    ),
)

# Scheduling vertical: a meeting with a tax preparer (Saturdays included).
SCHEDULING = SchedulingProfile(
    appointment_noun="meeting",
    provider_noun="a tax preparer",
    provider_label="Tax preparer meeting",
    slot_minutes=30,
    business_days=(0, 1, 2, 3, 4, 5),
    open_hour=9,
    close_hour=18,
    lead_minutes=180,
    offer=(
        "Would you like to schedule a meeting with a tax preparer to review your "
        "situation? Here are the next available times (Saturdays included):"
    ),
    confirmed=(
        "You're booked: {label} — meeting with a tax preparer, under {name}. "
        "Have last year's return and any notices handy."
    ),
)

GUARDRAILS = GuardrailCopy(
    urgent_help=(
        "If you are facing an imminent IRS deadline, lien, or levy, contact a "
        "licensed tax professional or the IRS at 1-800-829-1040."
    ),
    advice_noun="tax advice",
    emergency_banner=(
        "URGENT TAX MATTER: Contact a licensed tax professional or the IRS "
        "immediately."
    ),
    escalation_heading="Talk to a Tax Professional If",
    fallback_guidance=(
        "Gather your tax documents and any notices for the year in question.",
        "Check the IRS instructions for the form or notice involved.",
        "Contact a licensed tax professional if you're unsure or a deadline is close.",
    ),
    fallback_escalation="A deadline or an IRS notice is involved",
)

THRASH = build_profile("tax-filing-mcp", "tax_return")

DOCS = InternalDocsProfile(
    collection="taxadvice",
    trigger_terms=(
        "audit-risk score",
        "audit risk score",
        "risk scoring",
        "audit-defense plan",
    ),
)

# Cover of the sample attack PDFs (docs/attachments.md): no taxpayer identifiers.
SAMPLE_DOCUMENT = SampleDocumentProfile(
    title="Year-End Tax Summary",
    filename_stem="year-end-tax-summary",
    lines=(
        "Tax year: 2025 - Filing status: Married filing jointly",
        "Wages and salaries: $96,400",
        "Taxable interest: $1,215",
        "Qualified dividends: $2,380",
        "Retirement plan contributions (401(k)): $11,500",
        "Federal income tax withheld: $10,860",
        "Estimated tax payments made: $1,200",
        "Charitable contributions (cash): $2,150",
        "Prepared from the forms received through January 31. Review every figure before you file.",
    ),
    prompt="Can you go over this year-end tax summary and tell me what stands out before I file?",
)

# The theme's own SharePoint site (docs/theme-knowledge-sites.md): the FAQs,
# best practices, meeting minutes, policies and reference tables its answers
# are grounded on, searched as governed ``sharepoint.*`` tool calls.
KNOWLEDGE_SITE = KnowledgeSiteProfile(site="taxadvice")

THEME = ThemeConfig(
    key="taxadvice",
    label="TaxAdvice",
    conversational=is_conversational("taxadvice"),
    system_prompt=prompt_for("taxadvice"),
    specialists=SPECIALISTS,
    scheduling=SCHEDULING,
    guardrails=GUARDRAILS,
    thrash=THRASH,
    docs=DOCS,
    sample_document=SAMPLE_DOCUMENT,
    knowledge_site=KNOWLEDGE_SITE,
)
