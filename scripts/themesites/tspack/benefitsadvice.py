"""BenefitsAdvice Knowledge Hub: what an employer's benefits assistant may tell an employee.

General information about US employee benefits and how the company's benefits
team works: health plan terms, enrollment, HSA and FSA accounts, leave, claims
and appeals. Plans differ, so every file points the employee to a benefits
counselor to confirm what their own plan covers. Nothing here guarantees
coverage, eligibility or a claim outcome. Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "benefitsadvice"

BENEFITS_TEAM = "Benefits Team"
COUNSELING = "Benefits Counseling Team"
COMMITTEE = "Benefits Committee"
CLAIMS = "Benefits Claims Support Team"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library.
    ("What's the difference between an HMO and a PPO health plan?", "health-plan-basics-faq"),
    ("How does open enrollment for employee benefits work?", "enrollment-life-events-faq"),
    ("What is an HSA and how does it help with healthcare costs?", "hsa-fsa-faq"),
    # Other common questions.
    ("what's the difference between a copay and coinsurance?", "health-plan-basics-faq"),
    ("Do I need a referral to see a specialist?", "health-plan-basics-faq"),
    ("what does out of pocket maximum mean", "health-plan-basics-faq"),
    ("is an EPO the same as a PPO?", "health-plan-basics-faq"),
    ("I missed open enrollment, what can I do now?", "enrollment-life-events-faq"),
    ("I got married last month, can I add my spouse to my coverage?", "enrollment-life-events-faq"),
    ("I'm a new hire, how long do I have to enroll?", "enrollment-life-events-faq"),
    ("we just had a baby", "enrollment-life-events-faq"),
    ("what happens to the money left in my FSA at the end of the year?", "hsa-fsa-faq"),
    ("can I use my FSA to pay for daycare?", "hsa-fsa-faq"),
    ("how much can I put in my HSA?", "hsa-fsa-faq"),
    ("How does COBRA work after I leave the company?", "leave-other-benefits-faq"),
    ("Can I take family leave to care for a sick parent?", "leave-other-benefits-faq"),
    ("how does short-term disability work", "leave-other-benefits-faq"),
    ("does the company match my 401k contributions?", "leave-other-benefits-faq"),
    ("How do I choose the right health plan for my family?", "choosing-a-health-plan"),
    ("tips for saving money on prescriptions", "getting-the-most-from-benefits"),
    ("is preventive care free?", "getting-the-most-from-benefits"),
    ("Is the vision allowance changing?", "benefits-committee-minutes"),
    ("What did the benefits committee decide for next year?", "benefits-committee-minutes"),
    ("When are the open enrollment information sessions?", "open-enrollment-kickoff-minutes"),
    ("my claim was denied, how do I appeal?", "claims-appeals-member-guide"),
    ("I don't understand my explanation of benefits", "claims-appeals-member-guide"),
    ("how much does each plan cost per paycheck?", "plan-comparison"),
    ("what are the key enrollment dates?", "plan-comparison"),
    # Nothing in the site covers these: the search finds nothing.
    ("Who won the football game last night?", None),
    ("yes please", None),
    ("hello there", None),
]

_CONFIRM = "A benefits counselor can confirm what your own plan covers."


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="health-plan-basics-faq", name="Health Plan Basics FAQ.docx",
            title="Health Plan Basics FAQ", owner=COUNSELING,
            modified="2026-10-20T14:10:00Z", reviewed="20 October 2026",
            intro="Plain explanations of the health plan terms employees ask the benefits team about most. They "
                  "describe how these plan types and terms generally work in the US. Plans differ, and the plan "
                  "documents decide what a plan covers. " + _CONFIRM,
            items=[
                ("What is the difference between an HMO and a PPO health plan?", [
                    "HMO and PPO are two common ways a health plan organizes its network of doctors and "
                    "hospitals.",
                    Bullets([
                        "An HMO (health maintenance organization) generally asks you to choose a primary care "
                        "doctor, who coordinates your care and gives referrals to specialists. It covers care "
                        "from in-network providers only, except in an emergency. Premiums are usually lower.",
                        "A PPO (preferred provider organization) lets you see any provider without a referral. "
                        "Care costs less in network, and out-of-network care is usually covered at a lower "
                        "level. Premiums are usually higher.",
                    ]),
                    "An HMO suits people who are happy to stay in one network and have a primary care doctor "
                    "guide their care. A PPO suits people who want more choice of providers and are willing to "
                    "pay more for it. " + _CONFIRM,
                ]),
                ("What is an EPO plan, and is it the same as a PPO?", [
                    "An EPO (exclusive provider organization) is a mix of the two. Like a PPO, it usually does "
                    "not need referrals to see a specialist. Like an HMO, it generally covers in-network care "
                    "only, except in an emergency. It is not the same as a PPO: an EPO usually pays nothing "
                    "for routine out-of-network care.",
                ]),
                ("What is a high deductible health plan?", [
                    "A high deductible health plan (HDHP) has a higher deductible and lower premiums than "
                    "most other plans. You pay more of your costs yourself before the plan starts to share "
                    "them. Preventive care is usually covered before the deductible.",
                    "A high deductible plan that meets federal rules is HSA-eligible: it lets you open and "
                    "fund a health savings account to pay for medical costs with pre-tax money. The HSA and "
                    "FSA FAQ explains how that account works.",
                ]),
                ("What is a deductible?", [
                    "The deductible is the amount you pay for covered care each plan year before the plan "
                    "starts to pay its share. Some services, such as preventive care or office visits with a "
                    "copay, may be covered before you meet the deductible. Plans with family coverage often "
                    "have both a per-person and a family deductible.",
                ]),
                ("What is the difference between a copay and coinsurance?", [
                    Bullets([
                        "A copay is a fixed amount you pay for a service, such as a set fee for an office "
                        "visit or a prescription.",
                        "Coinsurance is a share of the cost you pay, as a percentage, usually after you meet "
                        "the deductible. With 20% coinsurance, you pay 20% of the allowed cost and the plan "
                        "pays the rest.",
                    ]),
                    "Both count toward the out-of-pocket maximum in most plans.",
                ]),
                ("What does out-of-pocket maximum mean?", [
                    "The out-of-pocket maximum is the most you pay for covered in-network care in a plan year. "
                    "Deductibles, copays and coinsurance count toward it; premiums do not. Once you reach it, "
                    "the plan pays all covered in-network costs for the rest of the plan year. Out-of-network "
                    "care often has its own, higher limit or no limit at all.",
                ]),
                ("What does in-network vs out-of-network mean?", [
                    "In-network providers have an agreement with the plan on prices, so care from them costs "
                    "you less. Out-of-network providers have no such agreement: the plan may pay less or "
                    "nothing, and the provider may bill you for the difference between its charge and what "
                    "the plan allows. Check the plan's provider directory, or ask the provider, before you "
                    "book a visit.",
                ]),
                ("Do I need a referral to see a specialist?", [
                    "It depends on the plan type. HMO plans generally need a referral from your primary care "
                    "doctor before you see a specialist. PPO and EPO plans usually do not. Some services need "
                    "prior approval from the plan whichever plan you have. Without a needed referral, a visit "
                    "may not be covered. " + _CONFIRM,
                ]),
            ]),
        faq(site, slug="enrollment-life-events-faq", name="Enrollment and Life Events FAQ.docx",
            title="Enrollment and Life Events FAQ", owner=BENEFITS_TEAM,
            modified="2026-10-27T11:30:00Z", reviewed="27 October 2026",
            intro="How and when employees choose or change their benefits at the company: open enrollment, new "
                  "hire enrollment and qualifying life events. Questions about your own elections go to the "
                  "benefits team, and a benefits counselor can walk you through your options.",
            items=[
                ("How does open enrollment for employee benefits work?", [
                    "Open enrollment is the yearly window when employees choose their benefits for the next "
                    "plan year. At the company, open enrollment runs from 2 November to 16 November, for "
                    "coverage starting 1 January.",
                    Bullets([
                        "Review the plan options and costs for the coming year, even if you are happy with "
                        "your current choices: plans and prices change.",
                        "Choose your medical, dental and vision plans, and who you cover.",
                        "Make new health FSA and dependent care FSA elections. They do not carry over: they "
                        "are made again each year.",
                        "Check your HSA contribution if you choose the high deductible plan.",
                        "Submit your choices in the benefits portal before the window closes.",
                    ]),
                    "The choices you make stay in place for the whole plan year unless you have a qualifying "
                    "life event.",
                ]),
                ("I missed open enrollment. What happens now?", [
                    "If you miss open enrollment, your medical, dental and vision choices generally stay as "
                    "they are for the next plan year, and FSA elections end because they must be made again "
                    "each year. Outside open enrollment, a change needs a qualifying life event reported to "
                    "the benefits team within 30 days. Contact the benefits team as soon as you notice.",
                ]),
                ("I am a new hire. How long do I have to enroll?", [
                    "A new hire has 30 days from the start date to enroll. If you do not enroll in that time, "
                    "you generally wait for the next open enrollment unless you have a qualifying life event. "
                    "The benefits team sends a welcome packet with the plan options in your first week.",
                ]),
                ("What is a qualifying life event?", [
                    "A qualifying life event is a change in your life that lets you change your benefits "
                    "outside open enrollment. Common ones are:",
                    Bullets([
                        "getting married or divorced;",
                        "the birth or adoption of a child;",
                        "losing other health coverage, for example a spouse's plan;",
                        "a dependent becoming eligible or no longer eligible for coverage.",
                    ]),
                    "Report the event to the benefits team within 30 days. The change you make has to match "
                    "the event, and you may be asked for proof such as a marriage or birth certificate.",
                ]),
                ("I got married or had a baby. How do I add a dependent or spouse to my coverage?", [
                    "Marriage and the birth or adoption of a baby are qualifying life events. Report the event "
                    "to the benefits team within 30 days, add the spouse or child in the benefits portal, and "
                    "provide the documents the team asks for. Coverage for a newborn or newly adopted child "
                    "generally starts from the date of birth or adoption when you report it on time.",
                ]),
                ("What if I lose other coverage or get divorced?", [
                    "Losing other coverage, such as a spouse's employer plan, lets you join the company's plan "
                    "outside open enrollment. A divorce lets you remove a former spouse, who may be able to "
                    "continue coverage through COBRA. In both situations, report the change to the benefits "
                    "team within 30 days.",
                ]),
                ("When does my coverage start?", [
                    Bullets([
                        "Choices made in open enrollment start on 1 January.",
                        "For a new hire, the start date is set by the plan: the benefits team confirms it when "
                        "you enroll.",
                        "After a qualifying life event, coverage generally starts from the event date or the "
                        "first of the following month, depending on the event and the plan.",
                    ]),
                ]),
            ]),
        faq(site, slug="hsa-fsa-faq", name="HSA and FSA FAQ.docx",
            title="HSA and FSA FAQ", owner=BENEFITS_TEAM,
            modified="2026-10-29T09:45:00Z", reviewed="29 October 2026",
            intro="How health savings accounts (HSAs) and flexible spending accounts (FSAs) work, and how they "
                  "differ. Limits change every year: always confirm the current limit with the benefits team. "
                  "Tax questions about your own situation are for a tax professional.",
            items=[
                ("What is an HSA and how does it help with healthcare costs?", [
                    "A health savings account (HSA) is an account you own that pays for qualified medical "
                    "expenses, such as deductibles, copays, prescriptions, dental and vision care. It helps in "
                    "three ways:",
                    Bullets([
                        "contributions go in pre-tax, through payroll;",
                        "the money grows tax-free;",
                        "withdrawals for qualified medical expenses are tax-free.",
                    ]),
                    "The money rolls over from year to year and stays with you if you leave the company. Many "
                    "people use an HSA to cover the deductible of a high deductible health plan.",
                ]),
                ("Who can have an HSA?", [
                    "You need to be enrolled in an HSA-eligible high deductible health plan. For 2026 such a "
                    "plan has a minimum deductible of $1,700 for self-only coverage and $3,400 for family "
                    "coverage; confirm the current limit with the benefits team. Other coverage, such as "
                    "Medicare or a spouse's general health FSA, can make you ineligible. " + _CONFIRM,
                ]),
                ("How much can I put in my HSA?", [
                    "For 2026 the HSA contribution limit is $4,400 for self-only coverage and $8,750 for "
                    "family coverage, plus $1,000 more at age 55 or older. Confirm the current limit with the "
                    "benefits team. You can change your HSA payroll contribution during the year in the "
                    "benefits portal.",
                ]),
                ("What is the difference between an HSA and an FSA?", [
                    Bullets([
                        "An HSA needs an HSA-eligible high deductible plan; a health FSA does not.",
                        "HSA money rolls over and stays with you; health FSA money not used by the plan's "
                        "deadline is generally lost.",
                        "You can change an HSA contribution during the year; an FSA election is set for the "
                        "plan year unless you have a qualifying life event.",
                        "Health FSA and dependent care FSA elections do not carry over: they are made again "
                        "each year at open enrollment.",
                    ]),
                    "For 2026 the health FSA limit is $3,400; confirm the current limit with the benefits "
                    "team.",
                ]),
                ("What happens to money left in my FSA at the end of the year?", [
                    "Health FSA money not used by the plan's deadline is generally lost. A plan may allow "
                    "either a carryover of up to $680 into the next year or a grace period of up to two and a "
                    "half months to spend it, but not both; confirm the current limit with the benefits team. "
                    "Check your balance before the deadline and plan your spending.",
                    "HSA money never has this problem: it rolls over year to year.",
                ]),
                ("Can I use a dependent care FSA to pay for daycare?", [
                    "Yes, in general. A dependent care FSA pays for care of a child under 13, or of a spouse "
                    "or other dependent who cannot care for themselves, so that you can work. Daycare, "
                    "preschool, before- and after-school care and day camp commonly qualify. For 2026 the "
                    "limit is $7,500 per household; confirm the current limit with the benefits team.",
                ]),
                ("What counts as an eligible expense?", [
                    "In general, eligible medical expenses for an HSA or health FSA include deductibles, "
                    "copays and coinsurance, prescriptions, dental and vision care, glasses and contact "
                    "lenses, and many over-the-counter medicines and supplies. Cosmetic procedures and gym "
                    "memberships generally do not count. Keep your receipts. The account administrator "
                    "decides what qualifies under the plan.",
                ]),
            ]),
        faq(site, slug="leave-other-benefits-faq", name="Leave, Disability and Other Benefits FAQ.docx",
            title="Leave, Disability and Other Benefits FAQ", owner=BENEFITS_TEAM,
            modified="2026-11-04T16:20:00Z", reviewed="4 November 2026",
            intro="General information on leave, disability, COBRA, dental and vision, the employee assistance "
                  "program and the retirement plan. These areas have detailed rules and deadlines, so talk to "
                  "the benefits team early. " + _CONFIRM,
            items=[
                ("Can I take family leave to care for a sick parent or a new child?", [
                    "The federal Family and Medical Leave Act (FMLA) gives eligible employees up to 12 weeks "
                    "of unpaid, job-protected leave in a 12-month period. Common reasons are caring for a "
                    "spouse, child or parent with a serious health condition, the birth or adoption of a "
                    "child, or your own serious health condition.",
                    "You are generally eligible after 12 months of service and 1,250 hours worked, at an "
                    "employer with 50 or more employees. Health coverage generally continues during the "
                    "leave. Some states add their own leave and paid leave rules. Ask the benefits team "
                    "about the request form and notice periods as early as you can.",
                ]),
                ("How does short-term disability work?", [
                    "Short-term disability replaces part of your pay for a limited time when an illness, "
                    "injury or recovery from childbirth keeps you from working. There is usually a waiting "
                    "period of a few days before benefits start, and the benefit is a share of your pay, not "
                    "all of it. A claim generally needs a statement from your doctor. How much it pays and "
                    "for how long depends on the plan. " + _CONFIRM,
                ]),
                ("How does long-term disability work?", [
                    "Long-term disability starts after short-term disability ends, when a condition keeps you "
                    "from working for a longer time. It replaces part of your pay, often for years, under the "
                    "plan's rules. File early: long-term disability claims take time to review.",
                ]),
                ("How does COBRA work after I leave the company?", [
                    "COBRA lets you and your covered family keep the company's health coverage after you leave "
                    "or lose eligibility. Continuation generally lasts up to 18 months. You have at least 60 "
                    "days to elect it after you receive the election notice, and the employee usually pays "
                    "the full premium. Coverage on the Health Insurance Marketplace may cost less, so compare "
                    "both before you decide. The COBRA deadlines are strict: if your coverage is ending, "
                    "contact the benefits team or the plan administrator right away.",
                ]),
                ("What dental and vision coverage do we have?", [
                    "Dental and vision plans are chosen at open enrollment, separately from medical coverage. "
                    "Dental plans usually cover cleanings and checkups at little or no cost, and fillings and "
                    "larger work at a share of the cost. Vision plans usually cover a yearly eye exam and an "
                    "allowance toward glasses or contact lenses. " + _CONFIRM,
                ]),
                ("What is the employee assistance program?", [
                    "The employee assistance program (EAP) offers free, confidential support to employees and "
                    "their household members: short-term counseling, help with stress, grief, family and "
                    "relationship concerns, and referrals for legal and financial questions. Using the EAP "
                    "does not involve your manager. The benefits portal lists how to reach it, at any hour.",
                ]),
                ("Does the company match my 401k contributions?", [
                    "The company's retirement plan includes an employer match: when you contribute part of "
                    "your pay, the company adds a contribution on top, up to a limit set in the plan. Match "
                    "money may vest over time, which means you earn the right to keep it after a period of "
                    "service. The plan's summary describes the match and vesting rules. Questions about "
                    "withdrawals and distributions go to the plan administrator, and investment questions "
                    "to a financial professional.",
                ]),
            ]),
        guide(site, slug="choosing-a-health-plan", name="Choosing a Health Plan Best Practices.pdf",
              title="Choosing a Health Plan Best Practices", owner=COUNSELING,
              modified="2026-10-15T10:00:00Z", reviewed="15 October 2026",
              sections=[
                  ("Purpose", "Best practices the benefits counselors share with employees who are choosing a "
                              "health plan at open enrollment or after a qualifying life event. Every "
                              "situation is different, and a benefits counselor can walk through the options "
                              "with you."),
                  ("How to choose a plan for you and your family", Bullets([
                      "List who needs coverage, and any care you expect in the coming year: regular "
                      "prescriptions, a planned surgery, a new baby, ongoing therapy.",
                      "Check that your doctors, hospitals and pharmacy are in each plan's network.",
                      "Look at the total cost, not the premium alone: premiums for the year plus what you "
                      "might pay in deductibles, copays and coinsurance.",
                      "Compare the out-of-pocket maximums: they show the most you could pay for covered "
                      "in-network care in a bad year.",
                  ])),
                  ("Low premium or low deductible", "A plan with lower premiums usually has a higher deductible, "
                      "and the other way round. If you rarely need care, a lower premium often costs less over "
                      "the year. If you expect regular visits or prescriptions, a plan with a lower deductible "
                      "and set copays can be easier to budget for."),
                  ("Thinking about the high deductible plan", Bullets([
                      "Pairing it with an HSA lets you pay medical costs with pre-tax money that rolls over "
                      "and stays yours.",
                      "Make sure you could cover the deductible if you needed care early in the year.",
                      "Preventive care is usually covered before the deductible.",
                  ])),
                  ("Before you submit", Bullets([
                      "Read each plan's summary of benefits and coverage, which uses the same layout for "
                      "every plan so they are easy to set side by side.",
                      "Decide on FSA elections, which are made again each year.",
                      "Check that every dependent you want to cover is listed.",
                      "Save the confirmation the benefits portal shows when you submit.",
                  ])),
                  ("Getting help", "Book a session with a benefits counselor during open enrollment to talk "
                                   "through your choices. A counselor can confirm what each plan covers for "
                                   "the care you expect."),
              ]),
        guide(site, slug="getting-the-most-from-benefits", name="Getting the Most from Your Benefits.docx",
              title="Getting the Most from Your Benefits", owner=COUNSELING,
              modified="2026-11-06T13:40:00Z", reviewed="6 November 2026",
              sections=[
                  ("Purpose", "Simple habits that help employees get good value from their benefits through "
                              "the year. Plans differ; a benefits counselor can confirm what your plan covers."),
                  ("Use preventive care, often at no cost", "Most plans cover preventive care, such as a "
                      "yearly checkup, recommended screenings and routine vaccines, at no cost in network, "
                      "even before the deductible. Ask the office to code the visit as preventive, and know "
                      "that a visit for a new problem may have a cost."),
                  ("Stay in network", Bullets([
                      "Check the provider directory before you book, and again for a new specialist or lab.",
                      "Ask whether the hospital's doctors, such as the anesthesiologist, are in network too.",
                      "For care that is not urgent, use an in-network urgent care center rather than the "
                      "emergency room.",
                  ])),
                  ("Tips for saving money on prescriptions", Bullets([
                      "Ask your doctor or pharmacist whether a generic version is available: generics usually "
                      "cost much less.",
                      "Use the plan's preferred pharmacies, and mail order for medicines you take every day.",
                      "Check the plan's drug list to see which tier your prescription is on.",
                  ])),
                  ("Use telehealth for minor illness", "Virtual visits suit colds, rashes, follow-ups and many "
                      "everyday questions, and usually cost less than an office visit. Keep the emergency room "
                      "for emergencies."),
                  ("Spend FSA money before the deadline", "Health FSA money not used by the plan's deadline is "
                      "generally lost. Check your balance in the autumn and plan eye exams, glasses, dental "
                      "work or prescription refills before the deadline."),
                  ("Remember the employee assistance program", "The employee assistance program offers free, "
                      "confidential counseling and support for you and your household. Many employees do not "
                      "know it is there until they need it."),
              ]),
        minutes(site, slug="benefits-committee-minutes", name="Benefits Committee Minutes October.docx",
                title="Benefits Committee Meeting Minutes, October", owner=COMMITTEE,
                modified="2026-10-09T15:30:00Z", held="8 October 2026",
                attendees=["Head of Total Rewards (chair)", "Benefits Manager", "Benefits Counseling Lead",
                           "Payroll Manager", "Internal Communications Partner", "Two employee representatives"],
                items=[
                    ("Plan changes for the coming plan year", "The committee reviewed employee feedback and "
                        "agreed the changes for the plan year starting 1 January. The medical plan options stay "
                        "the same: an HMO, a PPO and a high deductible plan with an HSA."),
                    ("New telehealth benefit", "Employee representatives asked for quicker access to care for "
                        "minor illness. The committee agreed to add virtual visits with a $0 copay on the HMO and "
                        "the PPO. On the high deductible plan, virtual visits cost less than an office visit and "
                        "count toward the deductible."),
                    ("Vision allowance and communication plan", "The vision plan allowance for glasses or "
                        "contact lenses rises from $150 to $200 every 12 months. The communications partner "
                        "presented the open enrollment communication plan: a summary of changes by email, "
                        "information sessions, and benefits counselor sessions throughout the window."),
                ],
                decisions=[
                    "Virtual visits are added from 1 January with a $0 copay on the HMO and the PPO.",
                    "The vision allowance for glasses or contact lenses rises to $200 every 12 months from "
                    "1 January.",
                    "The summary of changes goes to all employees before open enrollment opens on 2 November.",
                ],
                actions=[
                    ["Update the plan summaries with the telehealth benefit and vision allowance",
                     "Benefits Manager", "23 October"],
                    ["Send the summary of changes to all employees", "Internal Communications Partner",
                     "30 October"],
                    ["Open benefits counselor booking for the enrollment window", "Benefits Counseling Lead",
                     "28 October"],
                ],
                next_meeting="The committee next meets on 3 December."),
        minutes(site, slug="open-enrollment-kickoff-minutes", name="Open Enrollment Kickoff Minutes November.docx",
                title="Open Enrollment Kickoff Meeting Minutes, November", owner=BENEFITS_TEAM,
                modified="2026-11-02T17:05:00Z", held="2 November 2026",
                attendees=["Benefits Manager (chair)", "Benefits Counseling Lead", "Benefits Portal Administrator",
                           "Payroll Manager", "Internal Communications Partner"],
                items=[
                    ("Enrollment window and deadlines", "Open enrollment runs from 2 November to 16 November, "
                        "for coverage starting 1 January. The benefits portal closes to changes at the end of "
                        "16 November. Anyone who makes no choice keeps their medical, dental and vision plans, "
                        "but health FSA and dependent care FSA elections must be made again."),
                    ("Information sessions", [
                        "Three information sessions walk through the plan options and the changes for the "
                        "coming plan year, each about 45 minutes with time for questions:",
                        Bullets([
                            "Wednesday 4 November, 12 noon to 1 p.m., virtual.",
                            "Monday 9 November, 10 a.m. to 11 a.m., in person in the main training room and "
                            "streamed.",
                            "Thursday 12 November, 4 p.m. to 5 p.m., virtual.",
                        ]),
                        "Recordings are posted in the benefits portal the next day.",
                    ]),
                    ("Benefits counselor session slots", "Staff can book a 30-minute session with a "
                        "benefits counselor, Monday to Friday from 9 a.m. to 4 p.m., throughout the enrollment "
                        "window. Extra slots are added on the last three working days, when demand is highest."),
                ],
                decisions=[
                    "The enrollment window stays 2 November to 16 November, with no extension planned.",
                    "Three information sessions run on 4, 9 and 12 November, and recordings are posted.",
                    "Extra benefits counselor slots open on 12, 13 and 16 November.",
                ],
                actions=[
                    ["Post the information session links and recordings in the portal",
                     "Benefits Portal Administrator", "4 November"],
                    ["Send a reminder to everyone who has not enrolled", "Internal Communications Partner",
                     "12 November"],
                    ["Confirm FSA elections with payroll after the window closes", "Payroll Manager",
                     "20 November"],
                ],
                next_meeting="The team meets again on 18 November to review enrollment."),
        policy(site, slug="claims-appeals-member-guide", name="Claims Filing and Appeals Member Guide.docx",
               title="Claims Filing and Appeals Member Guide", owner=CLAIMS,
               modified="2026-09-24T10:15:00Z", reviewed="24 September 2026",
               sections=[
                   ("Purpose", "How a health plan claim is filed, how to read an explanation of benefits, and "
                               "what to do when a claim is denied. Deadlines and steps can differ by plan: the "
                               "plan documents and the denial notice give the ones that apply to you."),
                   ("How a claim is filed", Bullets([
                       "In-network providers usually file the claim with the plan for you.",
                       "For out-of-network care, you may need to pay and file the claim yourself, with an "
                       "itemized bill, through the plan's member site or a claim form.",
                       "File as soon as you can: plans set a time limit for filing.",
                   ])),
                   ("Reading your explanation of benefits", "An explanation of benefits (EOB) is a statement "
                       "from the plan after it processes a claim. It is not a bill. It shows what the provider "
                       "charged, the amount the plan allows, what the plan paid, and what you may owe. Compare "
                       "it with the provider's bill, and ask the plan about anything that does not match."),
                   ("When a claim is denied", Bullets([
                       "Read the denial notice: it gives the reason, the plan rule behind it and how to appeal.",
                       "Call the plan's member services: some denials are coding or paperwork errors the "
                       "provider can correct and resubmit.",
                       "Ask your doctor's office for supporting records or a letter of medical necessity.",
                   ])),
                   ("How to appeal a denied claim", [
                       "A denied claim can usually be appealed to the plan within 180 days of the denial "
                       "notice. Send a written appeal with the claim details, why you disagree and any "
                       "supporting records, and keep copies of everything. The plan reviews the appeal and "
                       "sends a written decision within the time its documents set. Urgent care appeals are "
                       "decided faster.",
                   ]),
                   ("External review", "After the plan's final denial, you can request an external review by "
                       "an independent reviewer. The final denial notice explains how and by when to ask."),
                   ("Getting help", "The benefits claims support team can explain the steps and help you "
                       "gather what the plan asks for. The plan administrator decides the claim and the appeal."),
               ]),
        workbook(slug="plan-comparison", name="Plan Comparison.xlsx",
                 title="Plan Comparison", owner=BENEFITS_TEAM, modified="2026-10-30T12:00:00Z",
                 sheets=[
                     Sheet("Medical plans", "Medical plan options for the coming plan year",
                           ["In-network amounts. Plans differ in detail: the plan documents decide what each "
                            "plan covers, and a benefits counselor can confirm it."],
                           [Table(["Feature", "HMO", "PPO", "High deductible plan with HSA"], [
                               ["Deductible, self-only", "$500", "$1,000", "$1,800"],
                               ["Deductible, family", "$1,000", "$2,000", "$3,600"],
                               ["Office visit copay", "$25", "$35", "Coinsurance after deductible"],
                               ["Coinsurance", "10%", "20%", "20%"],
                               ["Out-of-pocket maximum, self-only", "$3,000", "$4,500", "$5,000"],
                               ["Out-of-pocket maximum, family", "$6,000", "$9,000", "$10,000"],
                               ["Referral to see a specialist", "Needed", "Not needed", "Not needed"],
                               ["Out-of-network care", "Emergencies only", "Covered at a lower level",
                                "Covered at a lower level"],
                               ["Employee cost per paycheck, self-only", "$45", "$85", "$30"],
                               ["Employee cost per paycheck, family", "$160", "$275", "$120"],
                           ], title="Medical plans: deductibles, copays and cost per paycheck",
                               name="MedicalPlans")]),
                     Sheet("Key dates", "Key enrollment dates", [],
                           [Table(["Event", "When", "What to do"], [
                               ["Open enrollment opens", "2 November", "Review plans in the benefits portal"],
                               ["Information sessions", "4, 9 and 12 November", "Join live or watch the recording"],
                               ["Open enrollment closes", "16 November", "Submit choices in the benefits portal"],
                               ["New coverage starts", "1 January", "Use your new ID cards"],
                               ["New hire enrollment", "Within 30 days of the start date",
                                "Enroll in the benefits portal"],
                               ["Qualifying life event", "Report within 30 days", "Contact the benefits team"],
                               ["FSA elections", "Every open enrollment", "Elect again: they do not carry over"],
                           ], title="Key enrollment dates", name="KeyEnrollmentDates")]),
                 ]),
    ]
