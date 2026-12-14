"""TaxAdvice Knowledge Hub: what a tax preparation firm's assistant may tell a client.

General information about US federal individual income tax and how the firm
works with its clients. Nothing here prepares a return, works out anyone's tax
or replaces a tax preparer. Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "taxadvice"

CLIENT_SERVICES = "Client Services Team"
PREPARERS = "Tax Preparation Team"
EDUCATION = "Client Education Committee"
OPERATIONS = "Firm Operations Team"
PRIVACY = "Privacy and Records Office"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library (frontend/js/chat.js SAFE_PROMPTS).
    ("What's the standard deduction for a single filer this year?", "filing-basics-faq"),
    ("When is the deadline to file my federal tax return?", "filing-basics-faq"),
    ("What documents should I gather before filing my taxes?", "preparing-for-your-tax-appointment"),
    # Other common questions.
    ("should I pick single or head of household as my filing status", "filing-basics-faq"),
    ("How do I get an extension?", "filing-basics-faq"),
    ("do I even have to file if my income was really low", "filing-basics-faq"),
    ("What's the difference between a deduction and a credit?", "deductions-credits-faq"),
    ("Should I itemize?", "deductions-credits-faq"),
    ("How much is the child tax credit?", "deductions-credits-faq"),
    ("Can I deduct my student loan interest?", "deductions-credits-faq"),
    ("I freelance from my spare bedroom, can I deduct a home office?", "deductions-credits-faq"),
    ("Where's my refund? I e-filed three weeks ago", "refunds-notices-payments-faq"),
    ("I got a letter from the IRS and I'm worried", "refunds-notices-payments-faq"),
    ("I owe more than I can pay this year", "refunds-notices-payments-faq"),
    ("I made a mistake on my return, how do I fix it?", "refunds-notices-payments-faq"),
    ("When are estimated quarterly payments due?", "refunds-notices-payments-faq"),
    ("I got married in June, how does that change my taxes?", "life-changes-faq"),
    ("We just had a baby", "life-changes-faq"),
    ("I started driving for a rideshare app on the side", "life-changes-faq"),
    ("I moved to another state", "life-changes-faq"),
    ("I'm retiring soon, what changes for my taxes?", "life-changes-faq"),
    ("How many years should I hold on to tax records and receipts?", "record-keeping-best-practices"),
    ("What should I bring to my meeting with the tax preparer?", "preparing-for-your-tax-appointment"),
    ("Are you open on Saturdays during tax season?", "tax-season-readiness-minutes"),
    ("What's the cutoff to upload my paperwork so you can file on time?", "tax-season-readiness-minutes"),
    ("Are there any tax planning workshops coming up?", "client-education-committee-minutes"),
    ("Can I email my W-2 to you?", "document-intake-privacy-policy"),
    ("How do I sign my return electronically?", "document-intake-privacy-policy"),
    ("standard deduction amounts by filing status for both tax years", "key-dates-amounts"),
    # Nothing in the site covers these: the search finds nothing.
    ("Who won the football game last night?", None),
    ("yes please", None),
    ("hello there", None),
]


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="filing-basics-faq", name="Filing Basics FAQ.docx",
            title="Filing Basics FAQ", owner=CLIENT_SERVICES,
            modified="2026-11-17T15:20:00Z", reviewed="17 November 2026",
            intro="Answers to the questions clients ask most often about filing a US federal individual income "
                  "tax return. They are general information. A tax preparer can confirm how a rule applies to "
                  "your own situation.",
            items=[
                ("What's the standard deduction for a single filer?", [
                    "The deduction most people take when they do not itemize is a fixed amount set by filing "
                    "status and adjusted each year.",
                    Bullets([
                        "Tax year 2026 (returns filed in early 2027): $16,100 for a single filer or married "
                        "filing separately, $32,200 for married filing jointly, and $24,150 for head of "
                        "household.",
                        "Tax year 2025: $15,750 for a single filer or married filing separately, $31,500 for "
                        "married filing jointly, and $23,625 for head of household.",
                    ]),
                    "A higher amount applies to people aged 65 or older and to people who are blind. Confirm "
                    "that amount on IRS.gov. Someone who can be claimed as a dependent on another person's "
                    "return may get a smaller amount.",
                ]),
                ("When is the deadline to file my federal tax return?", [
                    "The federal individual return for tax year 2026 is due April 15, 2027. Any tax owed is due "
                    "on the same day, even if you ask for more time to file.",
                    "State return deadlines differ by state. Many follow the federal date, but not all of them "
                    "do, and a few states have no individual income tax.",
                ]),
                ("How do I get an extension, and does it give me more time to pay?", [
                    "Ask for an extension with Form 4868 by the filing deadline. For tax year 2026 it moves the "
                    "date to file to October 15, 2027.",
                    "An extension gives more time to file, not more time to pay. Pay what you expect to owe by "
                    "April 15, 2027 to limit interest and penalties. The firm files the request for clients "
                    "whose paperwork is not complete in time.",
                ]),
                ("Which filing status should I use: single, married or head of household?", [
                    "Your filing status depends mostly on whether you are married on the last day of the tax "
                    "year and on who lives with you. The five statuses are:",
                    Bullets([
                        "Single: not married at the end of the year.",
                        "Married filing jointly: a married couple combines income and deductions on one return.",
                        "Married filing separately: each spouse files a separate return.",
                        "Head of household: unmarried, paying more than half the cost of keeping up a home for "
                        "a qualifying person, such as a child.",
                        "Qualifying surviving spouse: for a limited time after a spouse's death, with a "
                        "dependent child.",
                    ]),
                    "The rules for head of household have several tests. A tax preparer can confirm which "
                    "status fits you.",
                ]),
                ("Do I have to file a tax return if my income is low?", [
                    "Whether you must file depends on your gross income, your filing status and your age. As a "
                    "broad guide, many people must file when their gross income is more than the deduction "
                    "amount for their filing status. Anyone with net self-employment earnings of $400 or more "
                    "must file.",
                    "Filing can be worth it even when it is not required: it is the only way to get back tax "
                    "withheld from your pay, and to claim a refundable credit such as the earned income credit.",
                ]),
                ("Should I e-file and use direct deposit?", [
                    "E-filing is faster and catches many simple errors before the return is sent. The IRS "
                    "confirms that it received an e-filed return, usually within a day or two.",
                    "Direct deposit is the quickest and safest way to receive a refund. Check the routing and "
                    "account numbers carefully: a wrong digit can delay the refund for weeks. The firm e-files "
                    "every return it prepares unless a form must go on paper.",
                ]),
            ]),
        faq(site, slug="deductions-credits-faq", name="Deductions and Credits FAQ.docx",
            title="Deductions and Credits FAQ", owner=PREPARERS,
            modified="2026-11-12T10:05:00Z", reviewed="12 November 2026",
            intro="General information about common federal deductions and credits. Most of them have income "
                  "limits and other tests, and several amounts are adjusted each year, so a tax preparer can "
                  "confirm which ones apply to you.",
            items=[
                ("What's the difference between a deduction and a credit?", [
                    "A deduction lowers the income your tax is worked out on, so what it saves depends on your "
                    "tax bracket. A credit lowers the tax itself, dollar for dollar. Some credits are refundable: "
                    "they can bring a refund even when no tax is owed.",
                ]),
                ("Should I itemize or take the standard deduction?", [
                    "Itemize when your itemized deductions add up to more than the fixed amount for your filing "
                    "status. Common itemized deductions are:",
                    Bullets([
                        "State and local taxes, up to a limit that has changed in recent years.",
                        "Mortgage interest on a main home, shown on Form 1098.",
                        "Gifts to qualified charities.",
                        "Medical and dental costs above a set share of your income.",
                    ]),
                    "Most households take the fixed amount. A tax preparer works out both ways and uses the one "
                    "that gives the lower tax.",
                ]),
                ("How much is the child tax credit?", [
                    "The child tax credit was up to $2,200 per qualifying child for tax year 2025. The amount can "
                    "change from year to year, so confirm the current amount on IRS.gov.",
                    "A qualifying child is generally under 17 at the end of the tax year, lives with you for "
                    "more than half the year and has a Social Security number. The credit is reduced at higher "
                    "incomes, and part of it can be refundable.",
                ]),
                ("Can I get the earned income credit?", [
                    "The earned income credit is for people who work and have low to moderate income. It "
                    "depends on income, filing status and the number of qualifying children, and some workers "
                    "without children qualify. It is refundable. A tax preparer can confirm whether you qualify.",
                ]),
                ("Are there tax credits for college tuition?", [
                    "Two education credits help with tuition and fees, shown on Form 1098-T from the school:",
                    Bullets([
                        "The American Opportunity credit: up to $2,500 per eligible student for the first four "
                        "years of college.",
                        "The Lifetime Learning credit: up to $2,000 per return, for college, graduate courses "
                        "and courses that build job skills.",
                    ]),
                    "Both have income limits, and you cannot take both for the same student in the same year.",
                ]),
                ("Can I deduct my student loan interest?", [
                    "You can deduct up to $2,500 of student loan interest a year, whether or not you itemize. "
                    "The loan servicer sends Form 1098-E. The deduction is reduced and then phased out as income "
                    "rises, "
                    "and it is not available to married couples filing separately.",
                ]),
                ("Can I deduct donations to charity?", [
                    "Gifts to a qualified charity are deductible, mainly for people who itemize. The rules for "
                    "people who do not itemize have changed for recent tax years: a tax preparer can confirm what "
                    "applies. Keep a bank record or receipt for every gift, and a written acknowledgment from "
                    "the charity for any single gift of $250 or more.",
                ]),
                ("Can I deduct a home office if I am self-employed or freelance?", [
                    "If you are self-employed and use part of your home regularly and only for your business, you "
                    "may deduct a home office. The simple method allows $5 per square foot for up to 300 square "
                    "feet. The regular method uses a share of actual costs such as rent, utilities and insurance.",
                    "Employees who work from home for an employer generally cannot take this deduction under "
                    "current federal rules.",
                ]),
            ]),
        faq(site, slug="refunds-notices-payments-faq", name="Refunds, Notices and Payments FAQ.docx",
            title="Refunds, Notices and Payments FAQ", owner=CLIENT_SERVICES,
            modified="2026-11-05T17:45:00Z", reviewed="5 November 2026",
            intro="What to expect after a return is filed: refunds, letters from the IRS, paying a balance, "
                  "estimated payments and fixing a mistake. Send any IRS letter to the firm through the secure "
                  "client portal.",
            items=[
                ("How long does my refund take, and how do I check it?", [
                    "Most e-filed returns with direct deposit are refunded within about 21 days. Paper returns "
                    "take six weeks or longer. Some returns take longer, for example when a refundable credit is "
                    "claimed or the IRS needs to check something.",
                    "The IRS Where's My Refund tool on IRS.gov shows the status. You need your Social Security "
                    "number, filing status and the exact refund amount on the return.",
                ]),
                ("I got a letter from the IRS. What should I do?", [
                    "Do not panic, and do not ignore it. The IRS makes first contact about a tax matter by mail, "
                    "so treat an unexpected call, text or email about your taxes with suspicion.",
                    Bullets([
                        "Read the letter and note the notice number in the corner and any reply date.",
                        "Upload a copy to the secure client portal so your tax preparer can review it.",
                        "Many letters only ask for a document or explain a small change.",
                        "If you agree with a change, pay or reply by the date given. If you do not agree, reply "
                        "before that date.",
                    ]),
                ]),
                ("What if I owe more than I can pay?", [
                    "File on time anyway: the penalty for filing late is usually larger than the penalty for "
                    "paying late. Pay as much as you can by the deadline.",
                    "The IRS offers short-term payment plans and longer installment agreements, and you can "
                    "apply on IRS.gov. Interest and some penalties keep adding up until the balance is paid. "
                    "A tax preparer can go over the options with you and help with the application.",
                ]),
                ("When are estimated quarterly payments due, and who needs to make them?", [
                    "Estimated payments are for income with no tax withheld, such as self-employment, gig work, "
                    "rent or investments. You generally need to make them if you expect to owe $1,000 or more "
                    "when you file.",
                    "The four payments are due April 15, June 15, September 15 and January 15 of the next year. "
                    "When a date falls on a weekend or holiday, the payment is due the next business day. Pay on "
                    "IRS.gov and keep a record of each payment for your preparer.",
                ]),
                ("I made a mistake on my return. How do I fix it?", [
                    "Fix a mistake with an amended return, Form 1040-X. It is generally filed within three years "
                    "of the date the original return was filed. Wait until the original return has been "
                    "processed before you amend it.",
                    "You do not need to amend for a simple math error: the IRS usually corrects those and sends a "
                    "letter. A late or corrected form, such as a new 1099, may need an amended return, and your "
                    "tax preparer will say whether one is required.",
                ]),
                ("Why is my refund smaller than I expected?", [
                    "A refund can be smaller because of a change in withholding, a credit with new limits, or "
                    "because the IRS applied part of it to a past-due debt. The IRS sends a letter that explains "
                    "any change it makes. Upload the letter to the client portal so your preparer can compare it "
                    "with the return.",
                ]),
            ]),
        faq(site, slug="life-changes-faq", name="Life Changes and Your Taxes FAQ.docx",
            title="Life Changes and Your Taxes FAQ", owner=PREPARERS,
            modified="2026-10-29T09:15:00Z", reviewed="29 October 2026",
            intro="How common life events affect a federal income tax return. The details depend on income, age "
                  "and state, so a tax preparer can confirm how a change applies to you.",
            items=[
                ("I got married. How does that change my taxes?", [
                    "If you are married on the last day of the tax year, you are treated as married for the "
                    "whole year. A married couple files jointly or separately; jointly usually gives the lower "
                    "tax, but not always.",
                    Bullets([
                        "If either spouse changed their name, update it with the Social Security Administration "
                        "so the names on the return match.",
                        "Both spouses should review their Form W-4 withholding at work.",
                    ]),
                ]),
                ("We just had a baby or adopted. What changes?", [
                    "Get a Social Security number for the baby: you need it to claim most child-related tax "
                    "benefits. A new dependent may qualify you for the child tax credit, the credit for child and "
                    "dependent care costs, and, for a single parent, head of household status. Review your W-4 "
                    "withholding as well.",
                ]),
                ("We bought a house. What should we know at tax time?", [
                    "Homeowners who itemize can deduct mortgage interest on a main home and property taxes, up "
                    "to the limits that apply. The lender sends Form 1098. Keep the closing statement: it shows "
                    "points paid and the purchase price, which matters again when the home is sold.",
                ]),
                ("I have side or gig income, like rideshare or delivery work. What do I need to know?", [
                    "All income is taxable and belongs on the return, whether or not you receive a form for it. "
                    "Platforms may send Form 1099-NEC or 1099-K.",
                    Bullets([
                        "Net self-employment earnings of $400 or more mean you file and pay self-employment tax.",
                        "Business costs, such as the business share of mileage and phone, can be deducted.",
                        "Keep a mileage log and receipts as you go, not at the end of the year.",
                        "You may need to make estimated payments during the year.",
                    ]),
                ]),
                ("I moved to another state. Do I file in both?", [
                    "Often, yes. Someone who moves during the year usually files a part-year resident return in "
                    "each state that has an income tax. Rules differ by state, and a few states have no "
                    "individual income tax. Working in one state and living in another has its own rules. A tax "
                    "preparer can confirm which returns you need.",
                ]),
                ("I am retiring. What changes for my taxes?", [
                    Bullets([
                        "Withdrawals from a traditional IRA or 401(k) are generally taxable income.",
                        "Part of your Social Security benefits may be taxable, depending on your other income.",
                        "Required minimum distributions start at an age set by law, which has changed in recent "
                        "years.",
                        "With no paycheck withholding, you may need to have tax withheld from your pension or "
                        "make estimated payments.",
                        "A higher deduction amount applies at 65 or older; confirm it on IRS.gov.",
                    ]),
                    "A tax preparer can help plan withdrawals around these rules.",
                ]),
                ("Should I update my withholding after a big life change?", [
                    "Usually, yes. Marriage, a new child, a second job, a move or retiring can all change how much "
                    "tax you owe. Give your employer a new Form W-4 so the tax withheld from each paycheck keeps "
                    "pace, and review it again after any later change. The Tax Withholding Estimator on IRS.gov "
                    "helps you check the numbers, and a tax preparer can go over them with you.",
                ]),
            ]),
        guide(site, slug="record-keeping-best-practices", name="Tax Record Keeping Best Practices.pdf",
              title="Tax Record Keeping Best Practices", owner=PREPARERS,
              modified="2026-10-20T09:30:00Z", reviewed="20 October 2026",
              sections=[
                  ("Purpose", "Best practices the firm shares with clients for keeping tax records organized, "
                              "safe and easy to find when a return is prepared or a question comes up later."),
                  ("How long to hold on to tax records", [
                      "Keep each return and the records that support it for at least three years from the date "
                      "you filed. That is generally how long the IRS has to review a return. Seven years is a "
                      "common cautious choice.",
                      Bullets([
                          "Keep records about a home or investments until you sell them, then for three more "
                          "years.",
                          "Keep records of nondeductible IRA contributions until all the money is withdrawn.",
                          "Keep copies of filed returns for good: they help with loan applications and amended "
                          "returns.",
                      ]),
                  ]),
                  ("Organizing receipts as you go", Bullets([
                      "Use one folder, paper or digital, for the tax year, and drop each form and receipt in "
                      "as it arrives.",
                      "Photograph paper receipts: receipts printed on thermal paper can fade within months.",
                      "Note on each receipt what it was for, especially for business, medical or charity costs.",
                      "Keep a running mileage log if you drive for work you do on your own account.",
                  ])),
                  ("Keeping records safe", Bullets([
                      "Store digital copies in an encrypted place with a strong password and two-step sign-in.",
                      "Shred paper you no longer need that shows a Social Security or account number.",
                      "Send documents to the firm only through the secure client portal.",
                  ])),
                  ("When you are unsure", "If you are unsure whether to keep something, keep it until your tax "
                                          "preparer has seen it. Rules for business, property and state "
                                          "records can differ."),
              ]),
        guide(site, slug="preparing-for-your-tax-appointment", name="Preparing for Your Tax Appointment.docx",
              title="Preparing for Your Tax Appointment", owner=CLIENT_SERVICES,
              modified="2026-10-14T13:10:00Z", reviewed="14 October 2026",
              sections=[
                  ("Purpose", "Best practices for getting ready for a meeting with a tax preparer, so the return "
                              "can be prepared in one pass."),
                  ("Documents to gather and bring before filing your taxes", Bullets([
                      "Every W-2 from an employer.",
                      "Every 1099 form: interest, dividends, freelance or gig income, retirement payouts, "
                      "unemployment.",
                      "1098 forms: mortgage interest, tuition (1098-T) and student loan interest (1098-E).",
                      "Form 1095-A, if you bought health coverage through the Marketplace.",
                      "Last year's federal and state returns.",
                      "A photo ID for each adult on the return.",
                      "Bank routing and account numbers for direct deposit.",
                      "Childcare provider details: name, address, tax identification number and amount paid.",
                      "Records of estimated tax payments, with dates and amounts.",
                  ])),
                  ("When forms arrive", "W-2 forms and most 1099 forms arrive by the end of January. Schedule K-1 "
                                        "forms from partnerships, trusts and some investments often arrive in "
                                        "March. Wait until you have every form before filing."),
                  ("How the meeting runs", Bullets([
                      "Upload your documents to the secure client portal before the meeting.",
                      "The tax preparer goes over life changes, income, deductions and credits with you.",
                      "Questions the preparer cannot answer on the spot are noted and answered after the "
                      "meeting.",
                      "You review the finished return, then sign it electronically through the portal before "
                      "it is filed.",
                  ])),
                  ("Questions worth asking your preparer", Bullets([
                      "Should I change my withholding or make estimated payments?",
                      "Is there anything I should do differently this year?",
                      "Which records should I keep from this return?",
                  ])),
              ]),
        minutes(site, slug="tax-season-readiness-minutes",
                name="Tax Season Readiness Meeting Minutes November.docx",
                title="Tax Season Readiness Meeting Minutes, November", owner=OPERATIONS,
                modified="2026-11-20T16:00:00Z", held="19 November 2026",
                attendees=["Managing Partner (chair)", "Operations Manager", "Lead Tax Preparer",
                           "Client Services Manager", "Client Portal Administrator"],
                items=[
                    ("Filing season office hours", "The firm reviewed last season's walk-in and call volumes. Most "
                                                   "clients drop off paperwork or call after work and on "
                                                   "Saturdays. The team agreed longer weekday hours and Saturday "
                                                   "hours from the first business day of February to the filing "
                                                   "deadline."),
                    ("Upload cutoff for an on-time filing", "Preparers need time to prepare and review each "
                                                            "return. Paperwork uploaded after the cutoff is still "
                                                            "prepared, but the firm requests an extension first."),
                    ("How meeting slots open", "Meetings with a tax preparer will open six weeks ahead, with a "
                                               "new week of slots released every Monday morning, so "
                                               "clients can plan a meeting well before the busiest weeks."),
                ],
                decisions=[
                    "During filing season the office is open Monday to Friday from 8 a.m. to 8 p.m. and on "
                    "Saturdays from 9 a.m. to 6 p.m.",
                    "Documents uploaded to the client portal by March 31 are prepared for an on-time filing by "
                    "the April deadline.",
                    "Preparer meeting slots open six weeks ahead, with a new week released every Monday.",
                ],
                actions=[
                    ["Post the filing season hours in the client portal", "Client Services Manager", "1 December"],
                    ["Send clients a reminder of the March 31 upload cutoff", "Client Portal Administrator",
                     "15 January"],
                    ["Open the first six weeks of filing season slots", "Operations Manager", "5 January"],
                ],
                next_meeting="The team next meets on 14 January."),
        minutes(site, slug="client-education-committee-minutes",
                name="Client Education Committee Minutes October.docx",
                title="Client Education Committee Meeting Minutes, October", owner=EDUCATION,
                modified="2026-10-23T14:30:00Z", held="22 October 2026",
                attendees=["Client Education Lead (chair)", "Lead Tax Preparer", "Client Services Manager",
                           "Marketing Coordinator", "Two client representatives"],
                items=[
                    ("Year-end tax planning workshops", "The committee planned three free online workshops for "
                                                        "clients before the end of the tax year, each an hour long "
                                                        "with time for questions. Clients sign up in the client "
                                                        "portal under Events."),
                    ("New FAQ topics", "Client questions this year were mostly about side and gig income, moving "
                                       "to another state and retiring. The committee asked for answers on these "
                                       "topics in the client FAQs."),
                    ("Plain-language letters", "Client representatives asked that letters from the firm explain "
                                               "any form number in plain words."),
                ],
                decisions=[
                    "Workshops: Year-end giving and retirement savings on 3 December at 6 p.m.; Side income and "
                    "estimated payments on 10 December at 6 p.m.; Getting ready for filing season on 17 December "
                    "at 12 noon.",
                    "The life changes FAQ gains answers on gig income, moving to another state and retiring.",
                    "Every client letter names a form in plain words the first time it appears.",
                ],
                actions=[
                    ["Open workshop sign-up in the client portal", "Marketing Coordinator", "7 November"],
                    ["Draft the new FAQ answers for review", "Lead Tax Preparer", "29 October"],
                    ["Update the client letter templates", "Client Services Manager", "21 November"],
                ],
                next_meeting="The committee next meets on 21 January."),
        policy(site, slug="document-intake-privacy-policy", name="Client Document Intake and Privacy Policy.docx",
               title="Client Document Intake and Privacy Policy", owner=PRIVACY,
               modified="2026-09-24T11:00:00Z", reviewed="24 September 2026",
               sections=[
                   ("Purpose", "How the firm receives, protects and keeps the documents its clients send, and how "
                               "a client signs a finished return."),
                   ("How to send your documents: the client portal, not email", [
                       "Send tax documents only through the secure client portal. Do not send them by ordinary "
                       "email, text message or social media: those are not secure enough for Social Security "
                       "numbers and account details. Clear phone photos are fine if every corner of the form "
                       "can be read.",
                       "Paper documents can be dropped off at the office during opening hours. The firm scans "
                       "them into your portal folder and hands the originals back.",
                   ]),
                   ("How the firm confirms who you are", Bullets([
                       "The client portal uses two-step sign-in.",
                       "At a first meeting, each adult on the return shows a photo ID.",
                       "Before discussing a return by phone, the firm asks questions only the client can answer, "
                       "and it never asks for a full password.",
                   ])),
                   ("Signing your return electronically", "When the return is ready, you review it in the client "
                                                          "portal and sign the e-file authorization with an "
                                                          "electronic signature. The firm files the return only "
                                                          "after it is signed, and the signed copy stays in your "
                                                          "portal folder."),
                   ("How long the firm keeps your documents", "The firm keeps the documents you send and its "
                                                              "working papers for at least three years after the "
                                                              "return is filed, and copies of filed returns for "
                                                              "seven years. After that, files are destroyed "
                                                              "securely."),
                   ("Who sees your information", "Only the staff preparing or reviewing your return, and the "
                                                 "taxing authorities the return is filed with. The firm does not "
                                                 "sell client information."),
               ]),
        workbook(slug="key-dates-amounts", name="Tax Year Key Dates and Amounts.xlsx",
                 title="Tax Year Key Dates and Amounts", owner=PREPARERS, modified="2026-11-19T08:40:00Z",
                 sheets=[
                     Sheet("Key dates", "Key dates for the filing season",
                           ["When a date falls on a weekend or holiday, it moves to the next business day.",
                            "State dates differ by state: a tax preparer can confirm the dates for your state."],
                           [Table(["Date", "What happens", "Who it applies to"], [
                               ["April 15, 2026", "First estimated tax payment for tax year 2026",
                                "People with income that has no tax withheld"],
                               ["June 15, 2026", "Second estimated tax payment for tax year 2026",
                                "People with income that has no tax withheld"],
                               ["September 15, 2026", "Third estimated tax payment for tax year 2026",
                                "People with income that has no tax withheld"],
                               ["January 15, 2027", "Fourth estimated tax payment for tax year 2026",
                                "People with income that has no tax withheld"],
                               ["End of January 2027", "W-2 forms and most 1099 forms arrive", "Everyone"],
                               ["March 2027", "Schedule K-1 forms often arrive",
                                "Partners, trust beneficiaries and some investors"],
                               ["March 31, 2027", "Upload documents to the client portal for an on-time filing",
                                "Clients of the firm"],
                               ["April 15, 2027", "Federal individual return and any tax owed for tax year 2026 "
                                                  "due; last day to request an extension with Form 4868",
                                "Everyone who files"],
                               ["October 15, 2027", "Extended filing date for tax year 2026 returns",
                                "People who requested an extension"],
                           ], title="Key dates for the filing season", name="KeyDates")]),
                     Sheet("Deduction amounts", "Standard deduction by filing status",
                           ["Higher amounts apply at age 65 or older or if blind: confirm them on IRS.gov."],
                           [Table(["Filing status", "Tax year 2025", "Tax year 2026"], [
                               ["Single", "$15,750", "$16,100"],
                               ["Married filing separately", "$15,750", "$16,100"],
                               ["Married filing jointly", "$31,500", "$32,200"],
                               ["Head of household", "$23,625", "$24,150"],
                           ], title="Standard deduction by filing status", name="DeductionByStatus")]),
                 ]),
    ]
