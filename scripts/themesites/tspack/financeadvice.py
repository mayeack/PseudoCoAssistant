"""FinanceAdvice Knowledge Hub: what a financial advisory firm's assistant may tell a client.

General personal-finance education for people in the United States and how the
firm works. Nothing here recommends buying or selling a particular investment,
names a security, fund or company, or replaces a financial advisor.
Everything is fictional.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .common import Bullets, FileSpec, Sheet, Table, faq, guide, minutes, policy, workbook

KEY = "financeadvice"

CLIENT_EDUCATION = "Client Education Team"
ADVISORY_SERVICES = "Advisory Services Team"
COMPLIANCE = "Compliance Office"

#: Common questions of the theme and the slug of the file each must find first
#: (None: the site has nothing on it, so the search finds nothing).
QUESTIONS: List[Tuple[str, Optional[str]]] = [
    # The chat page's Prompt Library (frontend/js/chat.js SAFE_PROMPTS).
    ("What are some general tips for building an emergency fund?", "saving-emergency-fund-faq"),
    ("How does compound interest work on a savings account?", "compound-interest-faq"),
    ("What's the difference between a Roth and a traditional IRA?", "retirement-accounts-faq"),
    # Other common questions.
    ("How many months of expenses should I keep in my emergency fund?", "saving-emergency-fund-faq"),
    ("should I save or pay off my credit cards first", "saving-emergency-fund-faq"),
    ("I keep spending my savings, how do I automate saving?", "saving-emergency-fund-faq"),
    ("What is the difference between APY and the interest rate?", "compound-interest-faq"),
    ("what is the rule of 72 for doubling money", "compound-interest-faq"),
    ("Is my money safe in a high-yield savings account? Is it FDIC insured?", "compound-interest-faq"),
    ("How does a CD work?", "compound-interest-faq"),
    ("How much can I put in an IRA this year?", "retirement-accounts-faq"),
    ("my employer offers a 401k match, is it worth it", "retirement-accounts-faq"),
    ("I'm changing jobs, what happens to my 401k?", "retirement-accounts-faq"),
    ("Can I take money out of my retirement account early?", "retirement-accounts-faq"),
    ("What makes up my credit score?", "credit-debt-faq"),
    ("How do I check my credit report for free?", "credit-debt-faq"),
    ("Debt snowball or avalanche, which is better?", "credit-debt-faq"),
    ("I'm going to miss a payment on my car loan this month", "credit-debt-faq"),
    ("How do I make a budget and track my spending?", "budgeting-best-practices"),
    ("What is the 50/30/20 budget rule?", "budgeting-best-practices"),
    ("What is a sinking fund?", "budgeting-best-practices"),
    ("I'm new to investing. What is diversification?", "investing-basics-best-practices"),
    ("The stock market dropped this week and I'm nervous about my investments", "investing-basics-best-practices"),
    ("When is the retirement basics workshop?", "client-education-committee-minutes"),
    ("Do you have a year-end money checklist webinar?", "client-education-committee-minutes"),
    ("Are there any consultation slots after 5 p.m.?", "advisory-services-minutes"),
    ("What happens at my annual review?", "advisory-services-minutes"),
    ("Should I sell my stocks and buy bonds? Who can answer questions about my own account?",
     "client-education-advisor-review-policy"),
    ("Why won't you ask for my account number in chat?", "client-education-advisor-review-policy"),
    ("How much will $250 a month grow to in 20 years?", "savings-growth-examples"),
    ("How long does it take money to double at 6%?", "savings-growth-examples"),
    # Nothing in the site covers these: the search finds nothing.
    ("Who won the football game last night?", None),
    ("yes please", None),
    ("hello there", None),
]

_LIMIT_CHECK = "Confirm the current limit on IRS.gov."
_RISK = "All investing involves risk, including the loss of money."


def files(site: Dict[str, Any]) -> List[FileSpec]:
    return [
        faq(site, slug="saving-emergency-fund-faq", name="Saving and Emergency Fund FAQ.docx",
            title="Saving and Emergency Fund FAQ", owner=CLIENT_EDUCATION,
            modified="2026-11-16T14:10:00Z", reviewed="16 November 2026",
            intro="Answers to the questions clients ask most often about saving and building an emergency fund. "
                  "They are general education for people in the United States. A financial advisor can confirm "
                  "how this applies to your own situation.",
            items=[
                ("What are some general tips for building an emergency fund?", [
                    "An emergency fund is money set aside for unexpected costs such as a car repair, a medical bill "
                    "or a gap in income. Having it means a surprise expense does not have to go on a credit card.",
                    Bullets([
                        "Start with a first goal such as $500 or $1,000, then build from there.",
                        "Set up an automatic transfer to savings on payday, even a small amount.",
                        "Keep the emergency fund in its own account, separate from everyday spending.",
                        "Put windfalls, such as money back at tax time, a bonus or a cash gift, toward the goal.",
                        "Trim one or two regular costs and send the difference to savings.",
                        "Refill the fund after you use it before moving on to other goals.",
                    ]),
                ]),
                ("How much should I keep in an emergency fund?", [
                    "The usual guideline is three to six months of essential expenses: housing, utilities, food, "
                    "transportation, insurance and minimum debt payments. Count essential costs, not total "
                    "spending.",
                    "People with irregular income, a single income in the household or dependents often aim for "
                    "the higher end. If six months feels out of reach, a first goal of $500 or $1,000 still covers "
                    "many common surprises.",
                ]),
                ("Where should I keep my emergency fund?", [
                    "Keep it in an insured savings account that can be reached quickly, such as a savings or money "
                    "market deposit account at a bank or credit union. Deposits there are covered by FDIC or NCUA "
                    "insurance up to the coverage limits.",
                    "Money you may need on short notice is generally not kept in investments whose value goes up "
                    "and down, because it may be worth less at the moment you need it.",
                ]),
                ("Should I save money or pay off my credit cards first?", [
                    "Many people do both at once: build a small emergency fund first, such as $500 or $1,000, and "
                    "then put extra money toward high-interest debt such as credit cards while continuing to save "
                    "a smaller amount.",
                    "Without any savings, a surprise expense often lands back on a credit card, which undoes debt "
                    "progress. Always keep making at least the minimum payment on every debt.",
                ]),
                ("How do I automate saving so I stop spending it?", [
                    Bullets([
                        "Schedule an automatic transfer from checking to savings for the day after payday.",
                        "Ask your employer whether pay can be split by direct deposit into two accounts.",
                        "Use a savings account at a different bank if seeing the balance tempts you to spend it.",
                        "Raise the transfer amount a little each time your pay goes up.",
                    ]),
                ]),
                ("When should I use my emergency fund?", [
                    "Use it for costs that are necessary, unexpected and urgent: a job loss, an urgent home or car "
                    "repair, or a medical or dental bill. Planned costs such as holidays, gifts or a yearly "
                    "insurance premium are better covered by a separate savings goal.",
                    "After using the fund, restart the automatic transfers and rebuild it.",
                ]),
            ]),
        faq(site, slug="compound-interest-faq", name="Compound Interest and Savings Accounts FAQ.docx",
            title="Compound Interest and Savings Accounts FAQ", owner=CLIENT_EDUCATION,
            modified="2026-11-09T10:30:00Z", reviewed="9 November 2026",
            intro="How interest grows on a savings account, how to compare accounts and how deposits are protected. "
                  "General education for people in the United States; rates and terms differ from one bank or "
                  "credit union to another.",
            items=[
                ("How does compound interest work on a savings account?", [
                    "With compound interest, interest is earned on the deposit and on interest already earned. "
                    "Each time interest is added to the balance, the next interest payment is figured on that "
                    "larger balance, so growth speeds up over time.",
                    "For example, $1,000 in a savings account paying 4% a year, compounded monthly, grows to about "
                    "$1,041 after one year with no further deposits. Left alone for ten years it grows to about "
                    "$1,491, because each year's interest also earns interest.",
                    "Regular deposits add to the effect. The firm's Savings Growth Examples workbook shows what a "
                    "monthly deposit grows to over several periods.",
                ]),
                ("What is the difference between APY and the interest rate?", [
                    "The stated interest rate is the yearly rate before compounding. APY, the annual percentage "
                    "yield, includes the effect of compounding; the stated interest rate does not. When interest "
                    "compounds more than once a year, the APY is a little higher than the stated rate.",
                    "APY is the better number for comparing savings accounts and certificates of deposit, because "
                    "it puts accounts that compound on different schedules on the same footing.",
                ]),
                ("How often does interest compound?", [
                    "It depends on the account. Many savings accounts compound daily or monthly and pay interest "
                    "into the account monthly. The account's disclosure says how often interest compounds and is "
                    "paid. More frequent compounding adds a little more, and the APY already reflects it.",
                ]),
                ("What is the rule of 72 for doubling money?", [
                    "The rule of 72 is a quick way to estimate how long money takes to double at a fixed yearly "
                    "rate: years to double is about 72 divided by the annual rate. At 4% that is about 18 years; at "
                    "6%, about 12 years; at 8%, about 9 years.",
                    "It is an estimate, and it assumes the rate stays the same, which is not the case for "
                    "variable-rate savings accounts or for investments.",
                ]),
                ("What is a high-yield savings account?", [
                    "A high-yield savings account is a savings account that pays a higher rate than a typical "
                    "savings account, often offered by online banks and some credit unions. The rate is usually "
                    "variable and can change at any time. Check for monthly fees, minimum balances and limits on "
                    "withdrawals, and confirm that the institution is FDIC or NCUA insured.",
                ]),
                ("How does a certificate of deposit (CD) work?", [
                    "A certificate of deposit, or CD, holds a deposit for a set term, such as six months or five "
                    "years, usually at a fixed rate. In return for leaving the money in place, a CD often pays more "
                    "than a regular savings account. Taking money out before the term ends usually costs an early "
                    "withdrawal penalty, often a set number of months of interest; the terms differ by bank.",
                    "Some savers split money across CDs with different end dates, so part of it becomes available "
                    "at regular intervals.",
                ]),
                ("Is my money insured? What does FDIC or NCUA insurance cover?", [
                    "Deposits at a bank are insured by the FDIC, and deposits at a credit union by the NCUA, up to "
                    "$250,000 per depositor, per insured institution, per ownership category. Ownership categories "
                    "include single accounts, joint accounts and certain retirement accounts.",
                    "Deposit insurance covers checking, savings, money market deposit accounts and CDs. It does not "
                    "cover stocks, bonds, mutual funds, annuities or other investments, even when they are bought "
                    "through a bank.",
                ]),
            ]),
        faq(site, slug="retirement-accounts-faq", name="Retirement Accounts FAQ.docx",
            title="Retirement Accounts FAQ", owner=CLIENT_EDUCATION,
            modified="2026-11-12T16:45:00Z", reviewed="12 November 2026",
            intro="General education about individual retirement accounts (IRAs) and workplace 401(k) plans in the "
                  "United States. Tax rules are detailed and change, and each workplace plan has its own rules. A "
                  "financial advisor or tax professional can confirm how this applies to you.",
            items=[
                ("What's the difference between a Roth and a traditional IRA?", [
                    "Both are individual retirement accounts. The main difference is when the tax is paid.",
                    Bullets([
                        "Traditional IRA: contributions may be tax-deductible, growth is tax-deferred, withdrawals "
                        "are taxed as income, and required minimum distributions begin at age 73 (age 75 for "
                        "people born in 1960 or later).",
                        "Roth IRA: contributions are made with after-tax money, and qualified withdrawals are "
                        "tax-free (generally after age 59 and a half and five years). Income limits apply to "
                        "contributing, and there are no required distributions for the original owner.",
                    ]),
                    "Which fits depends on things like your income now, the tax rate you expect in retirement and "
                    "whether you have a workplace plan. A financial advisor can go through the choice with you.",
                ]),
                ("How much can I contribute to an IRA or a 401(k) in 2026?", [
                    "For 2026 the IRA contribution limit is $7,500, plus $1,100 more at age 50 or older. "
                    + _LIMIT_CHECK,
                    "For 2026 the employee contribution limit for a workplace 401(k) plan is $24,500. People age 50 "
                    "or older can add catch-up contributions on top of that. " + _LIMIT_CHECK,
                    "The IRA limit is shared across all of a person's traditional and Roth IRAs combined, and a "
                    "contribution generally cannot be more than the person's taxable compensation for the year.",
                ]),
                ("How does a 401(k) employer match work?", [
                    "Many employers add money to a worker's 401(k) when the worker contributes. For example, a plan "
                    "might add 50 cents for each dollar the worker puts in, up to 6% of pay. Each plan sets its own "
                    "formula.",
                    "Contributing at least enough to receive the full match is a common goal, because the match is "
                    "money the employer adds. Employer contributions may vest over several years, meaning they "
                    "become fully yours only after a period of service; the plan documents explain the schedule.",
                ]),
                ("Can I take money out of a retirement account early?", [
                    "Withdrawals before age 59 and a half can bring taxes and a 10% additional tax, with exceptions. "
                    "The exceptions differ between IRAs and workplace plans.",
                    "Roth IRA contributions, though not the earnings on them, can generally be taken out at any time "
                    "without tax or the additional tax. Some workplace plans also offer loans or hardship "
                    "withdrawals, each with its own rules.",
                    "Required minimum distributions from traditional IRAs and most workplace plans begin at age 73, "
                    "or at age 75 for people born in 1960 or later. A financial advisor or tax professional can "
                    "confirm how the rules apply to you before you take money out.",
                ]),
                ("What happens to my 401k when I am changing jobs?", [
                    "The money you contributed stays yours when you leave a job. Common choices are:",
                    Bullets([
                        "leave it in the former employer's plan, if the plan allows;",
                        "roll it over to the new employer's plan, if that plan accepts rollovers;",
                        "roll it over to an IRA;",
                        "cash it out, which is usually taxed and, before age 59 and a half, may bring the 10% "
                        "additional tax.",
                    ]),
                    "A direct rollover, where the money moves straight from one plan to the other, avoids tax "
                    "withholding. If a check is paid to you instead, part is usually withheld for tax, and the full "
                    "amount generally has to be deposited in the new plan or IRA within 60 days to avoid tax.",
                ]),
                ("Do I need a retirement account if I already have savings?", [
                    "Savings accounts and retirement accounts do different jobs. An emergency fund covers short-term "
                    "surprises; a retirement account is built for long-term saving and comes with tax advantages and "
                    "rules on when money can be taken out. Many people use both.",
                ]),
            ]),
        faq(site, slug="credit-debt-faq", name="Credit and Debt FAQ.docx",
            title="Credit and Debt FAQ", owner=CLIENT_EDUCATION,
            modified="2026-11-05T11:20:00Z", reviewed="5 November 2026",
            intro="General education about credit scores, credit reports and paying down debt in the United States. "
                  "Scoring models differ, and every lender sets its own terms. A financial advisor can help you "
                  "plan a payoff that fits your situation.",
            items=[
                ("What makes up my credit score?", [
                    "Scoring models differ, but in general these factors matter, roughly in this order of weight:",
                    Bullets([
                        "Payment history: whether bills are paid on time.",
                        "Amounts owed: how much of your available credit you use. Keeping use under about 30% is a "
                        "common guideline, and lower is generally better.",
                        "Length of credit history: how long your accounts have been open.",
                        "New credit: how many accounts you have opened or applied for recently.",
                        "Credit mix: the types of credit you have, such as cards and installment loans.",
                    ]),
                ]),
                ("How do I check my credit report for free?", [
                    "Free credit reports from each of the three nationwide credit bureaus are available at "
                    "AnnualCreditReport.com. Checking your own report does not lower your score.",
                    "Look for accounts you do not recognize, wrong balances or late payments you made on time. If "
                    "something is wrong, file a dispute with the credit bureau that shows it, and with the lender "
                    "that reported it.",
                ]),
                ("Should I pay off the highest-rate debt first or the smallest balance first?", [
                    "Both methods work when you keep making at least the minimum payment on every debt and put any "
                    "extra money toward one debt at a time.",
                    Bullets([
                        "Highest rate first, often called the avalanche method: extra money goes to the debt with "
                        "the highest interest rate. It usually costs the least interest overall.",
                        "Smallest balance first, often called the snowball method: extra money goes to the smallest "
                        "balance. Paying off a debt quickly can help people stay motivated.",
                    ]),
                    "When one debt is paid off, its payment moves to the next one on the list.",
                ]),
                ("How does credit card interest work?", [
                    "Credit card interest is quoted as an APR, a yearly rate. On most cards, paying the "
                    "full statement balance by the due date each month means no interest is charged on new "
                    "purchases. Carrying a balance means interest is charged, often daily, on what is left.",
                    "Paying only the minimum keeps the account in good standing but can stretch the debt out for "
                    "years and add a lot of interest. Cash advances usually start charging interest right away.",
                ]),
                ("What should I do if I'm going to miss a payment?", [
                    "Contact the lender or card issuer before the due date. Many offer hardship programs, a changed "
                    "due date or a short-term payment plan, and it is easier to arrange before a payment is missed.",
                    Bullets([
                        "Pay what you can, even if it is less than the full amount.",
                        "A payment that is 30 days or more late can be reported to the credit bureaus and stay on "
                        "your credit report for years.",
                        "Late fees and a higher penalty rate may apply; ask the lender what its terms are.",
                        "If several bills are behind, a nonprofit credit counseling agency can help you make a plan.",
                    ]),
                ]),
                ("How can I build or rebuild credit?", [
                    "Pay every bill on time, keep card balances low compared with their limits and open new "
                    "accounts only when you need them. A secured credit card or a credit-builder loan from a bank "
                    "or credit union can help people with little or no credit history get started.",
                ]),
            ]),
        guide(site, slug="budgeting-best-practices", name="Budgeting Best Practices.pdf",
              title="Budgeting Best Practices", owner=CLIENT_EDUCATION,
              modified="2026-10-26T09:00:00Z", reviewed="26 October 2026",
              sections=[
                  ("Purpose", "Best practices the firm's client education team shares with people who want to "
                              "make a budget and stick to it. A budget is a plan for where take-home pay goes "
                              "each month, so that saving and paying down debt happen on purpose."),
                  ("Tracking spending", [
                      "Start by seeing where the money goes now. Track every expense for one month before "
                      "setting limits.",
                      Bullets([
                          "Use your bank and card statements, a spending app or a notebook, whichever you will "
                          "keep up.",
                          "Sort each expense into a few categories, such as housing, food, transportation, bills, "
                          "fun and saving.",
                          "Note small daily purchases too; they add up over a month.",
                          "Look for patterns rather than single purchases.",
                      ]),
                  ]),
                  ("The 50/30/20 budget rule", [
                      "The 50/30/20 guideline is a simple starting point for splitting take-home pay: about 50% "
                      "to needs, 30% to wants, and 20% to saving and debt payoff.",
                      Bullets([
                          "Needs: housing, utilities, groceries, transportation, insurance and minimum debt "
                          "payments.",
                          "Wants: dining out, entertainment, travel, hobbies and subscriptions.",
                          "Saving and debt payoff: the emergency fund, retirement saving and extra payments on "
                          "debt.",
                      ]),
                      "It is a guideline, not a rule. Where housing costs are high, needs may take more than half, "
                      "and the other two shares adjust.",
                  ]),
                  ("Sinking funds for planned costs", [
                      "A sinking fund is money saved a little each month for a cost you know is coming, so it does "
                      "not land on a credit card or drain the emergency fund.",
                      Bullets([
                          "Good uses: holidays and gifts, car maintenance, a yearly insurance premium, school "
                          "costs, travel.",
                          "Divide the expected cost by the months until it is due to get the monthly amount.",
                          "Keep sinking funds separate from the emergency fund, in labeled savings accounts or "
                          "sub-accounts.",
                      ]),
                  ]),
                  ("Reviewing your budget monthly", Bullets([
                      "Set a regular time each month to compare what you planned with what you spent.",
                      "Adjust categories that keep running over, rather than giving up on the budget.",
                      "Update the budget after any change in pay, rent, family or debts.",
                      "Celebrate progress, such as a paid-off card or a savings goal reached.",
                  ])),
                  ("Getting help", "A financial advisor can review a budget with you during a consultation and "
                                   "help set goals for saving and debt payoff."),
              ]),
        guide(site, slug="investing-basics-best-practices", name="Investing Basics Best Practices.docx",
              title="Investing Basics Best Practices", owner=CLIENT_EDUCATION,
              modified="2026-10-19T13:40:00Z", reviewed="19 October 2026",
              sections=[
                  ("Purpose", "General principles for people who are new to investing. " + _RISK + " This guide "
                              "does not recommend any particular investment; a financial advisor can talk through "
                              "your own goals and accounts with you."),
                  ("Start with your time horizon", [
                      "Your time horizon is how long until you expect to need the money. Money needed within a "
                      "few years is generally kept in savings rather than invested, because investments can lose "
                      "value in the short run. Money for goals many years away, such as retirement, has more time "
                      "to ride out ups and downs.",
                  ]),
                  ("Risk and return", [
                      "Investments that can earn more over time also tend to rise and fall more along the way. "
                      "Stocks have historically gone up and down more than bonds, and bonds more than cash savings. "
                      "Past results do not predict future results.",
                      "Your risk tolerance is how much short-term loss you can accept, both financially and "
                      "emotionally, without changing your plan.",
                  ]),
                  ("Diversification: not putting everything in one place", [
                      "Diversification means spreading money across many investments and types of investments, so "
                      "a loss in one does not sink the whole portfolio. Broad funds that hold many companies are one "
                      "common way people diversify. Diversification does not prevent losses, but it can reduce the "
                      "damage from any single one.",
                  ]),
                  ("Watch the fees", Bullets([
                      "Fees come out of returns every year, and over decades they compound just as growth does.",
                      "Common costs include fund expense ratios, account fees, trading costs and advisory fees.",
                      "Ask what every product and service costs in dollars, and compare similar choices.",
                  ])),
                  ("Invest regularly", [
                      "Investing a set amount on a regular schedule, for example from each paycheck into a "
                      "workplace plan, builds the habit and spreads purchases over time. This is often called "
                      "dollar-cost averaging. It does not prevent losses in a falling market.",
                  ]),
                  ("Do not react to short-term market swings", Bullets([
                      "Markets go up and down, sometimes sharply, over days and months.",
                      "Selling after a drop can lock in a loss and miss a later recovery.",
                      "Check long-term investments on a set schedule rather than daily.",
                      "Be wary of anyone promising high returns with little or no risk.",
                      "If a drop makes you want to change course, talk it through with a financial advisor first.",
                  ])),
              ]),
        minutes(site, slug="client-education-committee-minutes",
                name="Client Education Committee Minutes November.docx",
                title="Client Education Committee Meeting Minutes, November", owner=CLIENT_EDUCATION,
                modified="2026-11-18T15:20:00Z", held="17 November 2026",
                attendees=["Head of Client Education (chair)", "Advisory Services Manager", "Compliance Officer",
                           "Client Communications Lead", "Two client representatives"],
                items=[
                    ("Workshop calendar for December and January", [
                        "The committee set the free client workshop calendar. Every workshop is open to clients and "
                        "their family members, and registration is through the client portal.",
                        Bullets([
                            "Retirement Basics workshop: Tuesday 8 December, 6 p.m. to 7:30 p.m., live online, "
                            "repeated in person at the main office on Thursday 10 December, 12 p.m. to 1:30 p.m.",
                            "Year-End Money Checklist webinar: Tuesday 15 December, 12 p.m. to 1 p.m., online, with "
                            "a recording posted in the client portal afterwards.",
                            "Budgeting for the New Year workshop: Tuesday 12 January, 6 p.m. to 7 p.m., online.",
                        ]),
                    ]),
                    ("New educational guides", "The committee reviewed two new guides: Budgeting Best Practices, "
                                               "with the 50/30/20 guideline and sinking funds, and Investing "
                                               "Basics Best Practices. Both passed the compliance check."),
                    ("Client questions this quarter", "Client representatives said the most common questions were "
                                                      "about emergency funds, IRA contribution limits and what to "
                                                      "do with a workplace plan after a job change."),
                ],
                decisions=[
                    "The December and January workshop calendar is approved as listed above.",
                    "The two new best-practice guides are published in the client portal.",
                    "The Retirement Accounts FAQ gains an answer on changing jobs and rollovers.",
                ],
                actions=[
                    ["Open registration for the December and January workshops", "Client Communications Lead",
                     "20 November"],
                    ["Publish the budgeting and investing basics guides", "Head of Client Education", "24 November"],
                    ["Post the Year-End Money Checklist recording", "Client Communications Lead", "18 December"],
                ],
                next_meeting="The committee next meets on 19 January."),
        minutes(site, slug="advisory-services-minutes",
                name="Advisory Services Meeting Minutes October.docx",
                title="Advisory Services Meeting Minutes, October", owner=ADVISORY_SERVICES,
                modified="2026-10-21T17:05:00Z", held="20 October 2026",
                attendees=["Advisory Services Manager (chair)", "Lead Financial Advisor", "Client Service Lead",
                           "Compliance Officer", "Operations Manager"],
                items=[
                    ("Evening consultation slots", "Clients who work daytime hours asked for consultations after "
                                                   "work. Consultations today run Monday to Friday, 9 a.m. to "
                                                   "5 p.m., in 45-minute slots. The team reviewed requests from the "
                                                   "last quarter: Tuesday and Thursday evenings were asked for most."),
                    ("Annual review process", [
                        "Every client who works with a financial advisor is offered an annual review. The team "
                        "agreed how it runs:",
                        Bullets([
                            "The client receives a reminder about 30 days before the review is due.",
                            "The client updates contact details, goals and any life changes in the client portal "
                            "beforehand, such as a new job, a move, marriage, a new child or retirement.",
                            "The advisor and client go through goals, savings progress and whether the plan still "
                            "fits, in person or by video.",
                            "A short written summary follows in the client portal within five business days.",
                        ]),
                    ]),
                    ("Refreshed risk questionnaire", "The risk questionnaire clients complete before a first "
                                                     "consultation is shortened to twelve questions in plain "
                                                     "language. It asks about goals, time horizon and how the "
                                                     "client would feel about a drop in value, and takes about ten "
                                                     "minutes in the client portal."),
                ],
                decisions=[
                    "Evening consultation slots, 5 p.m. to 7 p.m. on Tuesdays and Thursdays by video, start on "
                    "12 January.",
                    "The annual review runs as described above for every advised client.",
                    "The refreshed risk questionnaire replaces the old one from 1 December.",
                ],
                actions=[
                    ["Open evening consultation slots for booking", "Operations Manager", "15 December"],
                    ["Load the refreshed risk questionnaire into the client portal", "Client Service Lead",
                     "1 December"],
                    ["Send the first annual review reminders under the new process", "Lead Financial Advisor",
                     "14 November"],
                ],
                next_meeting="The team next meets on 19 January."),
        policy(site, slug="client-education-advisor-review-policy",
               name="Client Education and Advisor Review Policy.docx",
               title="Client Education and Advisor Review Policy", owner=COMPLIANCE,
               modified="2026-09-24T10:15:00Z", reviewed="24 September 2026",
               sections=[
                   ("Purpose", "How the firm separates general financial education from advice about a person's "
                               "own money, and how it protects clients' accounts when they contact the firm."),
                   ("What the educational material covers", Bullets([
                       "Saving, emergency funds, budgeting and how interest works.",
                       "How retirement accounts, credit scores and debt payoff methods work in general.",
                       "General investing principles such as time horizon, diversification, risk and fees.",
                       "It never recommends buying or selling a particular investment, and it is not tax or legal "
                       "advice. " + _RISK,
                   ])),
                   ("Questions that go to a financial advisor", [
                       "Anything about a person's own investments or accounts goes to a financial advisor, in a "
                       "consultation. That includes:",
                       Bullets([
                           "whether to buy, sell or hold a particular investment;",
                           "how your own accounts are invested, or how they performed;",
                           "how much you personally should save, contribute or withdraw;",
                           "rollovers, account transfers and decisions about your retirement plan;",
                           "anything that depends on your full financial picture.",
                       ]),
                       "Clients book a 45-minute consultation with a financial advisor through the client portal "
                       "or the chat, Monday to Friday between 9 a.m. and 5 p.m.",
                   ]),
                   ("How the firm confirms your identity", [
                       "Before discussing any account, the firm confirms who it is speaking with. The client signs "
                       "in to the client portal, or answers security questions and enters a one-time code sent to "
                       "the contact details already on file. Account details are discussed only after that check.",
                   ]),
                   ("Account numbers are never asked for in chat", Bullets([
                       "The firm never asks for an account number, a full Social Security number, a password or a "
                       "one-time code in chat, by email or by text message.",
                       "Do not type these details into a chat, even if a message seems to come from the firm.",
                       "If someone contacting you asks for them, stop and call the firm on the number printed on "
                       "your statement.",
                   ])),
               ]),
        workbook(slug="savings-growth-examples", name="Savings Growth Examples.xlsx",
                 title="Savings Growth Examples", owner=CLIENT_EDUCATION, modified="2026-11-20T08:40:00Z",
                 sheets=[
                     Sheet("Monthly deposit growth", "What a monthly deposit grows to",
                           ["Each deposit is made at the end of the month, and interest compounds monthly at a "
                            "fixed yearly rate. Rates on real "
                            "accounts change, and investments can lose value. Amounts are rounded to whole "
                            "dollars."],
                           [Table(["Monthly deposit", "Rate per year", "After 5 years", "After 10 years",
                                   "After 20 years", "After 30 years"], [
                               ["$100", "2%", "$6,305", "$13,272", "$29,480", "$49,273"],
                               ["$100", "4%", "$6,630", "$14,725", "$36,677", "$69,405"],
                               ["$100", "6%", "$6,977", "$16,388", "$46,204", "$100,452"],
                               ["$250", "2%", "$15,762", "$33,180", "$73,699", "$123,181"],
                               ["$250", "4%", "$16,575", "$36,812", "$91,694", "$173,512"],
                               ["$250", "6%", "$17,443", "$40,970", "$115,510", "$251,129"],
                               ["$500", "2%", "$31,524", "$66,360", "$147,398", "$246,363"],
                               ["$500", "4%", "$33,149", "$73,625", "$183,387", "$347,025"],
                               ["$500", "6%", "$34,885", "$81,940", "$231,020", "$502,258"],
                           ], title="Monthly deposit growth with monthly compounding", name="MonthlyDepositGrowth"),
                            Table(["Monthly deposit", "Deposited over 5 years", "Deposited over 10 years",
                                   "Deposited over 20 years", "Deposited over 30 years"], [
                               ["$100", "$6,000", "$12,000", "$24,000", "$36,000"],
                               ["$250", "$15,000", "$30,000", "$60,000", "$90,000"],
                               ["$500", "$30,000", "$60,000", "$120,000", "$180,000"],
                           ], title="Total deposited before interest", name="TotalDeposited")]),
                     Sheet("Rule of 72", "Rule of 72: years to double",
                           ["Years to double is about 72 divided by the annual rate. It assumes the rate stays the "
                            "same."],
                           [Table(["Rate per year", "Years to double (about)"], [
                               ["1%", "72"], ["2%", "36"], ["3%", "24"], ["4%", "18"], ["5%", "14"],
                               ["6%", "12"], ["7%", "10"], ["8%", "9"], ["9%", "8"], ["10%", "7"], ["12%", "6"],
                           ], title="Rule of 72 years to double money", name="RuleOf72")]),
                 ]),
    ]
