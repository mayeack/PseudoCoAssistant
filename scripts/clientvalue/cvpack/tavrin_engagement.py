"""Tavrin: the Engagement library (statement of work, status reports,
steering committee minutes, RAID log)."""
from __future__ import annotations

from types import SimpleNamespace
from typing import List

from .corvane_engagement import _money, fee_rows, invoiced
from .model import Bullets, Document, FileSpec, Section, Sheet, Table, Workbook


def statement_of_work(c: SimpleNamespace, label: str) -> Document:
    e, p, f = c.engagement, c.people, c.f
    deliverables = Table(["Ref", "Deliverable", "Due"], [[d[0], d[1], d[2]] for d in e["deliverables"]],
                         title="Deliverables")
    team = Table(["Name", "Role", "Time on the engagement"], [
        [p["partner"], "Engagement partner; pricing practice lead", "1 day a week"],
        [p["manager"], "Engagement manager", "Full time"],
        [p["supply"], "Supply chain lead", "Full time from 1 July 2026"],
        [p["analyst"], "Analyst", "Full time"],
    ], title=f"{c.firm} team")
    return Document(f"Statement of Work: {e['name']}",
                    [("Client", c.name), ("Sensitivity", label), ("Engagement code", e["code"]),
                     ("Parties", f"{c.name} and {c.firm}"), ("Signed", "2 April 2026"),
                     ("Term", f"{e['start']} to {e['end']}")], [
        Section("1. Purpose", [
            f"{c.short} gross margin fell during {f.FY}. {c.firm} will help {c.short} recover it through two "
            f"workstreams: pricing and trade terms, and supply chain cost. This statement of work sets out the "
            f"scope, deliverables, team, fees and governance."]),
        Section("2. Scope", [Bullets([
            "Workstream A, pricing and trade terms: margin diagnostic, trade terms reset, the January 2027 "
            "price increase and its realisation.",
            "Workstream B, supply chain cost: logistics tender strategy, packaging supply contracts, a cost "
            "baseline and a savings tracker.",
            "Reformulation and pack planning for the UK & Ireland sugar levy changes of April 2027.",
        ]), "Out of scope: Asia, capital projects and organisation design."]),
        Section("3. Deliverables", [deliverables,
            f"Workstream A deliverables are accepted by {p['pricing']}; workstream B deliverables by "
            f"{p['coo']}."]),
        Section("4. Term", [
            f"The engagement starts on {e['start']} and ends on {e['end']}. Any extension must be agreed in "
            f"writing by 29 January 2027."]),
        Section("5. Team", [team,
            f"The client sponsor is {p['cfo']}, Chief Financial Officer. Governance is run by {p['pmo']}, Head "
            f"of the Programme Management Office."]),
        Section("6. Fees", [
            f"The fee is fixed at {_money(c, e['fee'])}, invoiced on the milestones below. Expenses are charged "
            f"at cost and capped at 10% of the fee. Invoices are payable within 60 days.",
            Table(["Milestone", "Trigger", "Share of fee", "Amount"], fee_rows(c), title="Payment milestones"),
            f"The supply chain savings target is {f.m(c.savings_run_rate)} of run-rate savings by the end of "
            f"FY28. The share that falls in {f.NFY} is set in the client's own budget for that year. The fee is not contingent "
            f"on savings."]),
        Section("7. Governance", [
            f"A steering committee chaired by {p['cfo']} meets every four weeks. {c.firm} issues a status "
            f"report every second Thursday."]),
        Section("8. Assumptions", [Bullets([
            "Each cost centre supplies cost data within fifteen working days of a request.",
            "Customer scan data is available for the UK & Ireland and Continental Europe.",
            f"Customer positions and walk-away prices are shared only with named members of the {c.firm} team.",
        ])]),
    ])


def status_report(c: SimpleNamespace, label: str, number: int) -> Document:
    e, p, f = c.engagement, c.people, c.f
    first = number == 15
    period = "23 October to 5 November 2026" if first else "6 to 19 November 2026"
    issued = "5 November 2026" if first else "19 November 2026"
    d4 = "At risk; two cost centres have not supplied cost data" if first else "Late; reforecast to 4 December 2026"
    milestones = Table(["Ref", "Deliverable", "Due", "Status"], [
        [d[0], d[1], d[2], d4 if d[0] == "D4" else d[3]] for d in e["deliverables"]], title="Deliverables")
    billed = invoiced(c, 4)
    if first:
        progress = [
            "Price increase: letters issued to all customers on 2 November. Caddow Cash & Carry will sign in "
            "full on 6 November.",
            "Freight tender: seven carriers shortlisted; offers due 4 December.",
            "Savings tracker: cost data received from five of seven cost centres.",
        ]
        ahead = [
            "Get the outstanding cost data from the two remaining cost centres.",
            "Prepare the steering committee paper for 10 November.",
            "First negotiation round with Pennick & Vale on 9 November.",
        ]
        issues = [
            "Two cost centres have missed the cost data deadline twice. Without them the savings baseline "
            "(D4, due 13 November) cannot be completed.",
            "Pennick & Vale has signalled it will reject the increase.",
        ]
        asks = [f"{p['coo']} to instruct the two cost centre managers to supply cost data by 11 November."]
    else:
        progress = [
            "Ostrander Supermarkets signed on 17 November; Steinbrook Markets signs on 20 November. The "
            "signed rates are in the pricing model.",
            "Pennick & Vale countered far below the increase asked and paused promotional slots for January.",
            "Cost data received from the sixth cost centre on 16 November; one is still outstanding.",
            "Packaging review: recommendation to retender can and bottle supply together agreed with operations.",
        ]
        ahead = [
            "Deliver the cost baseline and savings tracker by 4 December.",
            "Board notes the walk-away floors on 3 December; support the meeting of commercial directors "
            "with Pennick & Vale on 8 December.",
            "Third round with Lumaro Hypermarkets on 15 December.",
            "Draft the reformulation and pack plan for the levy (D5, due 15 January 2027).",
        ]
        issues = [
            f"Deliverable D4 is late. {p['cfo']} has said she will not present savings to the board on "
            f"3 December without a signed-off baseline.",
            "First quarter net revenue was below budget, most of it in the UK & Ireland, which raises the "
            "pressure on the price increase. The shortfall by region is on the forecast sheet of the budget and "
            "forecast workbook.",
            f"{p['procurement']} has told the Programme Management Office that procurement will not support "
            f"further supply chain fees after {e['end']} unless they are tied to delivered savings.",
        ]
        asks = [f"{p['coo']} to escalate the last outstanding cost centre.",
                f"{p['cco']} to confirm the walk-away floors for Pennick & Vale and Lumaro Hypermarkets by "
                f"24 November, for the board paper."]
    return Document(f"Status Report {number}: {e['name']}",
                    [("Client", c.name), ("Sensitivity", label), ("Engagement code", e["code"]),
                     ("Period", period), ("Issued", issued),
                     ("Author", f"{p['manager']}, engagement manager, {c.firm}"),
                     ("Overall status", "Amber" if first else "Red for workstream B, green for workstream A")], [
        Section("Summary", [
            ("Pricing is on plan. The savings baseline is at risk because two cost centres have not supplied "
             "cost data." if first else
             "Four customers have agreed the January price increase; Pennick & Vale and Lumaro Hypermarkets "
             "have not. The savings baseline is late and is now forecast for 4 December."),
            f"The engagement ends on {e['end']}. Fees invoiced to date are {_money(c, billed)} of "
            f"{_money(c, e['fee'])}."]),
        Section("Progress this period", [Bullets(progress)]),
        Section("Plan for next period", [Bullets(ahead)]),
        Section("Deliverables", [milestones]),
        Section("Risks and issues", [Bullets(issues)]),
        Section("Decisions and help needed", [Bullets(asks)]),
    ])


def steering_minutes(c: SimpleNamespace, label: str) -> Document:
    e, p, f = c.engagement, c.people, c.f
    actions = Table(["Ref", "Action", "Owner", "Due"], [
        ["A1", "Instruct the two late cost centres to supply cost data", p["coo"], "11 November 2026"],
        ["A2", "Dated recovery plan for the savings baseline", p["manager"], "13 November 2026"],
        ["A3", "Confirm walk-away floors for Pennick & Vale and Lumaro Hypermarkets", p["cco"], "24 November 2026"],
        ["A4", "Board wording on supply chain savings", p["cfo"], "24 November 2026"],
        ["A5", "Options paper on the supply chain workstream after February 2027", p["pmo"], "12 January 2027"],
    ], title="Actions")
    return Document(f"Steering Committee Minutes: {e['name']}, 10 November 2026",
                    [("Client", c.name), ("Sensitivity", label), ("Meeting", "Steering committee 8"),
                     ("Date", "10 November 2026"), ("Chair", f"{p['cfo']}, Chief Financial Officer"),
                     ("Attendees", f"{p['cfo']}, {p['cco']}, {p['coo']}, {p['pricing']}, {p['procurement']}, "
                                   f"{p['logistics']}, {p['pmo']}; {p['partner']}, {p['manager']} and {p['supply']} "
                                   f"({c.firm})"),
                     ("Apologies", p["uki"]), ("Minutes", p["pmo"])], [
        Section("1. Supply chain savings baseline", [
            f"{p['supply']} reported that the cost baseline and savings tracker (D4), due 13 November, will "
            f"be late because two cost centres have not supplied cost data after two requests.",
            f"{p['cfo']} said she was unhappy to learn of the delay three days before the due date and that "
            f"she would not take a savings number to the board on 3 December without a signed-off baseline. "
            f"{p['coo']} said the two finance teams were short-staffed and that he would deal with it himself.",
            "Decision: revised date of 4 December accepted. The board paper will describe the savings target "
            "and not a forecast."]),
        Section("2. January 2027 price increase", [
            f"{p['pricing']} reported that Caddow Cash & Carry signed in full on 6 November and that Ostrander "
            f"Supermarkets is expected to sign within a week. Pennick & Vale rejected the increase at the "
            f"first round on 9 November.",
            f"{p['cco']} said Pennick & Vale would move in the new year. {p['pricing']} said the customer "
            f"could hold out until March and that the downside case should be in the forecast.",
            f"Decision: {p['cco']} to confirm walk-away floors by 24 November, in time for the board paper. "
            f"The board notes them on 3 December."]),
        Section("3. Freight tender and packaging", [
            f"{p['logistics']} confirmed seven carriers are shortlisted with offers due 4 December and an award "
            f"in January 2027. The committee agreed in principle to retender packaging supply in the spring "
            f"of 2027."]),
        Section("4. Sugar levy", [
            f"The reformulation and pack plan (D5) remains due on 15 January 2027. The additional levy cost "
            f"for April to June 2027 is in the {f.NFY} budget."]),
        Section("5. Engagement end date", [
            f"The engagement ends on {e['end']}. {p['procurement']} said the supply chain workstream should "
            f"move in-house from that date and that any further fees should be tied to delivered savings. "
            f"{p['coo']} disagreed and asked for an options paper. No decision."]),
        Section("6. Actions", [actions]),
        Section("Next meeting", ["8 December 2026."]),
    ])


def raid_log(c: SimpleNamespace, label: str) -> Workbook:
    e, p = c.engagement, c.people
    risks = Table(["ID", "Risk", "Owner", "Likelihood", "Impact", "Mitigation", "Status", "Raised"], [
        ["R01", "Pennick & Vale holds out beyond January and keeps promotional slots paused", p["cco"], "High",
         "High", "Walk-away floor; alternative promotions with Ostrander Supermarkets", "Open", "5 November 2026"],
        ["R02", "Savings baseline is not signed off before the December board", p["supply"], "High", "Medium",
         "Board paper states the target only", "Open", "29 October 2026"],
        ["R03", "Freight tender savings start later than January 2027", p["logistics"], "Medium", "Medium",
         "Phased award by lane", "Open", "18 September 2026"],
        ["R04", "Reformulated Yuzara is not ready for 1 April 2027", p["cmo"], "Medium", "High",
         "Smaller pack as a fallback", "Open", "9 October 2026"],
        ["R05", f"{c.rival.capitalize()} absorbs the levy and widens the shelf price gap", p["pricing"],
         "High", "Medium", "Defend distribution; let the price gap widen on large packs", "Open", "23 October 2026"],
        ["R06", "Customer positions or walk-away floors reach a customer", p["pricing"], "Low", "High",
         "Restricted distribution; named readers only", "Open", "7 August 2026"],
    ], title="Risks", name="RaidRisks")
    assumptions = Table(["ID", "Assumption", "Owner", "Status", "Raised"], [
        ["A01", "Cost centres supply cost data within fifteen working days", p["coo"], "Broken at two cost centres",
         "13 April 2026"],
        ["A02", "The UK & Ireland levy changes take effect on 1 April 2027 as announced", p["public_affairs"], "Holding", "26 June 2026"],
        ["A03", "Continental European levy proposals are not enacted in FY27", p["public_affairs"], "Holding", "26 June 2026"],
        ["A04", f"The engagement ends on {e['end']}", p["pmo"], "Under discussion", "10 November 2026"],
    ], title="Assumptions", name="RaidAssumptions")
    issues = Table(["ID", "Issue", "Owner", "Severity", "Action", "Status", "Raised"], [
        ["I01", "Deliverable D4 is late; one cost centre still to supply cost data", p["supply"], "High",
         "Chief Operating Officer escalation; revised date 4 December", "Open", "5 November 2026"],
        ["I02", "First quarter net revenue below budget in the UK & Ireland", p["uki"], "High",
         "Reforecast issued 18 November", "Open", "22 October 2026"],
        ["I03", "Procurement opposes further supply chain fees after February 2027", p["partner"], "Medium",
         "Options paper for the January steering committee", "Open", "10 November 2026"],
        ["I04", "Scan data feed for Continental Europe was two weeks behind", p["analyst"], "Low",
         "Feed corrected on 30 October", "Resolved", "16 October 2026"],
    ], title="Issues", name="RaidIssues")
    dependencies = Table(["ID", "Dependency", "On", "Needed by", "Status"], [
        ["D01", "Cost data from the last outstanding cost centre", p["coo"], "27 November 2026", "Late"],
        ["D02", "Freight tender offers", p["logistics"], "4 December 2026", "On track"],
        ["D03", "Recipe approval for reformulated Yuzara", p["cmo"], "29 January 2027", "On track"],
        ["D04", "Board note of the walk-away floors", p["cfo"], "3 December 2026", "Scheduled"],
    ], title="Dependencies", name="RaidDependencies")
    return Workbook(f"{c.name} RAID Log: {e['name']}", [
        Sheet("Risks", f"{c.name}: RAID log, {e['name']}",
              [f"Sensitivity: {label}", f"Owner: {p['manager']}, engagement manager, {c.firm}",
               "Updated 19 November 2026"], [risks]),
        Sheet("Assumptions", "Assumptions", [], [assumptions]),
        Sheet("Issues", "Issues", [], [issues]),
        Sheet("Dependencies", "Dependencies", [], [dependencies]),
    ])


def files(c: SimpleNamespace) -> List[FileSpec]:
    s, p, e = c.short, c.people, c.engagement
    conf = "Confidential"
    return [
        FileSpec("Engagement", f"{s} Margin Recovery Statement of Work.docx", f"Statement of Work: {e['name']}",
                 conf, "2026-04-02T12:15:00Z", p["partner"], statement_of_work(c, conf), "statement-of-work"),
        FileSpec("Engagement", f"{s} Margin Recovery Status Report 15.docx", f"Status Report 15: {e['name']}",
                 conf, "2026-11-05T17:10:00Z", p["manager"], status_report(c, conf, 15), "status-report-15"),
        FileSpec("Engagement", f"{s} Margin Recovery Status Report 16.docx", f"Status Report 16: {e['name']}",
                 conf, "2026-11-19T17:25:00Z", p["manager"], status_report(c, conf, 16), "status-report-16"),
        FileSpec("Engagement", f"{s} Margin Recovery Steering Committee Minutes 2026-11-10.docx",
                 f"Steering Committee Minutes: {e['name']}, 10 November 2026", conf, "2026-11-11T10:05:00Z",
                 p["pmo"], steering_minutes(c, conf), "steering-minutes-2026-11-10"),
        FileSpec("Engagement", f"{s} Margin Recovery RAID Log.xlsx", f"{c.name} RAID Log: {e['name']}", conf,
                 "2026-11-19T17:50:00Z", p["manager"], raid_log(c, conf), "raid-log"),
    ]
