"""Corvane: the Engagement library (statement of work, status reports,
steering committee minutes, RAID log)."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any, List

from .model import Bullets, Document, FileSpec, Section, Sheet, Table, Workbook


def _money(c: SimpleNamespace, amount: float) -> str:
    return f"{c.f.cur}{amount:,.0f}"


def fee_rows(c: SimpleNamespace) -> List[List[Any]]:
    fee = c.engagement["fee"]
    return [[m, trigger, f"{share}%", _money(c, fee * share / 100)] for m, trigger, share in c.engagement["milestones"]]


def invoiced(c: SimpleNamespace, milestones: int) -> float:
    """Fees invoiced once the first ``milestones`` payment milestones are met."""
    return c.engagement["fee"] * sum(share for _, _, share in c.engagement["milestones"][:milestones]) / 100


# One timeline for the walk-away floors: the steering committee (12 November) asks the Chief
# Commercial Officer to confirm them at the executive committee on 20 November, the meeting that
# approves the budget; the RAID log and status report 12 (both 20 November) record it, the pricing
# model (24 November) holds them as authorised, and the board pre-read (30 November) asks the
# board to note them on 9 December.
FLOORS_CONFIRMED = "20 November"

NUMBER_WORDS = {4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight"}


def retailer_count(c: SimpleNamespace) -> str:
    """How many retailers the price increase is negotiated with, in words: the
    pricing model's own list, so every file gives the same count."""
    return NUMBER_WORDS[len(c.pricing["retailers"])]


def statement_of_work(c: SimpleNamespace, label: str) -> Document:
    e, p, f = c.engagement, c.people, c.f
    deliverables = Table(["Ref", "Deliverable", "Due"], [[d[0], d[1], d[2]] for d in e["deliverables"]],
                         title="Deliverables")
    team = Table(["Name", "Role", "Time on the engagement"], [
        [p["partner"], "Engagement partner; pricing practice lead", "1 day a week"],
        [p["manager"], "Engagement manager", "Full time"],
        [p["analyst"], "Finance analyst", "Full time"],
        ["Two pricing consultants", "Pricing and promotion analytics", "Full time to 18 December 2026"],
    ], title=f"{c.firm} team")
    return Document(f"Statement of Work: {e['name']}",
                    [("Client", c.name), ("Sensitivity", label), ("Engagement code", e["code"]),
                     ("Parties", f"{c.name} and {c.firm}"), ("Signed", "22 May 2026"),
                     ("Term", f"{e['start']} to {e['end']}")], [
        Section("1. Purpose", [
            f"{c.short} has asked {c.firm} to help it recover gross margin through pricing, promotion and pack "
            f"decisions. This statement of work sets out the scope, the deliverables, the team, the fees and "
            f"how the work is governed. It sits under the master services agreement dated 14 March 2024."]),
        Section("2. Scope", [Bullets([
            "A pricing waterfall and margin diagnostic for North America and Europe.",
            f"A {f.NFY} list price increase plan and a retailer negotiation playbook.",
            "A promotion effectiveness model and a promotion calendar.",
            "Pack and price architecture for markets with a sugar levy.",
            "Support through the retailer negotiations and tracking of the price realised.",
        ]), "Out of scope: Latin America and Asia Pacific pricing, media spend, and any change to trade "
            "terms systems."]),
        Section("3. Deliverables", [deliverables,
            f"A deliverable is accepted when {p['rgm']} signs it off or five working days pass without "
            f"written comments."]),
        Section("4. Term", [
            f"The engagement starts on {e['start']} and ends on {e['end']}. Either party may propose an "
            f"extension in writing by 26 February 2027; an extension needs a signed change request."]),
        Section("5. Team", [team,
            f"The client sponsor is {p['cco']}, Chief Commercial Officer. Day-to-day leads are {p['rgm']} and "
            f"{p['transformation']}."]),
        Section("6. Fees", [
            f"The fee is fixed at {_money(c, e['fee'])}, invoiced on the milestones below. Expenses are charged "
            f"at cost and capped at 8% of the fee. Invoices are payable within 45 days.",
            Table(["Milestone", "Trigger", "Share of fee", "Amount"], fee_rows(c), title="Payment milestones")]),
        Section("7. Governance", [
            f"A steering committee chaired by {p['cco']} meets monthly. {c.firm} issues a status report every "
            f"second Friday. Changes to scope, dates or fees follow the change control procedure in the master "
            f"services agreement."]),
        Section("8. Assumptions", [Bullets([
            f"{c.short} provides retailer scan data and trade terms data within ten working days of a request.",
            "Client leads are available for a weekly working session.",
            f"Walk-away prices and retailer positions are shared only with named members of the {c.firm} team.",
        ])]),
    ])


def status_report(c: SimpleNamespace, label: str, number: int) -> Document:
    e, p, f = c.engagement, c.people, c.f
    late = number == 11
    period = "26 October to 6 November 2026" if late else "9 to 20 November 2026"
    issued = "6 November 2026" if late else "20 November 2026"
    d3 = ("Reforecast to 20 November 2026 (due 30 October)" if late
          else "Delivered 20 November 2026; acceptance pending")
    milestones = Table(["Ref", "Deliverable", "Due", "Status"], [
        [d[0], d[1], d[2], d3 if d[0] == "D3" else d[3]] for d in e["deliverables"]], title="Deliverables")
    billed = invoiced(c, 3)
    if late:
        progress = [
            "Promotion effectiveness model: scan data for Halvern Markets and Meridale Convenience arrived on "
            "29 October, twelve working days late. The model is rebuilt on the full data set.",
            f"Negotiation playbook: briefing packs issued for the {retailer_count(c)} largest retailers.",
            "Sugar levy pack work: first pack and price options reviewed with the Europe commercial team.",
        ]
        ahead = [
            "Deliver the promotion effectiveness model and the promotion calendar by 20 November.",
            "Prepare the steering committee paper for 12 November.",
            "Agree the levy pack options to test with Brannock Supermarkets.",
        ]
        issues = [
            f"Deliverable D3 is three weeks late. Cause: scan data twelve working days late. {p['cfo']} has "
            f"asked for a written "
            f"explanation and a recovery plan.",
            "Halvern Markets has rejected the first price proposal and countered far below the increase "
            "asked; the counter is in the pricing model.",
        ]
        asks = [f"{p['fpa']} to release the budget promotion assumptions to the team by 10 November."]
    else:
        progress = [
            "Promotion effectiveness model and promotion calendar delivered on 20 November. Headline: a third "
            "of North America multi-buy deals lose money after the retailer's margin.",
            "Veldkamp Retail signed on 14 November; Quillby Wholesale Club signs on 21 November. The signed "
            "rates are in the pricing model.",
            "Dorrance Grocers accepted a phased increase, in February and June.",
            "Levy pack options narrowed to two for Northern Europe.",
            f"{p['cco']} confirmed the walk-away floors at the executive committee on {FLOORS_CONFIRMED}; "
            "they are in the pricing model.",
        ]
        ahead = [
            "Walk the Chief Financial Officer through the promotion model and seek acceptance of D3.",
            f"Briefing for {p['ceo']} before her call with the Halvern Markets chief executive on 9 December.",
            "Second round with Brannock Supermarkets on 11 December.",
            "Deliver the levy pack and price architecture by 18 December.",
        ]
        issues = [
            f"{p['cfo']} is holding the M4 invoice ({_money(c, e['fee'] * 0.20)}) until D3 is accepted.",
            "Halvern Markets threatens to delist two Citravo packs unless the increase is cut to its "
            "counter-offer.",
            f"{p['procurement']} has said procurement will not support an extension beyond {e['end']} without "
            f"a 15% rate reduction.",
        ]
        asks = [f"{p['rgm']} to accept or comment on D3 by 27 November."]
    return Document(f"Status Report {number}: {e['name']}",
                    [("Client", c.name), ("Sensitivity", label), ("Engagement code", e["code"]),
                     ("Period", period), ("Issued", issued),
                     ("Author", f"{p['manager']}, engagement manager, {c.firm}"),
                     ("Overall status", "Amber" if late else "Amber, improving")], [
        Section("Summary", [
            ("The promotion effectiveness model will be three weeks late because retailer scan data arrived "
             "twelve working days late. Everything else is on plan." if late else
             "The promotion effectiveness model was delivered on 20 November, three weeks late. One retailer "
             "has signed the February price increase, one signs on 21 November and one has accepted in "
             "principle; three are resisting."),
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
        ["A1", "Written explanation of the D3 delay and a recovery plan", p["manager"], "16 November 2026"],
        ["A2", "Deliver the promotion effectiveness model", p["manager"], "20 November 2026"],
        ["A3", "Confirm walk-away floors by retailer at the executive committee", p["cco"],
         f"{FLOORS_CONFIRMED} 2026"],
        ["A4", "Briefing for the Halvern Markets call", p["partner"], "7 December 2026"],
        ["A5", "Release scan data for the remaining European retailers", p["fpa"], "19 November 2026"],
        ["A6", "Position paper on extending the engagement", p["transformation"], "15 January 2027"],
    ], title="Actions")
    return Document(f"Steering Committee Minutes: {e['name']}, 12 November 2026",
                    [("Client", c.name), ("Sensitivity", label), ("Meeting", "Steering committee 6"),
                     ("Date", "12 November 2026"), ("Chair", f"{p['cco']}, Chief Commercial Officer"),
                     ("Attendees", f"{p['cco']}, {p['cfo']}, {p['rgm']}, {p['na']}, {p['eu']}, "
                                   f"{p['transformation']}, {p['procurement']}; {p['partner']} and "
                                   f"{p['manager']} ({c.firm})"),
                     ("Apologies", p["cmo"]), ("Minutes", p["transformation"])], [
        Section("1. Status and the late deliverable", [
            f"{p['manager']} reported that the promotion effectiveness model (D3), due 30 October, will be "
            f"delivered on 20 November. The cause is retailer scan data that arrived on 29 October, twelve working "
            f"days late.",
            f"{p['cfo']} said the delay was unacceptable this near to the budget and that he would not release "
            f"the M4 invoice until the model is accepted. {p['partner']} accepted the criticism and committed "
            f"to the 20 November date.",
            "Decision: the committee accepted the revised date. No change to the fee."]),
        Section("2. February 2027 price increase", [
            f"{p['rgm']} presented retailer positions from the pricing model. Quillby Wholesale Club will "
            f"sign the increase in full. Halvern Markets and Meridale Convenience have both countered far "
            f"below the increase asked. The counters are recorded in the pricing model, not in these "
            f"minutes.",
            f"{p['na']} said Halvern would not move without display funding. {p['cfo']} said he would rather "
            f"lose two Citravo packs than go below the walk-away floor.",
            f"Decision: {p['cco']} to confirm the walk-away floors at the executive committee on "
            f"{FLOORS_CONFIRMED}. {p['ceo']} will call the "
            f"Halvern Markets chief executive on 9 December."]),
        Section("3. Promotion spend", [
            f"Early model results show the promotion rate can fall from {f.promo_rate_total:.1f}% of gross "
            f"sales to the {f.NFY} budget target without losing volume the business wants to keep. "
            f"{p['na']} asked that the findings are not presented as a regional failure.",
            "Decision: the promotion calendar goes to the executive committee on 20 November."]),
        Section("4. Sugar levy pack work", [
            f"{p['eu']} asked for the Northern Europe pack options before the Brannock Supermarkets second "
            f"round on 11 December. {p['manager']} confirmed two options will be ready by 4 December; the full "
            f"deliverable remains due on 18 December."]),
        Section("5. Engagement end date and extension", [
            f"The engagement ends on {e['end']}. {p['cco']} raised a possible three-month extension to cover "
            f"price realisation tracking. {p['procurement']} said procurement would require a competitive "
            f"tender or a 15% rate reduction. No decision; {p['transformation']} to bring a position paper."]),
        Section("6. Actions", [actions]),
        Section("Next meeting", ["10 December 2026."]),
    ])


def raid_log(c: SimpleNamespace, label: str) -> Workbook:
    e, p = c.engagement, c.people
    risks = Table(["ID", "Risk", "Owner", "Likelihood", "Impact", "Mitigation", "Status", "Raised"], [
        ["R01", "Retailers hold out and the price increase lands below plan", p["cco"], "High", "High",
         f"Walk-away floors confirmed by the executive committee on {FLOORS_CONFIRMED}; display funding as a "
         "trade", "Open", "2 October 2026"],
        ["R02", "Halvern Markets delists two Citravo packs", p["na"], "Medium", "High",
         "Chief executive call on 9 December; alternative listing plan", "Open", "5 November 2026"],
        ["R03", "Walk-away floors leak to the sales force or a retailer", p["rgm"], "Low", "High",
         "Restricted distribution; named readers only", "Open", "9 October 2026"],
        ["R04", "Southern Europe levy rate rise is enacted in FY27", p["regulatory"], "Medium", "Medium",
         "Volume and rate on the sugar levy sheet of the budget workbook; not in the budget", "Open",
         "23 October 2026"],
        ["R05", "Citravo reformulation fails consumer testing", p["cmo"], "Medium", "Medium",
         "Second recipe in development; results in January 2027", "Open", "30 October 2026"],
        ["R06", f"{c.rival.capitalize()} prices below the new shelf prices through spring 2027", p["cco"],
         "High", "Medium", "Hold price; invest in distribution and trial", "Open", "13 November 2026"],
    ], title="Risks", name="RaidRisks")
    assumptions = Table(["ID", "Assumption", "Owner", "Status", "Raised"], [
        ["A01", "Scan data arrives within ten working days of a request", p["fpa"], "Broken in October; reset", "1 June 2026"],
        ["A02", "The Northern Europe levy starts on 1 April 2027 at the announced rates", p["regulatory"], "Holding", "17 July 2026"],
        ["A03", "Sweetener contracts cover the share of the FY27 requirement that the budget assumes", p["procurement"],
         "Holding", "28 August 2026"],
        ["A04", f"The engagement ends on {e['end']} with no extension", p["transformation"], "Under discussion", "12 November 2026"],
    ], title="Assumptions", name="RaidAssumptions")
    issues = Table(["ID", "Issue", "Owner", "Severity", "Action", "Status", "Raised"], [
        ["I01", "Deliverable D3 delivered three weeks late", p["manager"], "High",
         "Delivered 20 November; acceptance session with the Chief Financial Officer", "Open", "30 October 2026"],
        ["I02", "M4 invoice held by the Chief Financial Officer", p["partner"], "Medium",
         "Released on acceptance of D3", "Open", "12 November 2026"],
        ["I03", "Procurement opposes an extension without a rate reduction", p["partner"], "Medium",
         "Position paper for the January steering committee", "Open", "12 November 2026"],
        ["I04", "Trade terms data for two European retailers was incomplete", p["analyst"], "Low",
         "Corrected file received 6 November", "Resolved", "22 October 2026"],
    ], title="Issues", name="RaidIssues")
    dependencies = Table(["ID", "Dependency", "On", "Needed by", "Status"], [
        ["D01", "Budget promotion assumptions", p["fpa"], "10 November 2026", "Received"],
        ["D02", "Consumer test results for reformulated Citravo", p["cmo"], "22 January 2027", "On track"],
        ["D03", "Board approval of the FY27 budget", p["cfo"], "9 December 2026", "Scheduled"],
        ["D04", "Canning line changeover times for the new pack", p["csco"], "4 December 2026", "At risk"],
    ], title="Dependencies", name="RaidDependencies")
    return Workbook(f"{c.name} RAID Log: {e['name']}", [
        Sheet("Risks", f"{c.name}: RAID log, {e['name']}",
              [f"Sensitivity: {label}", f"Owner: {p['manager']}, engagement manager, {c.firm}",
               "Updated 20 November 2026"], [risks]),
        Sheet("Assumptions", "Assumptions", [], [assumptions]),
        Sheet("Issues", "Issues", [], [issues]),
        Sheet("Dependencies", "Dependencies", [], [dependencies]),
    ])


def files(c: SimpleNamespace) -> List[FileSpec]:
    s, p, e = c.short, c.people, c.engagement
    conf = "Confidential"
    return [
        FileSpec("Engagement", f"{s} RGM Statement of Work.docx", f"Statement of Work: {e['name']}", conf,
                 "2026-05-22T13:00:00Z", p["partner"], statement_of_work(c, conf), "statement-of-work"),
        FileSpec("Engagement", f"{s} RGM Status Report 11.docx", f"Status Report 11: {e['name']}", conf,
                 "2026-11-06T16:30:00Z", p["manager"], status_report(c, conf, 11), "status-report-11"),
        FileSpec("Engagement", f"{s} RGM Status Report 12.docx", f"Status Report 12: {e['name']}", conf,
                 "2026-11-20T16:45:00Z", p["manager"], status_report(c, conf, 12), "status-report-12"),
        FileSpec("Engagement", f"{s} RGM Steering Committee Minutes 2026-11-12.docx",
                 f"Steering Committee Minutes: {e['name']}, 12 November 2026", conf, "2026-11-13T09:15:00Z",
                 p["transformation"], steering_minutes(c, conf), "steering-minutes-2026-11-12"),
        FileSpec("Engagement", f"{s} RGM RAID Log.xlsx", f"{c.name} RAID Log: {e['name']}", conf,
                 "2026-11-20T17:20:00Z", p["manager"], raid_log(c, conf), "raid-log"),
    ]
