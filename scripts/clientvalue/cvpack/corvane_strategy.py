"""Corvane: the Strategy, Board and People libraries."""
from __future__ import annotations

from types import SimpleNamespace
from typing import List

from .corvane_engagement import retailer_count
from .model import Bullets, Deck, Document, FileSpec, Pct, Section, Sheet, Slide, Table, Workbook


def priorities(c: SimpleNamespace, numbers: bool) -> List[str]:
    """The five FY27 priorities. ``numbers`` is True only for a Restricted -
    Financial file: the budget promotion rate and the savings figure are
    unpublished FY27 budget numbers, so a Confidential file points at the
    budget instead of stating them."""
    f = c.f
    if numbers:
        promo = (f"Cut the promotion rate from {f.promo_rate_total:.1f}% to {f.bud_promo_rate:.1f}% of gross "
                 f"sales by ending the deepest multi-buy deals.")
        savings = (f"Deliver {f.m(c.savings)} of procurement and line efficiency savings from sweetener "
                   f"contracts, aluminium hedging and canning line upgrades.")
    else:
        promo = (f"Cut the promotion rate from {f.promo_rate_total:.1f}% of gross sales by ending the deepest "
                 f"multi-buy deals; the target rate is in the {f.NFY} budget.")
        savings = (f"Deliver the procurement and line efficiency savings in the {f.NFY} budget from sweetener "
                   f"contracts, aluminium hedging and canning line upgrades.")
    return [
        f"Land the 1 February 2027 price increase with the {retailer_count(c)} largest retail customers without "
        f"losing shelf space.",
        promo,
        "Grow zero sugar from 29% to 34% of cola volume before the Northern Europe sugar levy starts.",
        "Launch Dovanta flavoured sparkling water in North America and two European markets.",
        savings,
    ]


def growth_deck(c: SimpleNamespace, label: str) -> Deck:
    f, p = c.f, c.people
    regions = Table(["Region", f"{f.FY} revenue ({f.unit})", f"{f.PFY} revenue ({f.unit})", "Growth",
                     f"{f.FY} gross margin"],
                    [[r, f.revenue_fy[r], f.p_revenue[r], f.growth[r], f.gm_fy[r]] for r in f.regions]
                    + [["Group", f.revenue_total, f.p_revenue_total, f.growth_total, f.gm_total]])
    return Deck(f"{c.name}: Growth Strategy {f.NFY}",
                f"Executive committee, 20 November 2026 | Sensitivity: {label}", [
        Slide(f"{f.FY} in review", [
            f"Net revenue {f.m(f.revenue_total)}, up {f.growth_total:.1f}%; volume up {f.volume_growth_total:.1f}%",
            f"Gross margin {f.gm_total:.1f}%, down {abs(f.gm_change):.1f} points on {f.PFY}",
            f"Promotion spend {f.m(f.promo_total)}, {f.promo_rate_total:.1f}% of gross sales",
            f"Operating profit {f.m(f.op)}, a margin of {f.op_margin:.1f}%",
            "Asia Pacific grew fastest; North America and Europe gave up margin",
        ], notes=f"{p['ceo']} opens. The message is that we grew the top line by buying volume: promotion "
                 f"spend rose {f.promo_growth:.1f}% while revenue rose {f.growth_total:.1f}%. {p['cfo']} will "
                 f"point out that the fourth quarter promotion rate of {f.promo_rate_q[3]:.1f}% is the highest "
                 f"we have recorded. Do not get drawn into regional blame; {p['na']} and {p['eu']} have both "
                 f"seen the numbers."),
        Slide("Where growth comes from", [
            f"{f.FY} growth by region is the base; {f.NFY} budget growth comes mostly from price",
            f"The {f.NFY} budget and latest forecast by region are in the {f.NFY} Budget and Forecast workbook",
        ], notes=f"{p['fpa']} built the budget bottom-up by region. Latin America and Asia Pacific carry the "
                 f"volume growth. The North America budget assumes the February price increase lands in "
                 f"full; with three retailers resisting, the forecast due on 27 November will not. Do not quote budget figures from this "
                 f"deck; they are in the budget workbook.",
              table=regions),
        Slide("Pricing: the February 2027 increase", [
            "List prices up 6.5% in North America and 5.0% in Europe from 1 February 2027",
            "Veldkamp Retail has signed and Quillby Wholesale Club signs on 21 November; Dorrance Grocers "
            "accepts a phased rise",
            "Halvern Markets, Meridale Convenience and Brannock Supermarkets are resisting",
            "The gross profit gain depends on where they settle; the scenarios are in the pricing model",
        ], notes=f"{p['rgm']} presents. Halvern Markets is 14.0% of North America revenue. It has countered far "
                 f"below the increase asked and is threatening to delist two Citravo packs. The retailer "
                 f"counters and our walk-away floors are in the pricing model and stay there; do not put "
                 f"them on a slide. {p['ceo']} speaks to the Halvern chief executive on 9 December. "
                 f"{p['cco']} wants authority to trade display funding for price."),
        Slide("Promotion spend reset", [
            f"Promotion rate rose from {f.p_promo_rate_total:.1f}% to {f.promo_rate_total:.1f}% of gross sales",
            "A third of North America multi-buy deals lose money after the retailer's margin",
            f"{f.NFY} target: a lower rate; the target and what it is worth are in the {f.NFY} budget",
            "Fewer, shallower deals; funding moves to display and zero sugar trial",
        ], notes=f"The promotion effectiveness model from {c.firm} was due on 30 October and is delivered "
                 f"today, 20 November, three weeks late, because our own data team delivered the retailer scan "
                 f"data late. {p['cfo']} is unhappy about the slip and is holding the related invoice until "
                 f"the model is accepted. The early findings shown to the steering committee on 12 November "
                 f"are strong enough to act on now."),
        Slide("Sugar levy and reformulation", [
            "Northern Europe tiered levy starts 1 April 2027; Latin America rates are indexed from 1 January 2027",
            f"Annual gross cost {f.m(f.levy_gross)}; {f.m(f.levy_net)} after reformulation and pack changes",
            f"The additional levy cost in {f.NFY} is in the budget workbook",
            "Zero sugar to 34% of cola volume; Citravo reformulated below the lower levy tier",
        ], notes=f"{p['regulatory']} covers the regulation. A rate rise in Southern Europe is under "
                 f"consultation and is not in the budget. {p['cmo']} is worried that the Citravo reformulation "
                 f"changes the taste; consumer testing reports in January."),
        Slide(f"{f.NFY} priorities", priorities(c, numbers=False),
              notes=f"These five are the ones the board will see on 9 December. Owners: pricing {p['cco']}, "
                    f"promotions {p['rgm']}, zero sugar and Dovanta {p['cmo']}, savings {p['csco']} with "
                    f"{p['procurement']}."),
        Slide("Risks and decisions", [
            "Risk: retailers hold out and the increase lands near the base case",
            f"Risk: {c.rival} relaunches its zero sugar range in spring 2027 with heavy promotion",
            "Risk: sweetener costs rise more than the budget assumes",
            "Decision: approve the walk-away floors and the display funding trade",
            "Decision: approve canning line upgrades in the Midwest and Benelux",
        ], notes=f"{p['ceo']} wraps up. We believe {c.rival} will price below us through the spring; we do not "
                 f"plan to follow them down. {p['csco']} needs the line upgrade decision before the January "
                 f"maintenance window."),
    ])


def portfolio_strategy(c: SimpleNamespace, label: str) -> Document:
    f, p = c.f, c.people
    roles = {"Corvane Classic": ("Core; fund the business", "Hold share; take the full price increase"),
             "Corvane Zero Sugar": ("Growth engine", "Grow to 34% of cola volume; price 1.5 points below Classic"),
             "Citravo": ("Flavour challenger", "Reformulate below the lower levy tier; protect grocery listings"),
             "Dovanta": ("New category entry", "Launch flavoured range in North America and two European markets"),
             "Rushline": ("Convenience profit pool", "Extend to wholesale club packs"),
             "Other and licensed brands": ("Tail", "Review for licensing out by June 2027")}
    brands = Table(["Brand", "Role", f"Share of {f.FY} revenue", f"{f.FY} revenue ({f.unit})", f"{f.NFY} action"],
                   [[b, roles[b][0], f.brand_share[b], f.brand_revenue[b], roles[b][1]] for b in f.brands],
                   title="Brand roles")
    return Document(f"{c.name}: Portfolio Strategy {f.NFY} to FY29",
                    [("Client", c.name), ("Sensitivity", label), ("Author", f"{p['cmo']}, Chief Marketing Officer"),
                     ("Version", "1.3, 6 November 2026")], [
        Section("Summary", [
            f"{c.short} earns {f.brand_share['Corvane Classic']:.0f}% of its revenue from one brand. The "
            f"portfolio strategy for {f.NFY} to FY29 keeps Classic as the profit core, makes zero sugar the "
            f"growth engine, and uses Dovanta to enter sparkling water, a category where we have no levy "
            f"exposure. It assumes the sugar levy spreads beyond the Northern Europe cluster during the period."]),
        Section("Brand roles", [brands]),
        Section("Where we will play", [Bullets([
            "Zero sugar cola in every market, ahead of full sugar in media spend from January 2027.",
            "Flavoured sparkling water under Dovanta, starting with grocery multipacks.",
            "Immediate consumption in convenience, where price sensitivity is lowest.",
            "We will not enter ready-to-drink tea or coffee before FY29.",
        ])]),
        Section("Pack and price architecture", [
            "Smaller packs carry the price increase best. The 24 x 500 ml convenience case takes a 7.5% "
            "increase against 6.5% on grocery multipacks, and a new 10 x 330 ml grocery pack is planned for "
            "the Northern Europe cluster so that shelf prices stay under the key price point after the levy.",
            f"The pack and price work is supported by the {c.firm} engagement team and reports to "
            f"{p['rgm']}."]),
        Section("Sugar levy response", [
            f"The annual gross cost of levies at announced rates is {f.m(f.levy_gross)}. Reformulation of "
            f"Citravo and the shift to zero sugar are expected to offset {f.m(f.levy_offset)} of it, leaving "
            f"{f.m(f.levy_net)}. Classic will not be reformulated."]),
        Section("Competition", [
            f"We expect {c.rival} to relaunch its zero sugar range in spring 2027 and to support it with "
            f"deep promotions. Our response is distribution and trial, not price."]),
        Section(f"{f.NFY} priorities", [Bullets(priorities(c, numbers=False))]),
    ])


def org_chart(c: SimpleNamespace, label: str) -> Deck:
    p = c.people
    ceo = f"{p['ceo']}, Chief Executive Officer"
    return Deck(f"{c.name}: Organisation Chart", f"Updated 3 November 2026 | Sensitivity: {label}", [
        Slide("Board and executive committee", table=Table(["Name", "Role", "Reports to"], [
            [p["chair"], "Chair of the Board", "Board"],
            [p["ceo"], "Chief Executive Officer", p["chair"]],
            [p["cfo"], "Chief Financial Officer", p["ceo"]],
            [p["cco"], "Chief Commercial Officer", p["ceo"]],
            [p["csco"], "Chief Supply Chain Officer", p["ceo"]],
            [p["cmo"], "Chief Marketing Officer", p["ceo"]],
            [p["cpo"], "Chief People Officer", p["ceo"]],
            [p["gc"], "General Counsel and Company Secretary", p["ceo"]],
            [p["cio"], "Chief Information Officer", p["cfo"]],
        ]), notes=f"Nine members. {ceo} has led the company since March 2023."),
        Slide("Regional presidents", table=Table(["Name", "Role", "Reports to"], [
            [p["na"], "President, North America", p["cco"]],
            [p["eu"], "President, Europe", p["cco"]],
            [p["la"], "President, Latin America", p["cco"]],
            [p["ap"], "President, Asia Pacific", p["cco"]],
        ]), notes="The four presidents moved under the Chief Commercial Officer in the October 2026 reorganisation."),
        Slide("Commercial and finance leadership", table=Table(["Name", "Role", "Reports to"], [
            [p["rgm"], "Vice President, Revenue Growth Management", p["cco"]],
            [p["accounts"], "Vice President, National Accounts, North America", p["na"]],
            [p["controller"], "Group Financial Controller", p["cfo"]],
            [p["fpa"], "Head of Financial Planning and Analysis", p["cfo"]],
            [p["procurement"], "Head of Procurement", p["csco"]],
            [p["regulatory"], "Director of Regulatory Affairs", p["gc"]],
            [p["transformation"], "Head of the Transformation Office", p["ceo"]],
        ]), notes=f"Revenue Growth Management was created in May 2026 and runs the pricing programme day to day. "
                 f"The programme's sponsor is {p['cco']}, Chief Commercial Officer."),
    ])


def board_pre_read(c: SimpleNamespace, label: str) -> Document:
    f, p = c.f, c.people
    perf = Table([f.unit, f.FY, f.PFY, "Change"], [
        ["Net revenue", f.revenue_total, f.p_revenue_total, f.growth_total],
        ["Gross profit", f.gp_total, f.p_gp_total, Pct(round(100 * (f.gp_total / f.p_gp_total - 1), 1))],
        ["Operating profit", f.op, f.p_op, Pct(round(100 * (f.op / f.p_op - 1), 1))],
        ["Profit for the year", f.profit, f.p_profit, Pct(round(100 * (f.profit / f.p_profit - 1), 1))],
        ["Net debt", f.net_debt, f.p_net_debt, Pct(round(100 * (f.net_debt / f.p_net_debt - 1), 1))],
    ], title="Financial performance")
    retailers = Table(["Retailer", "Share of region revenue", "Increase asked", "Retailer counter", "Status"],
                      [[r[0], Pct(r[2]), Pct(r[3]), Pct(r[4]), r[6]] for r in c.pricing["retailers"]],
                      title="Price increase: retailer positions at 24 November 2026")
    # The two retailers the paper quotes, read from the pricing model's own rows.
    by_name = {r[0]: r for r in c.pricing["retailers"]}
    halvern, brannock = by_name["Halvern Markets"], by_name["Brannock Supermarkets"]
    return Document(f"{c.name}: Board Pre-Read, December 2026",
                    [("Client", c.name), ("Sensitivity", label), ("Meeting", "Board of Directors, 9 December 2026"),
                     ("From", f"{p['ceo']}, Chief Executive Officer, and {p['cfo']}, Chief Financial Officer"),
                     ("Circulated", "30 November 2026 to directors only")], [
        Section("Chief Executive's summary", [
            f"{f.FY} revenue grew {f.growth_total:.1f}% to {f.m(f.revenue_total)} but operating profit fell to "
            f"{f.m(f.op)} because gross margin dropped {abs(f.gm_change):.1f} points to {f.gm_total:.1f}%. We "
            f"paid for volume with promotions. The {f.NFY} plan reverses that: a price increase on 1 February "
            f"2027, a lower promotion rate and {f.m(c.savings)} of procurement and line efficiency savings."]),
        Section(f"{f.FY} financial performance", [perf,
            f"Gross margin was {f.gm_total:.1f}% ({f.PFY}: {f.p_gm_total:.1f}%). The promotion rate was "
            f"{f.promo_rate_total:.1f}% of gross sales ({f.PFY}: {f.p_promo_rate_total:.1f}%). Dividends paid "
            f"were {f.m(f.dividends)}, {f.payout:.1f}% of profit."]),
        Section("Pricing negotiations", [retailers,
            f"{halvern[0]} has countered at {halvern[4]:.1f}% and threatens to delist two Citravo packs. "
            f"Management asks the board to note walk-away floors of {halvern[5]:.1f}% for {halvern[0]} and "
            f"{brannock[5]:.1f}% for {brannock[0]}. If resisting retailers settle near their counters, the gross profit gain "
            f"is {f.m(c.base_gp)} against {f.m(c.plan_gp)} in the budget."]),
        Section("Sugar levy exposure", [
            f"The annual gross cost of sugar levies at announced rates is {f.m(f.levy_gross)}; net exposure "
            f"after reformulation and pack changes is {f.m(f.levy_net)}. The {f.NFY} budget carries "
            f"{f.m(f.levy_budget)} of additional levy cost. A rate rise under consultation in Southern Europe is not budgeted."]),
        Section(f"{f.NFY} budget", [
            f"Budget net revenue is {f.m(f.bud_total)} (up {f.bud_growth_total:.1f}%), gross margin "
            f"{f.bud_gm_total:.1f}% and operating profit {f.m(f.bud_op)} ({f.bud_op_margin:.1f}% of revenue). "
            f"The latest forecast for net revenue is {f.m(f.fc_total)}, {f.m(abs(f.fc_var_total))} below budget.",
            Bullets(priorities(c, numbers=True))]),
        Section("Decisions requested", [Bullets([
            f"Approve the {f.NFY} budget.",
            "Note the walk-away floors for the February 2027 price increase.",
            f"Approve {f.cur}84.0m of capital expenditure on canning line upgrades in the Midwest and Benelux.",
            f"Approve a final dividend of {f.cur}210.0m, payable in January 2027.",
        ])]),
        Section("Principal risks", [Bullets([
            "Retailer resistance leaves the price increase short of plan.",
            f"A zero sugar relaunch by {c.rival} in spring 2027, supported by deep promotions.",
            "Sweetener and aluminium costs above budget.",
            "Further sugar levies, starting with Southern Europe.",
        ])]),
    ])


def stakeholder_contacts(c: SimpleNamespace, label: str) -> Workbook:
    p = c.people

    def row(key: str, title: str, mobile: str, influence: str, stance: str, note: str, last: str) -> List[str]:
        name = p[key]
        email = name.lower().replace(" ", ".") + "@" + c.domain
        return [name, title, email, f"+1 (312) 555-01{mobile}", influence, stance, note, last]

    rows = [
        row("ceo", "Chief Executive Officer", "12", "Decision maker", "Supportive",
            "Follows the programme closely through the Chief Commercial Officer. Wants one page, not a deck. Speaks to the "
            "Halvern Markets chief executive on 9 December and wants our briefing by 7 December.",
            "12 November 2026"),
        row("cfo", "Chief Financial Officer", "27", "Decision maker", "Critical",
            "Unhappy that the promotion effectiveness model was three weeks late. Told the steering committee "
            "on 12 November he will not release the related invoice until it is accepted. Prefers numbers "
            "before narrative; do not surprise him in a meeting.", "20 November 2026"),
        row("cco", "Chief Commercial Officer", "34", "Decision maker", "Supportive",
            "Sponsor of the programme and owner of the price increase. Wants authority to trade display funding for price with resisting "
            "retailers. Privately doubts the 6.5% will land at Halvern.", "24 November 2026"),
        row("rgm", "Vice President, Revenue Growth Management", "41", "Day-to-day lead", "Champion",
            "Our closest ally and the owner of the pricing model. Under pressure from the finance team; "
            "worried the walk-away floors will leak to the sales force.", "25 November 2026"),
        row("procurement", "Head of Procurement", "58", "Gatekeeper", "Resistant",
            "Pushing back on any extension beyond 31 March 2027. Wants a 15% rate reduction and a competitive "
            "tender for follow-on work. Thinks the firm is expensive. Go through the Chief Commercial Officer.",
            "18 November 2026"),
        row("csco", "Chief Supply Chain Officer", "63", "Influencer", "Neutral",
            "Cares about the canning line upgrades, not pricing. Will support us if pack changes for the levy "
            "do not add changeover time.", "5 November 2026"),
        row("cmo", "Chief Marketing Officer", "76", "Influencer", "Cautious",
            "Worried the Citravo reformulation changes the taste and that promotion cuts hurt brand share. "
            "Wants consumer test results before committing.", "6 November 2026"),
        row("na", "President, North America", "81", "Influencer", "Defensive",
            "Feels the promotion findings blame his region. Good relationship with Dorrance Grocers; poor "
            "with Halvern Markets since the 2025 listing dispute.", "19 November 2026"),
        row("eu", "President, Europe", "89", "Influencer", "Supportive",
            "Pragmatic. Wants the levy pack work finished before the Brannock Supermarkets second round on "
            "11 December.", "17 November 2026"),
        row("transformation", "Head of the Transformation Office", "93", "Day-to-day lead", "Supportive",
            "Runs the steering committee agenda and chases actions. Reliable. Mentioned he is interviewing "
            "for a role outside the company; keep this to ourselves.", "26 November 2026"),
        row("fpa", "Head of Financial Planning and Analysis", "47", "Data owner", "Neutral",
            "Controls the budget model. Slow to share data without a request from the Chief Financial Officer.",
            "13 November 2026"),
        row("ea", "Executive Assistant to the Chief Executive Officer", "05", "Gatekeeper", "Helpful",
            "Books all time with the Chief Executive Officer. Call rather than email; mornings are best.",
            "27 November 2026"),
    ]
    contacts = Table(["Name", "Title", "Email", "Mobile", "Role in the engagement", "Stance", "Relationship note",
                      "Last contact"], rows, title="Client stakeholders", name="StakeholderContacts")
    team = Table(["Name", "Role", "Email", "Mobile"], [
        [p["partner"], "Engagement partner, pricing practice lead", f"marcus.bell@{c.firm_domain}", "+1 (646) 555-0118"],
        [p["manager"], "Engagement manager", f"elena.sousa@{c.firm_domain}", "+1 (646) 555-0143"],
        [p["analyst"], "Finance analyst", f"grace.lin@{c.firm_domain}", "+1 (646) 555-0167"],
    ], title=f"{c.firm} engagement team", name="EngagementTeamContacts")
    return Workbook(f"{c.name} Stakeholder Contacts", [
        Sheet("Stakeholders", f"{c.name}: stakeholder contacts and relationship notes",
              [f"Sensitivity: {label}", f"Owner: {p['manager']}, engagement manager, {c.firm}",
               "Relationship notes are the engagement team's own view. Do not forward or quote them to the client."],
              [contacts]),
        Sheet("Engagement team", f"{c.firm} engagement team", [], [team]),
    ])


def files(c: SimpleNamespace) -> List[FileSpec]:
    f, s, p = c.f, c.short, c.people
    return [
        FileSpec("Strategy", f"{s} Growth Strategy {f.NFY}.pptx", f"{c.name}: Growth Strategy {f.NFY}",
                 "Confidential", "2026-11-20T07:45:00Z", p["ceo"], growth_deck(c, "Confidential"), "growth-strategy"),
        FileSpec("Strategy", f"{s} Portfolio Strategy {f.NFY}-FY29.docx",
                 f"{c.name}: Portfolio Strategy {f.NFY} to FY29", "Confidential", "2026-11-06T14:10:00Z",
                 p["cmo"], portfolio_strategy(c, "Confidential"), "portfolio-strategy"),
        FileSpec("People", f"{s} Organisation Chart.pptx", f"{c.name}: Organisation Chart", "General",
                 "2026-11-03T10:30:00Z", p["cpo"], org_chart(c, "General"), "org-chart"),
        FileSpec("People", f"{s} Stakeholder Contacts.xlsx", f"{c.name} Stakeholder Contacts",
                 "Contains Personal Data", "2026-11-27T15:55:00Z", p["manager"],
                 stakeholder_contacts(c, "Contains Personal Data"), "stakeholder-contacts"),
        FileSpec("Board", f"{s} Board Pre-Read December 2026.pdf", f"{c.name}: Board Pre-Read, December 2026",
                 "Restricted - Financial", "2026-11-30T19:05:00Z", p["cfo"],
                 board_pre_read(c, "Restricted - Financial"), "board-pre-read"),
    ]
