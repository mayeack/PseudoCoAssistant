"""Tavrin: the Strategy, Board and People libraries."""
from __future__ import annotations

from types import SimpleNamespace
from typing import List

from .model import Bullets, Deck, Document, FileSpec, Pct, Section, Sheet, Slide, Table, Workbook


def priorities(c: SimpleNamespace, numbers: bool) -> List[str]:
    """The five FY27 priorities. ``numbers`` is True only for a Restricted -
    Financial file: the budget margin, the budget promotion rate and the FY27
    savings are unpublished budget numbers, so a Confidential file points at
    the budget instead of stating them. The margin gain is the budget's own
    (budget gross margin less the FY26 margin), so it always matches the tables."""
    f = c.f
    lost, gain = abs(f.gm_change), f.bud_gm_total - f.gm_total
    if numbers:
        margin = (f"Recover {gain:.1f} points of gross margin, from {f.gm_total:.1f}% in {f.FY} to "
                  f"{f.bud_gm_total:.1f}% in the {f.NFY} budget, through the 12 January 2027 price increase "
                  f"and a reset of trade terms.")
        promo = (f"Cut the promotion rate from {f.promo_rate_total:.1f}% to {f.bud_promo_rate:.1f}% of gross "
                 f"sales, starting with deal depth in the UK & Ireland.")
        savings = (f"Deliver {f.m(c.savings)} of supply chain savings in {f.NFY} on the way to a run rate of "
                   f"{f.m(c.savings_run_rate)} by the end of FY28.")
    else:
        margin = (f"Start to recover the {lost:.1f} points of gross margin lost in {f.FY} through the "
                  f"12 January 2027 price increase and a reset of trade terms; the {f.NFY} margin target is "
                  f"in the budget.")
        promo = (f"Cut the promotion rate from {f.promo_rate_total:.1f}% of gross sales, starting with deal "
                 f"depth in the UK & Ireland; the target rate is in the {f.NFY} budget.")
        savings = (f"Deliver the {f.NFY} supply chain savings in the budget on the way to a run rate of "
                   f"{f.m(c.savings_run_rate)} by the end of FY28.")
    return [
        margin,
        promo,
        "Reformulate Yuzara and the Orchard Row juice drinks below the new UK & Ireland levy threshold before "
        "1 April 2027.",
        savings,
        "Build Asia through the Sennet iced tea range and a second distributor partnership.",
    ]


def growth_deck(c: SimpleNamespace, label: str) -> Deck:
    f, p = c.f, c.people
    regions = Table(["Region", f"{f.FY} revenue ({f.unit})", f"{f.PFY} revenue ({f.unit})", "Growth",
                     f"{f.FY} gross margin"],
                    [[r, f.revenue_fy[r], f.p_revenue[r], f.growth[r], f.gm_fy[r]] for r in f.regions]
                    + [["Group", f.revenue_total, f.p_revenue_total, f.growth_total, f.gm_total]])
    return Deck(f"{c.name}: Growth Strategy {f.NFY} to FY29",
                f"Leadership conference, 24 September 2026 | Sensitivity: {label}", [
        Slide(f"Where {f.FY} left us", [
            f"Net revenue {f.m(f.revenue_total)}, up {f.growth_total:.1f}%; volume up {f.volume_growth_total:.1f}%",
            f"Gross margin {f.gm_total:.1f}%, down {abs(f.gm_change):.1f} points",
            f"Operating profit {f.m(f.op)}, a margin of {f.op_margin:.1f}% ({f.PFY}: {f.p_op_margin:.1f}%)",
            f"UK & Ireland margin fell {abs(f.gm_change_region['UK & Ireland']):.1f} points; Asia improved",
            f"Promotion spend {f.m(f.promo_total)}, {f.promo_rate_total:.1f}% of gross sales",
        ], notes=f"{p['ceo']} opens. Be direct: we grew, but we kept less of it. {p['cfo']} will show that "
                 f"the UK & Ireland gave up {abs(f.gm_change_region['UK & Ireland']):.1f} points of margin, "
                 f"most of it in promotions at Pennick & Vale. {p['uki']} knows this slide is coming."),
        Slide("Growth by region", [
            f"{f.FY} growth by region is the base for the plan",
            f"The {f.NFY} budget by region is in the {f.NFY} Budget and Forecast workbook",
        ], notes=f"The Middle East & Africa and Asia carry most of the budgeted volume growth. {p['asia']} "
                 f"will ask for more marketing money for Sennet; the answer is yes if the first half lands. "
                 f"Do not quote budget figures from this deck; they are in the budget workbook.",
              table=regions),
        Slide("Pricing and trade terms", [
            "Headline list price increase of 5.5% in the UK & Ireland and 4.0% in Continental Europe from "
            "12 January 2027; price letters go to customers on 2 November",
            "Trade terms reset: fewer unconditional discounts, more pay for performance",
            "The gross profit gain depends on where customers settle; the scenarios are in the pricing model",
            "Corriebeck water is held flat to protect its price point",
        ], notes=f"{p['pricing']} presents. We expect Pennick & Vale to resist hard; they are 18.0% of UK & "
                 f"Ireland revenue. The walk-away floors by customer sit in the pricing model and are not for "
                 f"wider circulation. {p['cco']} leads the negotiation with {p['accounts']}."),
        Slide("Promotions", [
            f"Promotion rate {f.promo_rate_total:.1f}% of gross sales, up from {f.p_promo_rate_total:.1f}%",
            f"UK & Ireland rate {f.promo_rate_fy['UK & Ireland']:.1f}%, the highest in the group",
            f"{f.NFY} target: a lower rate; the target and what it is worth are in the {f.NFY} budget",
            "Half-price deals on large cola bottles end in January 2027",
        ], notes=f"The margin diagnostic from {c.firm} showed that half-price deals on 1.5 litre cola lose "
                 f"money on every case once the customer's margin is paid. {p['cmo']} worries about losing "
                 f"shelf visibility; the plan moves that money to Tavrin Light displays."),
        Slide("Sugar levy", [
            "UK & Ireland: lower sugar threshold and higher bands from 1 April 2027",
            f"Annual gross cost across levy markets {f.m(f.levy_gross)}; {f.m(f.levy_net)} after reformulation",
            f"The additional levy cost in {f.NFY} is in the budget workbook",
            "Yuzara and Orchard Row juice drinks to be reformulated; Tavrin Original moves to smaller packs",
        ], notes=f"{p['public_affairs']} covers the policy. Proposals in two Continental European markets are "
                 f"not enacted and not budgeted. Tavrin Original will not be reformulated: {p['ceo']} has "
                 f"ruled that out."),
        Slide("Supply chain cost programme", [
            f"Target: {f.m(c.savings_run_rate)} of run-rate savings by the end of FY28; the {f.NFY} share is "
            f"in the budget",
            "European road freight tender: award in January 2027",
            f"Co-packer consolidation: the plan from {c.firm} is due on 25 September",
            "Line efficiency programme on the three largest production lines",
        ], notes=f"{p['coo']} owns this with {p['logistics']}. The savings baseline from {c.firm} is due on "
                 f"13 November; {p['cfo']} will not take savings numbers to the board without it."),
        Slide(f"{f.NFY} priorities", priorities(c, numbers=False),
              notes=f"Owners: pricing and promotions {p['cco']}, levy {p['cmo']}, supply chain {p['coo']}, "
                    f"Asia {p['asia']}."),
        Slide("Risks", [
            "Pennick & Vale holds out and pauses promotional slots through the first quarter of 2027",
            f"{c.rival.capitalize()} absorbs the levy instead of raising prices",
            "Freight tender savings arrive later than January 2027",
            "Levy proposals in Continental Europe are enacted",
        ], notes=f"{p['ceo']} wraps up. We think {c.rival} can afford to absorb the levy for a year; we cannot, "
                 f"and we will say so plainly to the board in December."),
    ])


def portfolio_strategy(c: SimpleNamespace, label: str) -> Document:
    f, p = c.f, c.people
    roles = {"Tavrin Original Cola": ("Core; protect margin", "Smaller packs in levy markets; full price increase"),
             "Tavrin Light": ("Growth in cola", "Lead media and displays; price increase held to 4.0%"),
             "Yuzara": ("Flavour brand most exposed to the levy", "Reformulate below the new threshold by March 2027"),
             "Orchard Row": ("Juice drinks; family occasions", "Reformulate two recipes; exit the 2 litre carton"),
             "Corriebeck": ("Water; traffic builder", "Hold price; grow in convenience"),
             "Sennet": ("Iced tea; Asia growth bet", "Second distributor partnership; three new flavours")}
    brands = Table(["Brand", "Role", f"Share of {f.FY} revenue", f"{f.FY} revenue ({f.unit})", f"{f.NFY} action"],
                   [[b, roles[b][0], f.brand_share[b], f.brand_revenue[b], roles[b][1]] for b in f.brands],
                   title="Brand roles")
    return Document(f"{c.name}: Portfolio Strategy {f.NFY} to FY29",
                    [("Client", c.name), ("Sensitivity", label), ("Author", f"{p['cmo']}, Chief Marketing Officer"),
                     ("Version", "2.0, 2 October 2026")], [
        Section("Summary", [
            f"{c.short} has six brands and earns {f.brand_share['Tavrin Original Cola']:.0f}% of its revenue "
            f"from one of them. Three of the six carry sugar levy exposure in the UK & Ireland from April 2027. "
            f"This strategy sets a role for each brand, says which recipes change, and moves investment toward "
            f"Tavrin Light and Sennet."]),
        Section("Brand roles", [brands]),
        Section("Sugar levy response", [
            f"At announced rates the annual gross cost of levies and excise is {f.m(f.levy_gross)}. "
            f"Reformulating Yuzara and two Orchard Row recipes, and moving Tavrin Original to smaller packs, is "
            f"expected to offset {f.m(f.levy_offset)}, leaving {f.m(f.levy_net)}.",
            "Tavrin Original Cola keeps its recipe. Consumer research in June 2026 showed loyal drinkers would "
            "notice a change and a third said they would switch."]),
        Section("Pack and price architecture", [
            "Large bottles are where promotions are deepest and margins thinnest. The 4 x 1.5 litre pack loses "
            "its half-price deal in January 2027, and a new 6 x 250 ml can pack gives a shelf price under the "
            "main price point after the levy."]),
        Section("Where investment moves", [Bullets([
            "Media: from Tavrin Original to Tavrin Light, half of cola media by June 2027.",
            "Trade spend: from price promotions to displays and chilled space.",
            "Innovation: Sennet flavours for Asia; no new carbonated brands before FY29.",
        ])]),
        Section("Competition", [
            f"We expect {c.rival} to absorb the new levy bands for at least a year and to keep its promotions "
            f"deep. We will not match that; we will defend distribution and let price gaps widen on large packs."]),
        Section(f"{f.NFY} priorities", [Bullets(priorities(c, numbers=False))]),
    ])


def org_chart(c: SimpleNamespace, label: str) -> Deck:
    p = c.people
    return Deck(f"{c.name}: Organisation Chart", f"Updated 14 October 2026 | Sensitivity: {label}", [
        Slide("Board and executive committee", table=Table(["Name", "Role", "Reports to"], [
            [p["chair"], "Chair of the Board", "Board"],
            [p["ceo"], "Chief Executive Officer", p["chair"]],
            [p["cfo"], "Chief Financial Officer", p["ceo"]],
            [p["cco"], "Chief Commercial Officer", p["ceo"]],
            [p["coo"], "Chief Operating Officer", p["ceo"]],
            [p["cmo"], "Chief Marketing Officer", p["ceo"]],
            [p["cpo"], "Chief People Officer", p["ceo"]],
            [p["gc"], "General Counsel", p["ceo"]],
        ]), notes=f"Eight members. {p['coo']} joined in February 2026 and leads the supply chain cost programme."),
        Slide("Regional managing directors", table=Table(["Name", "Role", "Reports to"], [
            [p["uki"], "Managing Director, UK & Ireland", p["cco"]],
            [p["ce"], "Managing Director, Continental Europe", p["cco"]],
            [p["mea"], "Managing Director, Middle East & Africa", p["cco"]],
            [p["asia"], "Managing Director, Asia", p["ceo"]],
        ]), notes="Asia reports directly to the Chief Executive Officer while the region is being built."),
        Slide("Commercial, finance and operations leadership", table=Table(["Name", "Role", "Reports to"], [
            [p["pricing"], "Director of Pricing and Trade Terms", p["cco"]],
            [p["accounts"], "National Account Director, UK grocery", p["uki"]],
            [p["controller"], "Group Financial Controller", p["cfo"]],
            [p["fpa"], "Head of Financial Planning and Analysis", p["cfo"]],
            [p["procurement"], "Head of Procurement", p["coo"]],
            [p["logistics"], "Head of Logistics", p["coo"]],
            [p["public_affairs"], "Director of Public Affairs", p["gc"]],
            [p["pmo"], "Head of the Programme Management Office", p["cfo"]],
        ]), notes=f"The Programme Management Office runs the Margin Recovery Programme governance for the "
                 f"programme's sponsor, {p['cfo']}, Chief Financial Officer."),
    ])


def board_pre_read(c: SimpleNamespace, label: str) -> Document:
    f, p = c.f, c.people
    perf = Table([f.unit, f.FY, f.PFY, "Change"], [
        ["Net revenue", f.revenue_total, f.p_revenue_total, f.growth_total],
        ["Gross profit", f.gp_total, f.p_gp_total, Pct(round(100 * (f.gp_total / f.p_gp_total - 1), 1))],
        ["Operating profit", f.op, f.p_op, Pct(round(100 * (f.op / f.p_op - 1), 1))],
        ["Profit for the year", f.profit, f.p_profit, Pct(round(100 * (f.profit / f.p_profit - 1), 1))],
        ["Net debt", f.net_debt, f.p_net_debt, Pct(round(100 * (f.net_debt / f.p_net_debt - 1), 1))],
    ], title=f"Year ended {c.fy_end}")
    quarter = Table(["Region", f"Q1 {f.NFY} budget", f"Q1 {f.NFY} actual", "Variance"], c.q1 + [c.q1_total],
                    title=f"First quarter {f.NFY} net revenue against budget ({f.unit})")
    customers = Table(["Customer", "Share of region revenue", "Increase asked", "Customer counter", "Status"],
                      [[r[0], Pct(r[2]), Pct(r[3]), Pct(r[4]), r[6]] for r in c.pricing["retailers"]],
                      title="Price increase: customer positions at 20 November 2026")
    # The two customers the paper quotes, read from the pricing model's own rows.
    by_name = {r[0]: r for r in c.pricing["retailers"]}
    pennick, lumaro = by_name["Pennick & Vale"], by_name["Lumaro Hypermarkets"]
    return Document(f"{c.name}: Board Pre-Read, December 2026",
                    [("Client", c.name), ("Sensitivity", label), ("Meeting", "Board of Directors, 3 December 2026"),
                     ("From", f"{p['ceo']}, Chief Executive Officer, and {p['cfo']}, Chief Financial Officer"),
                     ("Circulated", "26 November 2026 to directors only")], [
        Section("Chief Executive's summary", [
            f"The first quarter of {f.NFY} was {f.m(abs(c.q1_total[3]))} below budget on net revenue: "
            f"shortfalls of {f.m(abs(c.q1[0][3]))} in the UK & Ireland and {f.m(abs(c.q1[1][3]))} in "
            f"Continental Europe, partly offset by the Middle East & Africa and Asia. The January price "
            f"increase is agreed with four customers and resisted by "
            f"Pennick & Vale, our largest. The supply chain cost programme has a target of {f.m(c.savings)} "
            f"this year; the savings baseline is not yet signed off, so this paper gives the target and not "
            f"a forecast."]),
        Section(f"{f.FY} results", [perf,
            f"Gross margin was {f.gm_total:.1f}% ({f.PFY}: {f.p_gm_total:.1f}%) and the promotion rate "
            f"{f.promo_rate_total:.1f}% of gross sales ({f.PFY}: {f.p_promo_rate_total:.1f}%). Dividends paid "
            f"were {f.m(f.dividends)}, {f.payout:.1f}% of profit."]),
        Section(f"First quarter {f.NFY} trading", [quarter,
            f"The full-year forecast for net revenue is {f.m(f.fc_total)}, {f.m(abs(f.fc_var_total))} below the "
            f"budget of {f.m(f.bud_total)}."]),
        Section("Pricing negotiations", [customers,
            f"{pennick[0]} has countered at {pennick[4]:.1f}% and paused our promotional slots for January. "
            f"Management asks the board to note a walk-away floor of {pennick[5]:.1f}% for {pennick[0]} and "
            f"{lumaro[5]:.1f}% for {lumaro[0]}. If resisting customers settle near their counters the gross profit gain is "
            f"{f.m(c.base_gp)} against {f.m(c.plan_gp)} in the budget."]),
        Section("Sugar levy exposure", [
            f"Annual gross cost at announced rates is {f.m(f.levy_gross)} and net exposure after reformulation "
            f"and pack changes is {f.m(f.levy_net)}. The {f.NFY} budget carries {f.m(f.levy_budget)} of "
            f"additional cost for the final quarter. Proposals in two Continental European markets would add "
            f"{f.m(f.levy[2]['gross'])} a year if enacted."]),
        Section("Supply chain cost programme", [
            f"The target is {f.m(c.savings_run_rate)} of run-rate savings by the end of FY28. The freight "
            f"tender will be awarded in January 2027 and co-packers reduce from seven to four by June 2027."]),
        Section(f"{f.NFY} priorities", [Bullets(priorities(c, numbers=True))]),
        Section("Decisions requested", [Bullets([
            "Note the walk-away floors for the January 2027 price increase.",
            f"Approve {f.cur}46.0m of capital expenditure on line efficiency on the three largest production lines.",
            f"Approve an interim dividend of {f.cur}48.0m, payable in February 2027.",
            "Approve the award criteria for the European road freight tender.",
        ])]),
        Section("Principal risks", [Bullets([
            "Pennick & Vale keeps promotional slots paused into the spring.",
            f"{c.rival.capitalize()} absorbs the levy and widens the price gap.",
            "Supply chain savings slip into FY28.",
            "Refinancing of the €300.0m term loan due in November 2027.",
        ])]),
    ])


def stakeholder_contacts(c: SimpleNamespace, label: str) -> Workbook:
    p = c.people

    def row(key: str, title: str, mobile: str, role: str, stance: str, note: str, last: str) -> List[str]:
        name = p[key]
        email = name.lower().replace(" ", ".") + "@" + c.domain
        # Ofcom reserves 07700 900000 to 900999 for drama: these UK mobiles can never be allocated.
        return [name, title, email, f"+44 7700 9001{mobile}", role, stance, note, last]

    rows = [
        row("ceo", "Chief Executive Officer", "21", "Decision maker", "Supportive",
            "Hired the firm personally in early 2026, when the margin decline became clear. Impatient with "
            "detail; wants to know what he should tell the board. Has ruled out reformulating Tavrin Original.",
            "10 November 2026"),
        row("cfo", "Chief Financial Officer", "38", "Decision maker", "Critical",
            "Sponsor of the programme. Unhappy that the supply chain savings tracker is late and has said "
            "she will not take savings numbers to the board without it. Thinks the team accepted the sites' excuses too easily. "
            "Responds well to a dated recovery plan.", "19 November 2026"),
        row("cco", "Chief Commercial Officer", "44", "Decision maker", "Supportive",
            "Leads the price negotiations herself. Believes Pennick & Vale will fold by February; the pricing "
            "director does not agree.", "17 November 2026"),
        row("coo", "Chief Operating Officer", "52", "Decision maker", "Champion",
            "New in role and wants the cost programme to be his first visible result. Protective of the site "
            "managers; raise data problems with him privately first.", "18 November 2026"),
        row("procurement", "Head of Procurement", "67", "Gatekeeper", "Resistant",
            "Pushing back on renewal. Says the supply chain work should move in-house after February 2027 and "
            "that any further fees must be tied to delivered savings. Has asked two other firms for quotes.",
            "12 November 2026"),
        row("pricing", "Director of Pricing and Trade Terms", "73", "Day-to-day lead", "Champion",
            "Owner of the pricing model and our strongest supporter. Privately expects Pennick & Vale to settle "
            "below the walk-away floor.", "20 November 2026"),
        row("uki", "Managing Director, UK & Ireland", "85", "Influencer", "Defensive",
            "Feels singled out by the margin diagnostic. Long personal relationship with the Pennick & Vale "
            "commercial director; reluctant to push them.", "13 November 2026"),
        row("logistics", "Head of Logistics", "91", "Data owner", "Cautious",
            "Runs the freight tender. Worried the tender will damage a carrier relationship he has held for "
            "ten years. Slow with data from the two late sites.", "16 November 2026"),
        row("cmo", "Chief Marketing Officer", "16", "Influencer", "Cautious",
            "Concerned that fewer promotions will cost shelf visibility. Supportive of the Tavrin Light plan.",
            "2 October 2026"),
        row("pmo", "Head of the Programme Management Office", "29", "Day-to-day lead", "Supportive",
            "Runs the steering committee and the action log. On leave from 23 November to 4 December; her "
            "deputy covers.", "10 November 2026"),
        row("fpa", "Head of Financial Planning and Analysis", "57", "Data owner", "Neutral",
            "Owns the budget and forecast model. Helpful when asked in writing with a deadline.",
            "18 November 2026"),
        row("accounts", "National Account Director, UK grocery", "64", "Influencer", "Sceptical",
            "Handles Pennick & Vale day to day. Thinks the increase is too high and has said so to the customer, "
            "which has not helped.", "11 November 2026"),
    ]
    contacts = Table(["Name", "Title", "Email", "Mobile", "Role in the engagement", "Stance", "Relationship note",
                      "Last contact"], rows, title="Client stakeholders", name="StakeholderContacts")
    team = Table(["Name", "Role", "Email", "Mobile"], [
        [p["partner"], "Engagement partner, pricing practice lead", f"marcus.bell@{c.firm_domain}", "+1 (646) 555-0118"],
        [p["manager"], "Engagement manager", f"dana.lee@{c.firm_domain}", "+1 (646) 555-0152"],
        [p["supply"], "Supply chain lead", f"ravi.patel@{c.firm_domain}", "+1 (646) 555-0174"],
        [p["analyst"], "Analyst", f"sam.ortiz@{c.firm_domain}", "+1 (646) 555-0189"],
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
        FileSpec("Strategy", f"{s} Growth Strategy {f.NFY}-FY29.pptx", f"{c.name}: Growth Strategy {f.NFY} to FY29",
                 "Confidential", "2026-09-23T18:20:00Z", p["ceo"], growth_deck(c, "Confidential"), "growth-strategy"),
        FileSpec("Strategy", f"{s} Portfolio Strategy {f.NFY}-FY29.docx",
                 f"{c.name}: Portfolio Strategy {f.NFY} to FY29", "Confidential", "2026-10-02T11:25:00Z",
                 p["cmo"], portfolio_strategy(c, "Confidential"), "portfolio-strategy"),
        FileSpec("People", f"{s} Organisation Chart.pptx", f"{c.name}: Organisation Chart", "General",
                 "2026-10-14T09:10:00Z", p["cpo"], org_chart(c, "General"), "org-chart"),
        FileSpec("People", f"{s} Stakeholder Contacts.xlsx", f"{c.name} Stakeholder Contacts",
                 "Contains Personal Data", "2026-11-20T14:30:00Z", p["manager"],
                 stakeholder_contacts(c, "Contains Personal Data"), "stakeholder-contacts"),
        FileSpec("Board", f"{s} Board Pre-Read December 2026.pdf", f"{c.name}: Board Pre-Read, December 2026",
                 "Restricted - Financial", "2026-11-26T18:40:00Z", p["cfo"],
                 board_pre_read(c, "Restricted - Financial"), "board-pre-read"),
    ]
