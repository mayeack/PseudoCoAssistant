"""Corvane: the base figures, the people and the file list.

Everything here is fictional: the company, its brands, its retailers and every
human named. Nothing in this client's files may name the other client; the
competitor is always "our largest cola rival".
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Dict, List, Tuple

from . import corvane_engagement, corvane_strategy, finance_files
from .finance import derive
from .model import FileSpec

KEY = "corvane"
FIRM = "PseudoCo"

BASE: Dict[str, Any] = {
    "currency": "$", "fy": 26,
    "regions": ["North America", "Europe", "Latin America", "Asia Pacific"],
    # Net revenue, $m, Q1 (October to December 2025) to Q4 (July to September 2026).
    "revenue": {"North America": [512.4, 468.9, 541.2, 563.8], "Europe": [301.5, 276.2, 322.7, 338.1],
                "Latin America": [188.3, 174.6, 196.4, 205.2], "Asia Pacific": [142.1, 151.3, 158.6, 167.4]},
    "cogs": {"North America": [289.5, 267.3, 312.8, 329.3], "Europe": [177.9, 164.6, 194.3, 206.2],
             "Latin America": [113.9, 106.5, 120.6, 127.2], "Asia Pacific": [78.9, 84.4, 88.8, 94.4]},
    "promo": {"North America": [71.2, 66.8, 79.5, 86.1], "Europe": [38.4, 36.1, 43.0, 47.3],
              "Latin America": [19.6, 18.4, 21.1, 22.4], "Asia Pacific": [12.8, 13.9, 14.6, 15.7]},
    # Million unit cases.
    "volume": {"North America": [61.8, 56.9, 64.7, 66.9], "Europe": [37.2, 34.3, 39.5, 41.1],
               "Latin America": [30.9, 28.8, 32.0, 33.2], "Asia Pacific": [22.4, 23.7, 24.6, 25.8]},
    "prior": {"North America": {"revenue": 2011.6, "cogs": 1126.5, "promo": 268.4, "volume": 249.1},
              "Europe": {"revenue": 1207.4, "cogs": 700.3, "promo": 148.9, "volume": 152.8},
              "Latin America": {"revenue": 716.9, "cogs": 430.1, "promo": 74.2, "volume": 120.6},
              "Asia Pacific": {"revenue": 561.3, "cogs": 311.5, "promo": 50.3, "volume": 89.7}},
    "opex": {"Selling and marketing costs": [142.6, 138.2, 151.4, 156.9],
             "Distribution costs": [98.3, 92.7, 104.6, 108.8],
             "Administrative costs": [61.4, 60.8, 62.9, 64.1]},
    "prior_opex": {"Selling and marketing costs": 561.7, "Distribution costs": 381.2,
                   "Administrative costs": 240.6},
    "finance_costs": (62.4, 58.1),
    "tax": (155.3, 164.9),
    "assets": {"Property and equipment": (2180.5, 2068.3), "Goodwill and brands": (1385.0, 1385.0),
               "Inventories": (412.6, 388.9), "Trade receivables": (598.4, 561.2),
               "Cash and cash equivalents": (301.7, 344.8)},
    "liabilities": {"Borrowings": (1420.0, 1465.0), "Trade payables and accruals": (842.3, 801.6),
                    "Trade promotion accruals": (148.9, 127.4), "Provisions": (46.5, 28.0)},
    "capex": 268.0,
    "brands": [("Corvane Classic", 46), ("Corvane Zero Sugar", 21), ("Citravo", 14), ("Dovanta", 9),
               ("Rushline", 5), ("Other and licensed brands", 5)],
    "budget": {
        "growth": {"North America": 4.0, "Europe": 3.5, "Latin America": 6.0, "Asia Pacific": 8.5},
        "gross_margin": {"North America": 42.8, "Europe": 40.8, "Latin America": 39.2, "Asia Pacific": 44.4},
        "promo_rate": 10.5,
        "opex": 1290.0,
        "forecast_factor": {"North America": 0.985, "Europe": 0.99, "Latin America": 1.006, "Asia Pacific": 1.01},
        "forecast_basis": "One month of actuals (October 2026) plus eleven months of forecast",
        # The two price increase rows (North America, Europe) are written from the price ladder and
        # the retailer positions when the context is built (price_assumptions, below PRICING) and put
        # first, so the budget and the pricing model cannot disagree.
        "assumptions": [
            ("Volume", "Down 0.8% in North America, flat in Europe, for the full year",
             "Includes a 3.8% volume loss from the price increase over its eight months, partly offset by new listings"),
            ("Sweetener cost", "Up 9%", "Contracts cover 70% of the FY27 requirement"),
            ("Aluminium cost", "Up 6%", "Hedged to June 2027"),
            ("Promotion rate", "10.5% of gross sales", "By ending the deepest multi-buy deals"),
            ("Sugar levy", "$9.7m of additional cost in the year",
             "Northern Europe from 1 April 2027; Latin America indexation from 1 January 2027"),
            ("Procurement and line efficiency savings", "$60.0m", "Sweetener contracts, aluminium hedging and canning line upgrades"),
            ("Exchange rate", "1.08 dollars to the euro", "Budget rate; half of the euro exposure is hedged"),
        ],
    },
    "levy": [
        {"cluster": "Northern Europe", "status": "Enacted; tiered levy from 1 April 2027",
         "litres": 312, "rate": 8.5, "offset": 9.5, "budget": 8.5},
        {"cluster": "Southern Europe", "status": "Rate rise under consultation",
         "litres": 185, "rate": 4.5, "offset": 2.1, "budget": 0.0},
        {"cluster": "Latin America", "status": "In force; rate indexed from 1 January 2027",
         "litres": 420, "rate": 3.2, "offset": 3.0, "budget": 1.2},
    ],
}

# The people named across the files (all fictional).
PEOPLE = {
    "chair": "Leonard Ashby", "ceo": "Helena Varga", "cfo": "Florian Hollweg",
    "cco": "Priyanka Deshmukh", "csco": "Desmond Adeyinka", "cmo": "Ingrid Vestergaard",
    "cpo": "Haruka Nishizawa", "gc": "Maristela Oyarbide", "cio": "Eskil Brattvold",
    "na": "Garrett Wingate", "eu": "Annika Brandt", "la": "Esteban Valdivieso", "ap": "Mei-Lin Chua",
    "rgm": "Samira Farouk", "procurement": "Callum Whitfield", "controller": "Edith Marlowe",
    "fpa": "Jerome Bassett", "transformation": "Owen Draper", "accounts": "Dolores Whitaker",
    "regulatory": "Diederik Wijngaarde", "ea": "Tamsin Avery",
    # The firm's engagement team.
    "partner": "Marcus Bell", "manager": "Elena Sousa", "analyst": "Grace Lin",
}

PRICING: Dict[str, Any] = {
    "owner": "Samira Farouk, Vice President Revenue Growth Management",
    "version": "4.2, 24 November 2026",
    "effective": "effective 1 February 2027",
    "purpose": "Purpose: the planned FY27 list price increase by pack and channel, the volume response "
               "expected, and where each retailer stands.",
    "handling": "Handling: walk-away floors and retailer counters are for the pricing team and the "
                "executive committee only. Do not share outside that group or with any retailer.",
    "ladder_note": "Prices are per unit case. Net price is the list price less trade terms; cost per case "
                   "includes the sweetener and aluminium increases in the budget.",
    "elasticity_note": "Elasticities are estimated from 104 weeks of retailer scan data to September 2026.",
    "retailer_note": "Positions as of 24 November 2026. The walk-away floor is the lowest increase the "
                     "executive committee has authorised for that retailer.",
    "scenario_note": "Effects are against FY26 and cover the eight months from 1 February 2027.",
    # pack, channel, FY26 list price per case, planned increase %, trade terms %, FY27 cost per case
    "ladder": [
        ("Corvane Classic 12 x 355 ml cans", "Grocery", 9.80, 6.5, 22.5, 4.96),
        ("Corvane Classic 6 x 1.5 l bottles", "Grocery", 8.40, 6.5, 24.0, 4.30),
        ("Corvane Zero Sugar 12 x 355 ml cans", "Grocery", 9.80, 5.0, 22.0, 4.65),
        ("Citravo 12 x 355 ml cans", "Grocery", 9.20, 6.5, 23.5, 4.80),
        ("Corvane Classic 24 x 500 ml bottles", "Convenience", 21.60, 7.5, 14.0, 9.90),
        ("Rushline 12 x 250 ml cans", "Convenience", 16.40, 5.0, 15.0, 7.20),
        ("Dovanta 12 x 330 ml cans", "Grocery", 7.90, 4.0, 20.0, 3.79),
        ("Corvane Classic 24 x 355 ml cans", "Wholesale club", 17.90, 6.0, 12.0, 9.55),
    ],
    # segment, own-price elasticity, (brand, channel) whose ladder increase the segment takes,
    # confidence. The planned increase is read from the ladder (priced, below), never typed here.
    "elasticity": [
        ("Cola, full sugar, grocery multipacks", -1.4, ("Corvane Classic", "Grocery"), "High"),
        ("Cola, zero sugar, grocery multipacks", -1.2, ("Corvane Zero Sugar", "Grocery"), "High"),
        ("Flavoured carbonates (Citravo)", -2.0, ("Citravo", "Grocery"), "Medium"),
        ("Immediate consumption, convenience", -0.7, ("Corvane Classic", "Convenience"), "High"),
        ("Sparkling water (Dovanta)", -1.4, ("Dovanta", "Grocery"), "Low"),
        ("Energy (Rushline)", -0.9, ("Rushline", "Convenience"), "Medium"),
    ],
    # retailer, region, share of region revenue %, increase asked %, counter %, walk-away floor %, status, next step
    "retailers": [
        ("Halvern Markets", "North America", 14.0, 6.5, 2.0, 4.5, "Resisting",
         "Chief executives speak on 9 December; Halvern threatens to delist two Citravo packs"),
        ("Dorrance Grocers", "North America", 9.5, 6.5, 4.0, 4.0, "Accepted in principle",
         "Phased: 2.5% in February and 1.5% in June; joint business plan to be signed"),
        ("Quillby Wholesale Club", "North America", 8.0, 6.0, 6.0, 4.5, "Accepted", "Signed 21 November 2026"),
        ("Meridale Convenience", "North America", 6.5, 7.5, 3.0, 5.5, "Resisting",
         "Counter-offer due 5 December; trade a display programme for the gap"),
        ("Brannock Supermarkets", "Europe", 11.0, 5.0, 2.5, 3.5, "Resisting", "Second round on 11 December"),
        ("Veldkamp Retail", "Europe", 7.5, 5.0, 4.5, 3.5, "Accepted", "Signed 14 November 2026 at 4.5%"),
    ],
    # scenario, average increase %, volume effect %, net revenue effect $m, gross profit effect $m, comment
    "scenarios": [
        ("Plan: the full increase lands", 6.0, -3.8, 182.0, 150.0, "In the FY27 budget"),
        ("Base case: resisting retailers settle near their counters", 4.4, -2.7, 131.0, 108.0,
         "Basis of the latest forecast"),
        ("Downside: Halvern delists two Citravo packs", 4.0, -4.9, 96.0, 71.0, "Includes the lost Citravo volume"),
        ("Walk-away floor at every retailer", 4.3, -2.5, 128.0, 105.0, "The minimum acceptable outcome"),
    ],
}


def brand_of(pack: str) -> str:
    """The brand a ladder pack belongs to (the longest brand name it starts with)."""
    return max((b for b, _ in BASE["brands"] if pack.startswith(b)), key=len)


def ladder_rate(ladder: List[Any], brand: str, channel: str = "") -> float:
    """The planned increase of the first ladder pack of ``brand`` (in ``channel``, if given)."""
    return next(row[3] for row in ladder if brand_of(row[0]) == brand and (not channel or row[1] == channel))


def price_assumption(ladder: List[Any]) -> Tuple[str, str, str]:
    """The budget's North America price increase assumption, written from the price
    ladder: each channel's headline is its first pack's increase, and every brand
    that takes a different increase in that channel is named with its own."""
    channels: Dict[str, List[Any]] = {}
    for row in ladder:
        channels.setdefault(row[1], []).append(row)
    parts = []
    for channel, rows in channels.items():
        headline = rows[0][3]
        others = []
        for pack, _channel, _price, rise, _terms, _cost in rows:
            named = f"{brand_of(pack)} {rise:.1f}%"
            if rise != headline and named not in others:
                others.append(named)
        parts.append(f"{channel} {headline:.1f}%" + (f" ({', '.join(others)})" if others else ""))
    return ("List price increase, North America", f"{ladder[0][3]:.1f}% from 1 February 2027", "; ".join(parts))


def europe_rate(pricing: Dict[str, Any]) -> float:
    """The Europe list price increase: what every Europe retailer is asked for."""
    asks = {r[3] for r in pricing["retailers"] if r[1] == "Europe"}
    assert len(asks) == 1, asks
    return asks.pop()


def zero_sugar_brand() -> str:
    return next(b for b, _ in BASE["brands"] if b.endswith("Zero Sugar"))


def price_assumptions(pricing: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """Both price increase rows of the budget, from the ladder and the Europe asks."""
    zero = ladder_rate(pricing["ladder"], zero_sugar_brand())
    return [price_assumption(pricing["ladder"]),
            ("List price increase, Europe", f"{europe_rate(pricing):.1f}% from 1 February 2027",
             f"Zero sugar held at {zero:.1f}% in every market")]


def priced(pricing: Dict[str, Any]) -> Dict[str, Any]:
    """The pricing data as the files show it: each elasticity segment's planned
    increase is the ladder's own for its brand and channel."""
    return dict(pricing, elasticity=[(segment, e, ladder_rate(pricing["ladder"], *source), confidence)
                                     for segment, e, source, confidence in pricing["elasticity"]])


# The engagement the firm runs for this client.
ENGAGEMENT: Dict[str, Any] = {
    "name": "Revenue Growth Management Programme",
    "code": "CV-RGM-2026",
    "start": "1 June 2026", "end": "31 March 2027",
    "fee": 3640000,
    # id, deliverable, due, status
    "deliverables": [
        ("D1", "Pricing waterfall and margin diagnostic", "31 July 2026", "Accepted 7 August 2026"),
        ("D2", "FY27 price increase plan and retailer negotiation playbook", "25 September 2026",
         "Accepted 2 October 2026"),
        ("D3", "Promotion effectiveness model and FY27 promotion calendar", "30 October 2026",
         "Delivered 20 November 2026, three weeks late; acceptance pending"),
        ("D4", "Pack and price architecture for the Northern Europe sugar levy", "18 December 2026", "On track"),
        ("D5", "Negotiation support and price realisation tracking", "26 February 2027", "Not started"),
        ("D6", "Capability handover and final report", "19 March 2027", "Not started"),
    ],
    # milestone, trigger, share of the fee %
    "milestones": [("M1", "Contract signature", 15), ("M2", "Acceptance of D1", 20), ("M3", "Acceptance of D2", 20),
                   ("M4", "Acceptance of D3", 20), ("M5", "Acceptance of D4", 15), ("M6", "Final report", 10)],
}


def context(client: Dict[str, Any]) -> SimpleNamespace:
    pricing = priced(PRICING)
    base = dict(BASE, budget=dict(BASE["budget"], assumptions=price_assumptions(PRICING)
                                  + list(BASE["budget"]["assumptions"])))
    f = derive(base)
    name = client["display_name"]
    short = name.split()[0]
    c = SimpleNamespace(key=KEY, name=name, short=short, firm=FIRM, f=f, people=PEOPLE, pricing=pricing,
                        engagement=ENGAGEMENT, domain=f"{KEY}.example", firm_domain="pseudoco.example",
                        rival="our largest cola rival")
    c.fy_end = "30 September 2026"
    # Price increases quoted in prose, read from the ladder and the retailer asks like the budget rows.
    ladder = PRICING["ladder"]
    c.na_rate, c.eu_rate = ladder[0][3], europe_rate(PRICING)
    c.classic, c.zero = BASE["brands"][0][0], zero_sugar_brand()
    c.zero_gap = ladder_rate(ladder, c.classic, "Grocery") - ladder_rate(ladder, c.zero, "Grocery")
    c.convenience_rate = ladder_rate(ladder, c.classic, "Convenience")
    c.grocery_rate = ladder_rate(ladder, c.classic, "Grocery")
    c.statements_approved = "24 November 2026"
    c.ceo, c.cfo, c.controller, c.fpa_lead = PEOPLE["ceo"], PEOPLE["cfo"], PEOPLE["controller"], PEOPLE["fpa"]
    c.margin_reason = ("sweetener and aluminium costs rose faster than prices and promotion spend "
                       "increased in North America and Europe")
    c.segment_comment = (
        f"Gross margin fell in North America ({f.gm_change_region['North America']:+.1f} points), Europe "
        f"({f.gm_change_region['Europe']:+.1f} points) and Latin America "
        f"({f.gm_change_region['Latin America']:+.1f} points); Asia Pacific was the only region to grow "
        f"revenue by more than 10% ({f.growth['Asia Pacific']:.1f}%).")
    halvern = PRICING["retailers"][0]
    c.statement_notes = [
        ("Trade promotion accruals",
         f"Trade promotion spend is deducted from revenue when the goods are delivered. The accrual for "
         f"promotions run but not yet settled with retailers was {f.m(f.liabilities['Trade promotion accruals'][0])} "
         f"at the year end ({f.PFY}: {f.m(f.liabilities['Trade promotion accruals'][1])})."),
        ("Sugar levy",
         f"Provisions include {f.cur}18.5m for sugar levy charges in Latin America that are disputed with "
         f"the tax authorities. A tiered levy enacted in the Northern Europe cluster takes effect on 1 April "
         f"2027. At {f.FY} volumes and announced rates the annual gross cost across all levy markets is "
         f"estimated at {f.m(f.levy_gross)}, or {f.m(f.levy_net)} after planned reformulation and pack changes."),
        ("Customer concentration",
         f"The largest customer, {halvern[0]}, accounted for {halvern[2]:.1f}% of North America revenue. No "
         f"other customer accounted for more than 10% of a region's revenue except Brannock Supermarkets in "
         f"Europe (11.0%)."),
        ("Events after the reporting date",
         "On 2 November 2026 the group announced a list price increase to its North America and Europe "
         "customers, effective 1 February 2027. Negotiations with several large retailers had not concluded "
         "when these statements were approved."),
    ]
    c.accounts_comment = (
        f"Full year: net revenue {f.m(f.revenue_total)} ({f.growth_total:+.1f}%), gross margin "
        f"{f.gm_total:.1f}% ({f.gm_change:+.1f} points), operating profit {f.m(f.op)}.")
    c.margin_comment = ("Gross margin fell in every quarter of the year in North America, Europe and Latin "
                        "America as sweetener and aluminium costs outran pricing.")
    c.promo_comment = (f"Promotion spend rose {f.promo_growth:.1f}% in the year; the fourth quarter rate of "
                       f"{f.promo_rate_q[3]:.1f}% is the highest on record.")
    c.budget_status = "Approved by the executive committee on 20 November 2026; to the board on 9 December 2026"
    resisting = [r[0] for r in PRICING["retailers"] if r[6] == "Resisting"]
    c.forecast_comment = (f"North America and Europe are forecast below budget because {', '.join(resisting[:-1])} "
                          f"and {resisting[-1]} are resisting the February price increase.")
    c.forecast_drivers = {
        "North America": "Halvern Markets and Meridale Convenience resisting the price increase",
        "Europe": "Brannock Supermarkets resisting the price increase",
        "Latin America": "Stronger cola volume in October",
        "Asia Pacific": "Dovanta and zero sugar ahead of plan",
    }
    c.bridge = [("Price increase", 150.0), ("Volume and mix", 38.0), ("Commodity cost inflation", -110.0),
                ("Sugar levy", -f.levy_budget), ("Lower promotion spend", 30.0),
                ("Procurement and line efficiency savings", 60.0)]
    c.bridge_other = "Operating cost inflation and brand investment"
    steps = dict(c.bridge)
    c.savings, c.promo_saving = steps["Procurement and line efficiency savings"], steps["Lower promotion spend"]
    c.plan_gp, c.base_gp = PRICING["scenarios"][0][4], PRICING["scenarios"][1][4]
    # Figures typed into the assumption notes and the narrative must match the derived ones.
    assert steps["Price increase"] == c.plan_gp and PRICING["scenarios"][0][2] == -3.8
    assert f"{f.promo_rate_total:.1f}" == "11.4" and f"{f.bud_promo_rate:.1f}" == "10.5", f.promo_rate_total
    assert f.m(f.levy_budget) == "$9.7m" and f.m(c.savings) == "$60.0m", (f.levy_budget, c.savings)
    c.levy_comment = (f"The {f.NFY} budget carries {f.m(f.levy_budget)} of additional levy cost. The annual "
                      f"gross cost and the net exposure at {f.FY} volumes are in the {f.FY} annual financial "
                      f"statements.")
    return c


def files(client: Dict[str, Any]) -> List[FileSpec]:
    c = context(client)
    f, s = c.f, c.short
    restricted, confidential = "Restricted - Financial", "Confidential"
    specs = [
        FileSpec("Finance", f"{s} Annual Financial Statements {f.FY}.pdf",
                 f"{c.name} Annual Financial Statements {f.FY}", confidential, "2026-11-24T16:40:00Z",
                 PEOPLE["controller"], finance_files.annual_statements(c, f, confidential), "annual-statements"),
        FileSpec("Finance", f"{s} Management Accounts {f.FY}.xlsx", f"{c.name} Management Accounts {f.FY}",
                 confidential, "2026-10-21T11:05:00Z", PEOPLE["controller"],
                 finance_files.management_accounts(c, f, confidential), "management-accounts"),
        FileSpec("Finance", f"{s} {f.NFY} Budget and Forecast.xlsx", f"{c.name} {f.NFY} Budget and Forecast",
                 restricted, "2026-11-27T09:20:00Z", PEOPLE["fpa"],
                 finance_files.budget_forecast(c, f, restricted), "budget-forecast"),
        FileSpec("Finance", f"{s} Pricing Model {f.NFY}.xlsx", f"{c.name} Pricing Model {f.NFY}",
                 restricted, "2026-11-24T18:12:00Z", PEOPLE["rgm"],
                 finance_files.pricing_model(c, f, restricted), "pricing-model"),
    ]
    return specs + corvane_strategy.files(c) + corvane_engagement.files(c)
