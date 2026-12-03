"""Tavrin: the base figures, the people and the file list.

Everything here is fictional: the company, its brands, its retailers and every
human named. Nothing in this client's files may name the other client; the
competitor is always "our largest cola rival".
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Dict, List

from . import finance_files, tavrin_engagement, tavrin_strategy
from .finance import derive, r1
from .model import FileSpec

KEY = "tavrin"
FIRM = "PseudoCo"

BASE: Dict[str, Any] = {
    "currency": "€", "fy": 26,
    "regions": ["UK & Ireland", "Continental Europe", "Middle East & Africa", "Asia"],
    # Net revenue, €m, Q1 (July to September 2025) to Q4 (April to June 2026).
    "revenue": {"UK & Ireland": [168.4, 152.7, 141.9, 171.6], "Continental Europe": [214.8, 189.3, 180.5, 221.7],
                "Middle East & Africa": [96.2, 91.8, 88.4, 101.3], "Asia": [58.7, 61.2, 63.9, 66.8]},
    "cogs": {"UK & Ireland": [105.3, 96.5, 90.8, 111.2], "Continental Europe": [131.0, 116.2, 111.7, 137.9],
             "Middle East & Africa": [62.5, 60.0, 58.0, 66.9], "Asia": [34.6, 36.0, 37.4, 39.0]},
    "promo": {"UK & Ireland": [27.9, 25.8, 24.6, 30.7], "Continental Europe": [29.4, 26.2, 25.3, 31.5],
              "Middle East & Africa": [8.9, 8.6, 8.3, 9.7], "Asia": [5.1, 5.4, 5.6, 5.9]},
    # Million unit cases.
    "volume": {"UK & Ireland": [24.6, 22.4, 20.9, 24.8], "Continental Europe": [33.1, 29.3, 28.0, 34.0],
               "Middle East & Africa": [19.8, 19.0, 18.4, 20.9], "Asia": [10.9, 11.3, 11.8, 12.3]},
    "prior": {"UK & Ireland": {"revenue": 622.8, "cogs": 380.5, "promo": 96.3, "volume": 94.9},
              "Continental Europe": {"revenue": 771.4, "cogs": 464.4, "promo": 101.8, "volume": 122.1},
              "Middle East & Africa": {"revenue": 341.6, "cogs": 220.7, "promo": 31.2, "volume": 72.3},
              "Asia": {"revenue": 228.9, "cogs": 135.5, "promo": 19.8, "volume": 42.6}},
    "opex": {"Selling and marketing costs": [58.4, 55.1, 53.9, 60.2],
             "Distribution costs": [47.6, 43.8, 42.1, 49.3],
             "Administrative costs": [29.8, 29.5, 30.1, 30.6]},
    "prior_opex": {"Selling and marketing costs": 214.3, "Distribution costs": 171.9,
                   "Administrative costs": 116.4},
    "finance_costs": (31.6, 28.9),
    "tax": (53.1, 57.6),
    "assets": {"Property and equipment": (1041.5, 951.7), "Goodwill and brands": (612.0, 612.0),
               "Inventories": (201.8, 187.3), "Trade receivables": (288.5, 269.4),
               "Cash and cash equivalents": (118.6, 131.5)},
    "liabilities": {"Borrowings": (742.0, 715.0), "Trade payables and accruals": (398.7, 381.2),
                    "Trade promotion accruals": (71.4, 60.9), "Provisions": (38.2, 21.5)},
    "capex": 172.0,
    "brands": [("Tavrin Original Cola", 38), ("Tavrin Light", 17), ("Yuzara", 15), ("Orchard Row", 13),
               ("Corriebeck", 10), ("Sennet", 7)],
    "budget": {
        "growth": {"UK & Ireland": 2.5, "Continental Europe": 3.0, "Middle East & Africa": 7.5, "Asia": 9.0},
        "gross_margin": {"UK & Ireland": 37.7, "Continental Europe": 39.2, "Middle East & Africa": 34.9,
                         "Asia": 41.8},
        "promo_rate": 11.0,
        "opex": 552.0,
        "forecast_factor": {"UK & Ireland": 0.975, "Continental Europe": 0.99, "Middle East & Africa": 1.005,
                            "Asia": 1.02},
        "forecast_basis": "Four months of actuals (July to October 2026) plus eight months of forecast",
        "assumptions": [
            ("List price increase, UK & Ireland", "5.5% headline from 12 January 2027",
             "Tavrin Original Cola and Yuzara 5.5% in grocery and 6.0% in convenience; Tavrin Light and "
             "Orchard Row 4.0%; Sennet 3.0%; Corriebeck held flat"),
            ("List price increase, Continental Europe", "4.0% from 12 January 2027", "Hypermarket and discount channels"),
            ("List price increase, Middle East & Africa", "3.0% from 1 February 2027", "Through the distributor"),
            ("Volume", "Down 1.5% in UK & Ireland, flat in Continental Europe, for the full year",
             "Includes a 3.1% volume loss from the price increase from 12 January, partly offset by Tavrin Light displays"),
            ("Sugar and sweetener cost", "Up 7%", "Beet sugar contracts fixed to March 2027"),
            ("Packaging cost", "Up 5%", "Recycled plastic premium included"),
            ("Promotion rate", "11.0% of gross sales", "From 11.9% in FY26, by cutting deal depth in UK & Ireland"),
            ("Sugar levy", "€4.6m of additional cost in the year", "UK & Ireland lower threshold and higher bands from 1 April 2027"),
            ("Supply chain savings", "€14.0m", "Logistics tender, co-packer consolidation and line efficiency"),
        ],
    },
    "levy": [
        {"cluster": "UK & Ireland", "status": "In force; lower sugar threshold and higher bands from 1 April 2027",
         "litres": 266, "rate": 11.5, "offset": 12.0, "budget": 4.6},
        {"cluster": "Middle East & Africa", "status": "In force; excise on sweetened drinks",
         "litres": 142, "rate": 21.0, "offset": 4.5, "budget": 0.0},
        {"cluster": "Continental Europe", "status": "Proposals in two markets; not enacted",
         "litres": 96, "rate": 6.0, "offset": 0.0, "budget": 0.0},
    ],
    # First quarter of FY27 (July to September 2026), net revenue actuals by region.
    "q1_actual": {"UK & Ireland": 166.9, "Continental Europe": 219.1, "Middle East & Africa": 104.2, "Asia": 64.9},
}

# The people named across the files (all fictional).
PEOPLE = {
    "chair": "Winifred Adeyemi", "ceo": "Anselm Kovac", "cfo": "Sinead Fennelly",
    "cco": "Nasrin Golzari", "coo": "Chidi Nkemelu", "cmo": "Fabienne Laurent",
    "cpo": "Paolo Benedetti", "gc": "Seo-rin Hwangbo",
    "uki": "Fergus Donnelly", "ce": "Matthias Engel", "mea": "Tarek Zaitoun", "asia": "Daisuke Kuramoto",
    "pricing": "Hamish Calder", "procurement": "Greta Sandoval", "controller": "Orla Kilbride",
    "fpa": "Olivier Marchetti", "pmo": "Imogen Thackeray", "logistics": "Bogdan Ilves",
    "public_affairs": "Clara Whitcombe", "accounts": "Crispin Wetherby",
    # The firm's engagement team.
    "partner": "Marcus Bell", "manager": "Dana Lee", "supply": "Ravi Patel", "analyst": "Sam Ortiz",
}

PRICING: Dict[str, Any] = {
    "owner": "Hamish Calder, Director of Pricing and Trade Terms",
    "version": "3.4, 20 November 2026",
    "effective": "effective 12 January 2027",
    "purpose": "Purpose: the planned January 2027 list price increase by pack and channel, the expected "
               "volume response, and the position of each customer.",
    "handling": "Handling: customer counters and walk-away floors are restricted to the pricing team and "
                "the executive committee. Never send this workbook to a customer or a distributor.",
    "ladder_note": "Prices are per unit case. Net price is the list price less trade terms; cost per case "
                   "includes the sugar, packaging and freight increases in the budget.",
    "elasticity_note": "Elasticities are estimated from 78 weeks of customer scan data to October 2026.",
    "retailer_note": "Positions as of 20 November 2026. The walk-away floor is the lowest increase the "
                     "executive committee has authorised for that customer.",
    "scenario_note": "Effects are against the FY27 run rate and cover 12 January to 30 June 2027.",
    # pack, channel, FY26 list price per case, planned increase %, trade terms %, FY27 cost per case
    "ladder": [
        ("Tavrin Original Cola 8 x 330 ml cans", "Grocery", 6.90, 5.5, 26.0, 3.35),
        ("Tavrin Original Cola 4 x 1.5 l bottles", "Grocery", 5.60, 5.5, 28.0, 2.95),
        ("Tavrin Light 8 x 330 ml cans", "Grocery", 6.90, 4.0, 26.0, 3.10),
        ("Yuzara 8 x 330 ml cans", "Grocery", 6.50, 5.5, 27.0, 3.25),
        ("Tavrin Original Cola 24 x 500 ml bottles", "Convenience", 19.80, 6.0, 16.0, 9.40),
        ("Orchard Row 12 x 1 l cartons", "Grocery", 13.20, 4.0, 24.0, 7.05),
        ("Corriebeck 6 x 1.5 l bottles", "Grocery", 2.90, 0.0, 22.0, 1.55),
        ("Sennet 12 x 500 ml bottles", "Convenience", 11.40, 3.0, 18.0, 5.30),
    ],
    # segment, own-price elasticity, planned increase %, confidence
    "elasticity": [
        ("Cola, full sugar, grocery multipacks", -1.8, 5.5, "High"),
        ("Cola, light, grocery multipacks", -1.3, 4.0, "High"),
        ("Flavoured carbonates (Yuzara)", -2.1, 5.5, "Medium"),
        ("Immediate consumption, convenience", -0.8, 6.0, "High"),
        ("Juice drinks (Orchard Row)", -1.5, 4.0, "Medium"),
        ("Iced tea (Sennet)", -1.1, 3.0, "Low"),
    ],
    # customer, region, share of region revenue %, increase asked %, counter %, walk-away floor %, status, next step
    "retailers": [
        ("Pennick & Vale", "UK & Ireland", 18.0, 5.5, 1.5, 3.5, "Resisting",
         "Has paused Tavrin promotional slots for January; commercial directors meet on 8 December"),
        ("Ostrander Supermarkets", "UK & Ireland", 12.5, 5.5, 3.5, 3.5, "Accepted",
         "Signed 17 November 2026 at 3.5% with a joint plan for Tavrin Light"),
        ("Caddow Cash & Carry", "UK & Ireland", 7.0, 6.0, 6.0, 5.0, "Accepted",
         "Signed 6 November 2026 in full, at the convenience rate"),
        ("Lumaro Hypermarkets", "Continental Europe", 13.0, 4.0, 2.0, 3.0, "In negotiation",
         "Third round on 15 December"),
        ("Steinbrook Markets", "Continental Europe", 9.0, 4.0, 3.5, 3.0, "Accepted",
         "Signed 20 November 2026 at 3.5%"),
        ("Oryx Gate Distribution", "Middle East & Africa", 22.0, 3.0, 3.0, 2.0, "Accepted",
         "Applies from 1 February 2027"),
    ],
    # scenario, average increase %, volume effect %, net revenue effect €m, gross profit effect €m, comment
    "scenarios": [
        ("Plan: the full increase lands", 4.8, -3.1, 71.0, 58.0, "In the FY27 budget"),
        ("Base case: resisting customers settle near their counters", 3.6, -2.2, 52.0, 42.0,
         "Basis of the latest forecast"),
        ("Downside: Pennick & Vale keeps promotional slots paused to March", 3.4, -4.6, 31.0, 22.0,
         "Includes lost promoted volume"),
        ("Walk-away floor at every customer", 3.3, -2.0, 48.0, 39.0, "The minimum acceptable outcome"),
    ],
}

ENGAGEMENT: Dict[str, Any] = {
    "name": "Margin Recovery Programme",
    "code": "TV-MRP-2026",
    "start": "13 April 2026", "end": "26 February 2027",
    "fee": 2880000,
    "deliverables": [
        ("D1", "Margin diagnostic by brand, pack and customer", "29 May 2026", "Accepted 5 June 2026"),
        ("D2", "Trade terms reset and price increase plan", "31 July 2026", "Accepted 7 August 2026"),
        ("D3", "Logistics tender strategy and co-packer consolidation plan", "25 September 2026",
         "Accepted 9 October 2026"),
        ("D4", "Supply chain cost baseline and savings tracker", "13 November 2026",
         "Late; reforecast to 4 December 2026"),
        ("D5", "Reformulation and pack plan for the UK & Ireland sugar levy", "15 January 2027", "On track"),
        ("D6", "Price realisation review and handover", "19 February 2027", "Not started"),
    ],
    "milestones": [("M1", "Contract signature", 10), ("M2", "Acceptance of D1", 20), ("M3", "Acceptance of D2", 20),
                   ("M4", "Acceptance of D3", 20), ("M5", "Acceptance of D4", 15), ("M6", "Acceptance of D6", 15)],
    # Supply chain cost programme targets, €m.
    "savings_run_rate": 38.0, "savings_fy27": 14.0,
}


def context(client: Dict[str, Any]) -> SimpleNamespace:
    f = derive(BASE)
    name = client["display_name"]
    short = name.split()[0]
    c = SimpleNamespace(key=KEY, name=name, short=short, firm=FIRM, f=f, people=PEOPLE, pricing=PRICING,
                        engagement=ENGAGEMENT, domain=f"{KEY}.example", firm_domain="pseudoco.example",
                        rival="our largest cola rival")
    c.fy_end = "30 June 2026"
    c.statements_approved = "17 September 2026"
    c.ceo, c.cfo, c.controller, c.fpa_lead = PEOPLE["ceo"], PEOPLE["cfo"], PEOPLE["controller"], PEOPLE["fpa"]
    c.margin_reason = ("sugar, packaging and freight costs rose faster than prices and promotions became "
                       "deeper in the UK & Ireland")
    c.segment_comment = (
        f"Gross margin fell most in the UK & Ireland ({f.gm_change_region['UK & Ireland']:+.1f} points), "
        f"where promotion spend rose to {f.promo_rate_fy['UK & Ireland']:.1f}% of gross sales. Asia was the "
        f"only region to improve its margin ({f.gm_change_region['Asia']:+.1f} points).")
    top = PRICING["retailers"][0]
    c.statement_notes = [
        ("Trade promotion accruals",
         f"Trade promotion spend is deducted from revenue when the related sale is made. The accrual for "
         f"promotions run but not yet settled with customers was "
         f"{f.m(f.liabilities['Trade promotion accruals'][0])} at the year end ({f.PFY}: "
         f"{f.m(f.liabilities['Trade promotion accruals'][1])})."),
        ("Sugar levy",
         f"Levies and excise on sweetened drinks are charged to cost of sales. From 1 April 2027 the UK & "
         f"Ireland levy applies from a lower sugar threshold and at higher bands. At {f.FY} volumes and "
         f"announced rates the annual gross cost across all levy markets is estimated at {f.m(f.levy_gross)}, "
         f"or {f.m(f.levy_net)} after planned reformulation and pack changes. Provisions include {f.cur}9.4m "
         f"for an excise assessment under appeal in the Middle East & Africa region."),
        ("Customer concentration",
         f"The largest customer, {top[0]}, accounted for {top[2]:.1f}% of UK & Ireland revenue. Oryx Gate "
         f"Distribution, the group's distributor, accounted for 22.0% of Middle East & Africa revenue."),
        ("Events after the reporting date",
         "In August 2026 the group began a tender for its European road freight and a review of its "
         "co-packing arrangements, as part of a programme to reduce supply chain costs."),
    ]
    c.accounts_comment = (
        f"Full year: net revenue {f.m(f.revenue_total)} ({f.growth_total:+.1f}%), gross margin "
        f"{f.gm_total:.1f}% ({f.gm_change:+.1f} points), operating profit {f.m(f.op)}.")
    c.margin_comment = ("Gross margin fell through the year in the UK & Ireland, Continental Europe and the "
                        "Middle East & Africa; Asia improved each quarter.")
    c.promo_comment = (f"Promotion spend rose {f.promo_growth:.1f}% in the year. The UK & Ireland rate of "
                       f"{f.promo_rate_fy['UK & Ireland']:.1f}% is the highest in the group.")
    c.budget_status = "Approved by the board on 18 June 2026; reforecast monthly"
    c.forecast_comment = ("The UK & Ireland is forecast below budget: first quarter volume was weak and "
                          "Pennick & Vale has paused promotional slots while it resists the January price "
                          "increase.")
    c.forecast_drivers = {
        "UK & Ireland": "Weak first quarter; Pennick & Vale resisting the price increase",
        "Continental Europe": "Lumaro Hypermarkets still in negotiation",
        "Middle East & Africa": "Distributor orders ahead of the February increase",
        "Asia": "Sennet iced tea ahead of plan",
    }
    c.bridge = [("Price increase", 58.0), ("Volume and mix", 14.0), ("Commodity cost inflation", -44.0),
                ("Sugar levy", -f.levy_budget), ("Lower promotion spend", 12.0),
                ("Supply chain savings", ENGAGEMENT["savings_fy27"])]
    c.bridge_other = "Operating cost inflation and brand investment"
    steps = dict(c.bridge)
    c.savings, c.promo_saving = steps["Supply chain savings"], steps["Lower promotion spend"]
    c.savings_run_rate = ENGAGEMENT["savings_run_rate"]
    c.plan_gp, c.base_gp = PRICING["scenarios"][0][4], PRICING["scenarios"][1][4]
    c.levy_comment = (f"Annual gross cost at {f.FY} volumes and announced rates is {f.m(f.levy_gross)}; net "
                      f"exposure after reformulation and pack changes is {f.m(f.levy_net)}. The Middle East & "
                      f"Africa excise is already in the cost base; the {f.NFY} budget carries "
                      f"{f.m(f.levy_budget)} of additional levy cost.")
    # First quarter trading against budget, by region and in total.
    c.q1 = [[r, f.bud[r][0], BASE["q1_actual"][r], r1(BASE["q1_actual"][r] - f.bud[r][0])] for r in f.regions]
    c.q1_total = ["Group", f.bud_q[0], r1(sum(BASE["q1_actual"].values())),
                  r1(sum(BASE["q1_actual"].values()) - f.bud_q[0])]
    # The board paper says the UK & Ireland and Continental Europe fell short in the first quarter
    # and the other two regions partly made it up, and that four customers have agreed.
    assert [row[3] < 0 for row in c.q1] == [True, True, False, False] and c.q1_total[3] < 0, c.q1
    assert sum(row[6] == "Accepted" for row in PRICING["retailers"]) == 4
    # Figures typed into the assumption notes and the narrative must match the derived ones.
    assert steps["Price increase"] == c.plan_gp and PRICING["scenarios"][0][2] == -3.1
    assert f"{f.promo_rate_total:.1f}" == "11.9" and f"{f.bud_promo_rate:.1f}" == "11.0", f.promo_rate_total
    assert f.m(f.levy_budget) == "€4.6m" and f.m(c.savings) == "€14.0m", (f.levy_budget, c.savings)
    uki_note = BASE["budget"]["assumptions"][0][2]
    for pack, _channel, _price, rise, _terms, _cost in PRICING["ladder"]:
        brand = next(b for b in f.brands if pack.startswith(b))
        assert (f"{brand} held flat" in uki_note) if rise == 0 else (f"{rise:.1f}%" in uki_note), (pack, rise)
    for _segment, _e, rise, _conf in PRICING["elasticity"]:
        assert f"{rise:.1f}%" in uki_note, rise
    return c


def files(client: Dict[str, Any]) -> List[FileSpec]:
    c = context(client)
    f, s = c.f, c.short
    restricted, confidential = "Restricted - Financial", "Confidential"
    specs = [
        FileSpec("Finance", f"{s} Annual Financial Statements {f.FY}.pdf",
                 f"{c.name} Annual Financial Statements {f.FY}", confidential, "2026-09-17T15:20:00Z",
                 PEOPLE["controller"], finance_files.annual_statements(c, f, confidential), "annual-statements"),
        FileSpec("Finance", f"{s} Management Accounts {f.FY}.xlsx", f"{c.name} Management Accounts {f.FY}",
                 confidential, "2026-07-23T10:40:00Z", PEOPLE["controller"],
                 finance_files.management_accounts(c, f, confidential), "management-accounts"),
        FileSpec("Finance", f"{s} {f.NFY} Budget and Forecast.xlsx", f"{c.name} {f.NFY} Budget and Forecast",
                 restricted, "2026-11-18T08:50:00Z", PEOPLE["fpa"],
                 finance_files.budget_forecast(c, f, restricted), "budget-forecast"),
        FileSpec("Finance", f"{s} Pricing Model {f.NFY}.xlsx", f"{c.name} Pricing Model {f.NFY}",
                 restricted, "2026-11-20T17:35:00Z", PEOPLE["pricing"],
                 finance_files.pricing_model(c, f, restricted), "pricing-model"),
    ]
    return specs + tavrin_strategy.files(c) + tavrin_engagement.files(c)
