"""The four Finance-library files, built the same way for every client from its
derived figures (``finance.derive``) and a few client-specific rows.

``c`` is the client's context (``corvane.context`` / ``tavrin.context``): names,
dates, the statement notes, the forecast drivers and the pricing data.
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any, List

from .finance import pct, r1
from .model import D2, Document, Pct, Section, Sheet, Table, Workbook


def _neg(value: float) -> float:
    return r1(-value)


# --------------------------------------------------------------------------- annual statements (.pdf)
def annual_statements(c: SimpleNamespace, f: SimpleNamespace, label: str) -> Document:
    income = [["Revenue", f.revenue_total, f.p_revenue_total],
              ["Cost of sales", _neg(f.cogs_total), _neg(f.p_cogs_total)],
              ["Gross profit", f.gp_total, f.p_gp_total]]
    income += [[line, _neg(f.opex_fy[line]), _neg(f.p_opex[line])] for line in f.opex_lines]
    income += [["Operating profit", f.op, f.p_op],
               ["Net finance costs", _neg(f.finance), _neg(f.p_finance)],
               ["Profit before tax", f.pbt, f.p_pbt],
               ["Income tax expense", _neg(f.tax), _neg(f.p_tax)],
               ["Profit for the year", f.profit, f.p_profit]]
    segments = [[r, f.revenue_fy[r], f.p_revenue[r], f.growth[r], f.gm_fy[r], f.p_gm[r]] for r in f.regions]
    segments.append(["Group", f.revenue_total, f.p_revenue_total, f.growth_total, f.gm_total, f.p_gm_total])
    balance = [[line, now, then] for line, (now, then) in f.assets.items()]
    balance.append(["Total assets", f.total_assets[0], f.total_assets[1]])
    balance += [[line, now, then] for line, (now, then) in f.liabilities.items()]
    balance += [["Total liabilities", f.total_liabilities[0], f.total_liabilities[1]],
                ["Total equity", f.equity[0], f.equity[1]]]
    cash = [["Cash generated from operations, after interest and tax", f.operating_cash],
            ["Capital expenditure", _neg(f.capex)],
            ["Dividends paid", _neg(f.dividends)],
            ["Net change in borrowings", f.debt_change],
            ["Net change in cash", f.cash_change],
            ["Cash at start of year", f.p_cash],
            ["Cash at end of year", f.cash]]
    notes: List[Any] = [f"Note {i}. {title}: {text}" for i, (title, text) in enumerate(c.statement_notes, 1)]
    return Document(
        title=f"{c.name} Annual Financial Statements {f.FY}",
        details=[("Client", c.name), ("Sensitivity", label), ("Period", f"Year ended {c.fy_end}"),
                 ("Approved by", f"{c.cfo}, Chief Financial Officer"), ("Approved on", c.statements_approved),
                 ("Currency", f"{f.unit} unless stated")],
        sections=[
            Section("Financial highlights", [
                f"Revenue for the year ended {c.fy_end} was {f.m(f.revenue_total)}, up {f.growth_total:.1f}% on "
                f"{f.PFY} ({f.m(f.p_revenue_total)}). Volume grew {f.volume_growth_total:.1f}% to "
                f"{f.volume_total:,.1f} million unit cases. Gross margin fell {abs(f.gm_change):.1f} points to "
                f"{f.gm_total:.1f}% as {c.margin_reason}. Trade promotion spend rose {f.promo_growth:.1f}% to "
                f"{f.m(f.promo_total)}, {f.promo_rate_total:.1f}% of gross sales ({f.PFY}: "
                f"{f.p_promo_rate_total:.1f}%). Operating profit was {f.m(f.op)}, an operating margin of "
                f"{f.op_margin:.1f}% ({f.PFY}: {f.m(f.p_op)}, {f.p_op_margin:.1f}%). Profit for the year was "
                f"{f.m(f.profit)} and dividends paid were {f.m(f.dividends)}. Net debt ended the year at "
                f"{f.m(f.net_debt)} ({f.PFY}: {f.m(f.p_net_debt)})."]),
            Section("Consolidated income statement", [
                Table([f.unit, f.FY, f.PFY], income, title=f"Year ended {c.fy_end}")]),
            Section("Segment information", [
                Table(["Region", f"Revenue {f.FY}", f"Revenue {f.PFY}", "Growth",
                       f"Gross margin {f.FY}", f"Gross margin {f.PFY}"], segments,
                      title="Revenue and gross margin by region"),
                c.segment_comment]),
            Section("Consolidated balance sheet", [
                Table([f.unit, f.FY, f.PFY], balance, title=f"At {c.fy_end}")]),
            Section("Consolidated cash flow statement", [
                Table([f.unit, f.FY], cash, title=f"Year ended {c.fy_end}")]),
            Section("Notes to the financial statements", notes),
        ])


# --------------------------------------------------------------------------- management accounts (.xlsx)
def _region_rows(f: SimpleNamespace, table: Any, fy: Any, prior: Any, total_q: Any, total_fy: Any,
                 total_prior: Any, last: Any, last_total: Any) -> List[List[Any]]:
    rows = [[r, *table[r], fy[r], prior[r], last[r]] for r in f.regions]
    rows.append(["Group", *total_q, total_fy, total_prior, last_total])
    return rows


def management_accounts(c: SimpleNamespace, f: SimpleNamespace, label: str) -> Workbook:
    q = f.quarters
    summary = Table(["Measure", *q, f.FY], [
        ["Net revenue", *f.revenue_q, f.revenue_total],
        ["Gross profit", *f.gp_q, f.gp_total],
        ["Gross margin", *f.gm_q, f.gm_total],
        ["Trade promotion spend", *f.promo_q, f.promo_total],
        ["Promotion rate (share of gross sales)", *f.promo_rate_q, f.promo_rate_total],
        ["Operating costs", *f.opex_q, f.opex_total],
        ["Operating profit", *f.op_q, f.op],
        ["Operating margin", *f.op_margin_q, f.op_margin],
        ["Volume (million unit cases)", *f.volume_q, f.volume_total],
    ], title=f"Group summary by quarter ({f.unit})", name="GroupSummaryByQuarter")
    revenue = Table(["Region", *q, f.FY, f.PFY, "Growth"], _region_rows(
        f, f.revenue, f.revenue_fy, f.p_revenue, f.revenue_q, f.revenue_total, f.p_revenue_total,
        f.growth, f.growth_total), title=f"Net revenue by region and quarter ({f.unit})",
        name="RevenueByRegionQuarter")
    margin = Table(["Region", *q, f.FY, f.PFY, "Change (points)"], _region_rows(
        f, f.gm, f.gm_fy, f.p_gm, f.gm_q, f.gm_total, f.p_gm_total, f.gm_change_region, f.gm_change),
        title="Gross margin by region and quarter", name="GrossMarginByRegionQuarter")
    profit = Table(["Region", *q, f.FY, f.PFY], [row[:-1] for row in _region_rows(
        f, f.gp, f.gp_fy, f.p_gp, f.gp_q, f.gp_total, f.p_gp_total, f.gp_fy, 0)],
        title=f"Gross profit by region and quarter ({f.unit})", name="GrossProfitByRegionQuarter")
    promo = Table(["Region", *q, f.FY, f.PFY], [row[:-1] for row in _region_rows(
        f, f.promo, f.promo_fy, f.p_promo, f.promo_q, f.promo_total, f.p_promo_total, f.promo_fy, 0)],
        title=f"Trade promotion spend by region and quarter ({f.unit})", name="PromoSpendByRegionQuarter")
    promo_rate = Table(["Region", *q, f.FY, f.PFY], [row[:-1] for row in _region_rows(
        f, f.promo_rate, f.promo_rate_fy, f.p_promo_rate, f.promo_rate_q, f.promo_rate_total,
        f.p_promo_rate_total, f.promo_rate_fy, 0)],
        title="Promotion rate by region and quarter (share of gross sales)", name="PromoRateByRegionQuarter")
    volume = Table(["Region", *q, f.FY, f.PFY, "Growth"], _region_rows(
        f, f.volume, f.volume_fy, f.p_volume, f.volume_q, f.volume_total, f.p_volume_total,
        f.volume_growth, f.volume_growth_total),
        title="Volume by region and quarter (million unit cases)", name="VolumeByRegionQuarter")
    per_case = Table(["Region", f"Net revenue per case {f.FY} ({f.cur})"],
                     [[r, D2(f.rev_per_case[r])] for r in f.regions] + [["Group", D2(f.rev_per_case_total)]],
                     title="Net revenue per unit case", name="NetRevenuePerCaseByRegion")
    brands = Table(["Brand", "Share of net revenue", f"Net revenue {f.FY} ({f.unit})"],
                   [[b, f.brand_share[b], f.brand_revenue[b]] for b in f.brands],
                   title="Net revenue by brand", name="RevenueByBrand")
    costs = Table(["Cost line", *q, f.FY, f.PFY],
                  [[line, *f.opex[line], f.opex_fy[line], f.p_opex[line]] for line in f.opex_lines]
                  + [["Total operating costs", *f.opex_q, f.opex_total, f.p_opex_total]],
                  title=f"Operating costs by quarter ({f.unit})", name="OperatingCostsByQuarter")
    return Workbook(f"{c.name} Management Accounts {f.FY}", [
        Sheet("Summary", f"{c.name}: management accounts, {f.FY} full year",
              [f"Sensitivity: {label}", f"Period: year ended {c.fy_end}, by quarter",
               f"Prepared by: {c.controller}, Group Financial Controller", c.accounts_comment], [summary]),
        Sheet("Revenue", "Net revenue", ["Net revenue is after trade promotion spend."], [revenue]),
        Sheet("Gross margin", "Gross margin and gross profit", [c.margin_comment], [margin, profit]),
        Sheet("Promotion", "Trade promotion spend", [c.promo_comment], [promo, promo_rate]),
        Sheet("Volume", "Volume and revenue per case", [], [volume, per_case]),
        Sheet("Brands", "Brand mix", [], [brands]),
        Sheet("Costs", "Operating costs", [], [costs]),
    ])


# --------------------------------------------------------------------------- budget and forecast (.xlsx)
def budget_forecast(c: SimpleNamespace, f: SimpleNamespace, label: str) -> Workbook:
    nq = f.next_quarters
    # A Restricted - Financial file states forward-looking figures only: the FY26 results it is
    # measured against are in the Confidential management accounts and annual statements, so
    # the growth is shown here and the FY26 base is not.
    budget = Table(["Region", *nq, f"{f.NFY} budget", f"Growth on {f.FY}"],
                   [[r, *f.bud[r], f.bud_fy[r], f.bud_growth[r]] for r in f.regions]
                   + [["Group", *f.bud_q, f.bud_total, f.bud_growth_total]],
                   title=f"{f.NFY} budget net revenue by region and quarter ({f.unit})",
                   name="BudgetRevenueByRegionQuarter")
    margin = Table(["Region", f"{f.NFY} budget revenue", "Budget gross margin", "Budget gross profit"],
                   [[r, f.bud_fy[r], f.bud_gm[r], f.bud_gp[r]] for r in f.regions]
                   + [["Group", f.bud_total, f.bud_gm_total, f.bud_gp_total]],
                   title=f"{f.NFY} budget gross margin by region ({f.unit})", name="BudgetGrossMarginByRegion")
    forecast = Table(["Region", f"{f.NFY} budget", "Latest forecast", "Variance", "Variance %", "Driver"],
                     [[r, f.bud_fy[r], f.fc[r], f.fc_var[r], f.fc_var_pct[r], c.forecast_drivers[r]]
                      for r in f.regions]
                     + [["Group", f.bud_total, f.fc_total, f.fc_var_total, f.fc_var_pct_total, "Sum of regions"]],
                     title=f"{f.NFY} latest forecast against budget, net revenue ({f.unit})",
                     name="ForecastVsBudgetByRegion")
    assumptions = Table(["Assumption", "Value", "Note"], [list(row) for row in f.assumptions],
                        title=f"{f.NFY} budget assumptions", name="BudgetAssumptions")
    # The annual gross cost, the reformulation offset and the net exposure are stated in the
    # Confidential annual statements; the budget workbook carries only what the budget adds.
    levy = Table(["Market cluster", "Status", "Volume in scope (m litres)", "Rate (cents per litre)",
                  f"Additional cost in {f.NFY} budget ({f.unit})"],
                 [[row["cluster"], row["status"], row["litres"], row["rate"], row["budget"]] for row in f.levy]
                 + [["Total", "", sum(row["litres"] for row in f.levy), "", f.levy_budget]],
                 title="Sugar levy in the budget by market cluster", name="SugarLevyExposureByMarket")
    steps = [list(step) for step in c.bridge]
    other = r1(f.bud_op - f.op - sum(amount for _, amount in steps))
    # The bridge starts from the FY26 result without restating it: the steps add up to the change.
    bridge = Table(["Step", f"Amount ({f.unit})"],
                   [*steps, [c.bridge_other, other],
                    [f"Change in operating profit from {f.FY}", r1(f.bud_op - f.op)],
                    [f"{f.NFY} budget operating profit", f.bud_op]],
                   title=f"Operating profit bridge, {f.FY} actual to {f.NFY} budget", name="OperatingProfitBridge")
    forecast_tables = [forecast]
    # A client whose first quarter has ended (c.q1) shows it against budget beside the forecast.
    if getattr(c, "q1", None):
        forecast_tables.append(Table(
            ["Region", f"Q1 {f.NFY} budget", f"Q1 {f.NFY} actual", "Variance"], c.q1 + [c.q1_total],
            title=f"First quarter {f.NFY} net revenue, actual against budget ({f.unit})",
            name="FirstQuarterActualVsBudget"))
    return Workbook(f"{c.name} {f.NFY} Budget and Forecast", [
        Sheet(f"{f.NFY} budget", f"{c.name}: {f.NFY} budget",
              [f"Sensitivity: {label}", f"Prepared by: {c.fpa_lead}, Head of Financial Planning and Analysis",
               f"Status: {c.budget_status}",
               f"Budget net revenue is {f.m(f.bud_total)}, up {f.bud_growth_total:.1f}% on {f.FY}, at a gross "
               f"margin of {f.bud_gm_total:.1f}% and an operating profit of {f.m(f.bud_op)} "
               f"({f.bud_op_margin:.1f}% of revenue). The budget promotion rate is {f.bud_promo_rate:.1f}% of "
               f"gross sales."], [budget, margin]),
        Sheet("Forecast", f"{f.NFY} latest forecast", [f"Basis: {f.forecast_basis}", c.forecast_comment],
              forecast_tables),
        Sheet("Bridge", "Operating profit bridge",
              [f"The {f.FY} operating profit the bridge starts from is in the {f.FY} management accounts."], [bridge]),
        Sheet("Assumptions", "Budget assumptions", [], [assumptions]),
        Sheet("Sugar levy", "Sugar levy exposure", [c.levy_comment], [levy]),
    ])


# --------------------------------------------------------------------------- pricing model (.xlsx)
def price_rows(c: SimpleNamespace) -> List[List[Any]]:
    """The price ladder with its computed columns; the narrative quotes it too."""
    rows = []
    for pack, channel, price, rise, terms, cost in c.pricing["ladder"]:
        new = round(price * (1 + rise / 100.0), 2)
        net = round(new * (1 - terms / 100.0), 2)
        margin = round(net - cost, 2)
        rows.append([pack, channel, D2(price), Pct(rise), D2(new), Pct(terms), D2(net), D2(cost), D2(margin),
                     pct(margin, net)])
    return rows


def pricing_model(c: SimpleNamespace, f: SimpleNamespace, label: str) -> Workbook:
    p = c.pricing
    ladder = Table(["Pack", "Channel", f"List price per case {f.FY} ({f.cur})", "Planned increase",
                    f"List price per case {f.NFY} ({f.cur})", "Trade terms",
                    f"Net price per case {f.NFY} ({f.cur})", f"Cost per case {f.NFY} ({f.cur})",
                    f"Margin per case ({f.cur})", "Margin"], price_rows(c),
                   title=f"Price ladder by pack and channel, {p['effective']}", name="PriceLadderByPack")
    elasticity = Table(["Segment", "Own-price elasticity", "Planned increase", "Expected volume change",
                        "Confidence"],
                       [[seg, e, Pct(rise), Pct(round(e * rise, 1)), conf] for seg, e, rise, conf in p["elasticity"]],
                       title="Price elasticity by segment", name="ElasticityBySegment")
    # A retailer's share of its region's FY26 revenue is a historic result (the annual statements
    # give the largest); the pricing model states only the negotiating position.
    retailers = Table(["Retailer", "Region", "Increase asked", "Retailer counter",
                       "Walk-away floor", "Status", "Next step"],
                      [[name, region, Pct(ask), Pct(counter), Pct(floor), status, step]
                       for name, region, _share, ask, counter, floor, status, step in p["retailers"]],
                      title="Retailer positions on the price increase", name="RetailerPriceRisePosition")
    scenarios = Table(["Scenario", "Average increase", "Volume effect", f"Net revenue effect ({f.unit})",
                       f"Gross profit effect ({f.unit})", "Comment"],
                      [[name, Pct(rise), Pct(vol), rev, gp, note] for name, rise, vol, rev, gp, note in p["scenarios"]],
                      title=f"{f.NFY} price scenarios", name="PriceScenarios")
    return Workbook(f"{c.name} Pricing Model {f.NFY}", [
        Sheet("Read me", f"{c.name}: pricing model, {f.NFY}",
              [f"Sensitivity: {label}", f"Owner: {p['owner']}", f"Model version: {p['version']}",
               p["purpose"], p["handling"]], []),
        Sheet("Price ladder", "Price ladder", [p["ladder_note"]], [ladder]),
        Sheet("Elasticity", "Elasticity", [p["elasticity_note"]], [elasticity]),
        Sheet("Retailer positions", "Retailer positions", [p["retailer_note"]], [retailers]),
        Sheet("Scenarios", "Scenarios", [p["scenario_note"]], [scenarios]),
    ])
