"""Every figure a client's files quote, derived once from that client's base data.

The base data (``corvane.BASE``, ``tavrin.BASE``) holds only what cannot be
computed: revenue, cost of sales, promotion spend and volume by region and
quarter, the cost lines, the balance sheet, the budget assumptions. Totals,
margins, rates, growth, the cash flow and the budget are computed here, and
the narrative reads them from the result, so the statements, the management
accounts, the budget, the board paper and the deck always agree.
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Dict, List

from .model import Pct


def r1(value: float) -> float:
    return round(value + 0.0, 1)


def pct(part: float, whole: float) -> Pct:
    return Pct(round(100.0 * part / whole, 1))


def _by_quarter(table: Dict[str, List[float]], regions: List[str]) -> List[float]:
    return [r1(sum(table[r][q] for r in regions)) for q in range(4)]


def derive(base: Dict[str, Any]) -> SimpleNamespace:
    f = SimpleNamespace()
    regions: List[str] = base["regions"]
    f.regions, f.cur, f.unit = regions, base["currency"], f"{base['currency']}m"
    f.fy, f.next_fy, f.prior_fy = base["fy"], base["fy"] + 1, base["fy"] - 1
    f.FY, f.NFY, f.PFY = f"FY{f.fy}", f"FY{f.next_fy}", f"FY{f.prior_fy}"
    f.quarters = [f"Q{q} {f.FY}" for q in range(1, 5)]
    f.next_quarters = [f"Q{q} {f.NFY}" for q in range(1, 5)]

    def m(value: float) -> str:
        return f"{f.cur}{value:,.1f}m"

    f.m = m

    # ---- actuals by region and quarter
    for key in ("revenue", "cogs", "promo", "volume"):
        table = base[key]
        setattr(f, key, table)
        setattr(f, f"{key}_fy", {r: r1(sum(table[r])) for r in regions})
        setattr(f, f"{key}_q", _by_quarter(table, regions))
        setattr(f, f"{key}_total", r1(sum(sum(table[r]) for r in regions)))
        prior = {r: base["prior"][r][key] for r in regions}
        setattr(f, f"p_{key}", prior)
        setattr(f, f"p_{key}_total", r1(sum(prior.values())))

    f.gp = {r: [r1(f.revenue[r][q] - f.cogs[r][q]) for q in range(4)] for r in regions}
    f.gp_fy = {r: r1(f.revenue_fy[r] - f.cogs_fy[r]) for r in regions}
    f.gp_q = [r1(f.revenue_q[q] - f.cogs_q[q]) for q in range(4)]
    f.gp_total = r1(f.revenue_total - f.cogs_total)
    f.p_gp = {r: r1(f.p_revenue[r] - f.p_cogs[r]) for r in regions}
    f.p_gp_total = r1(f.p_revenue_total - f.p_cogs_total)

    f.gm = {r: [pct(f.gp[r][q], f.revenue[r][q]) for q in range(4)] for r in regions}
    f.gm_fy = {r: pct(f.gp_fy[r], f.revenue_fy[r]) for r in regions}
    f.gm_q = [pct(f.gp_q[q], f.revenue_q[q]) for q in range(4)]
    f.gm_total = pct(f.gp_total, f.revenue_total)
    f.p_gm = {r: pct(f.p_gp[r], f.p_revenue[r]) for r in regions}
    f.p_gm_total = pct(f.p_gp_total, f.p_revenue_total)
    f.gm_change = r1(f.gm_total - f.p_gm_total)                 # points; negative = down
    f.gm_change_region = {r: r1(f.gm_fy[r] - f.p_gm[r]) for r in regions}

    # Promotion rate: trade promotion spend as a share of gross sales
    # (net revenue plus the promotion spend deducted from it).
    f.promo_rate = {r: [pct(f.promo[r][q], f.revenue[r][q] + f.promo[r][q]) for q in range(4)] for r in regions}
    f.promo_rate_fy = {r: pct(f.promo_fy[r], f.revenue_fy[r] + f.promo_fy[r]) for r in regions}
    f.promo_rate_q = [pct(f.promo_q[q], f.revenue_q[q] + f.promo_q[q]) for q in range(4)]
    f.promo_rate_total = pct(f.promo_total, f.revenue_total + f.promo_total)
    f.p_promo_rate = {r: pct(f.p_promo[r], f.p_revenue[r] + f.p_promo[r]) for r in regions}
    f.p_promo_rate_total = pct(f.p_promo_total, f.p_revenue_total + f.p_promo_total)
    f.promo_growth = pct(f.promo_total - f.p_promo_total, f.p_promo_total)

    f.growth = {r: pct(f.revenue_fy[r] - f.p_revenue[r], f.p_revenue[r]) for r in regions}
    f.growth_total = pct(f.revenue_total - f.p_revenue_total, f.p_revenue_total)
    f.volume_growth = {r: pct(f.volume_fy[r] - f.p_volume[r], f.p_volume[r]) for r in regions}
    f.volume_growth_total = pct(f.volume_total - f.p_volume_total, f.p_volume_total)
    f.rev_per_case = {r: round(f.revenue_fy[r] / f.volume_fy[r], 2) for r in regions}
    f.rev_per_case_total = round(f.revenue_total / f.volume_total, 2)
    f.p_rev_per_case_total = round(f.p_revenue_total / f.p_volume_total, 2)

    # ---- operating costs and the income statement
    f.opex_lines = list(base["opex"])
    f.opex = base["opex"]
    f.opex_fy = {line: r1(sum(values)) for line, values in f.opex.items()}
    f.p_opex = base["prior_opex"]
    f.opex_q = [r1(sum(f.opex[line][q] for line in f.opex_lines)) for q in range(4)]
    f.opex_total = r1(sum(f.opex_fy.values()))
    f.p_opex_total = r1(sum(f.p_opex.values()))
    f.op_q = [r1(f.gp_q[q] - f.opex_q[q]) for q in range(4)]
    f.op = r1(f.gp_total - f.opex_total)
    f.p_op = r1(f.p_gp_total - f.p_opex_total)
    f.op_margin, f.p_op_margin = pct(f.op, f.revenue_total), pct(f.p_op, f.p_revenue_total)
    f.op_margin_q = [pct(f.op_q[q], f.revenue_q[q]) for q in range(4)]
    f.finance, f.p_finance = base["finance_costs"]
    f.pbt, f.p_pbt = r1(f.op - f.finance), r1(f.p_op - f.p_finance)
    f.tax, f.p_tax = base["tax"]
    f.profit, f.p_profit = r1(f.pbt - f.tax), r1(f.p_pbt - f.p_tax)
    f.tax_rate, f.p_tax_rate = pct(f.tax, f.pbt), pct(f.p_tax, f.p_pbt)

    # ---- balance sheet and cash flow
    f.assets, f.liabilities = base["assets"], base["liabilities"]   # line -> (this year, last year)
    f.total_assets = tuple(r1(sum(v[i] for v in f.assets.values())) for i in (0, 1))
    f.total_liabilities = tuple(r1(sum(v[i] for v in f.liabilities.values())) for i in (0, 1))
    f.equity = tuple(r1(f.total_assets[i] - f.total_liabilities[i]) for i in (0, 1))
    f.dividends = r1(f.profit - (f.equity[0] - f.equity[1]))
    f.capex = base["capex"]
    f.cash, f.p_cash = f.assets["Cash and cash equivalents"]
    f.borrowings, f.p_borrowings = f.liabilities["Borrowings"]
    f.debt_change = r1(f.borrowings - f.p_borrowings)
    f.cash_change = r1(f.cash - f.p_cash)
    f.operating_cash = r1(f.cash_change + f.capex + f.dividends - f.debt_change)
    f.net_debt, f.p_net_debt = r1(f.borrowings - f.cash), r1(f.p_borrowings - f.p_cash)
    f.payout = pct(f.dividends, f.profit)

    # ---- brands
    f.brands = [name for name, _ in base["brands"]]
    shares = dict(base["brands"])
    f.brand_share = {name: Pct(float(share)) for name, share in shares.items()}
    f.brand_revenue = {name: r1(f.revenue_total * share / 100.0) for name, share in shares.items()}

    # ---- next year's budget and the latest forecast
    budget = base["budget"]
    f.bud = {r: [r1(f.revenue[r][q] * (1 + budget["growth"][r] / 100.0)) for q in range(4)] for r in regions}
    f.bud_fy = {r: r1(sum(f.bud[r])) for r in regions}
    f.bud_q = _by_quarter(f.bud, regions)
    f.bud_total = r1(sum(f.bud_fy.values()))
    f.bud_growth = {r: pct(f.bud_fy[r] - f.revenue_fy[r], f.revenue_fy[r]) for r in regions}
    f.bud_growth_total = pct(f.bud_total - f.revenue_total, f.revenue_total)
    f.bud_gm = {r: Pct(budget["gross_margin"][r]) for r in regions}
    f.bud_gp = {r: r1(f.bud_fy[r] * budget["gross_margin"][r] / 100.0) for r in regions}
    f.bud_gp_total = r1(sum(f.bud_gp.values()))
    f.bud_gm_total = pct(f.bud_gp_total, f.bud_total)
    f.bud_promo_rate = Pct(budget["promo_rate"])
    f.bud_opex = budget["opex"]
    f.bud_op = r1(f.bud_gp_total - f.bud_opex)
    f.bud_op_margin = pct(f.bud_op, f.bud_total)
    f.fc = {r: r1(f.bud_fy[r] * budget["forecast_factor"][r]) for r in regions}
    f.fc_total = r1(sum(f.fc.values()))
    f.fc_var = {r: r1(f.fc[r] - f.bud_fy[r]) for r in regions}
    f.fc_var_total = r1(f.fc_total - f.bud_total)
    f.fc_var_pct = {r: pct(f.fc_var[r], f.bud_fy[r]) for r in regions}
    f.fc_var_pct_total = pct(f.fc_var_total, f.bud_total)
    f.assumptions = budget["assumptions"]
    f.forecast_basis = budget["forecast_basis"]

    # ---- sugar levy
    f.levy = []
    for row in base["levy"]:
        gross = r1(row["litres"] * row["rate"] / 100.0)   # rate is in cents per litre
        f.levy.append(dict(row, gross=gross, net=r1(gross - row["offset"])))
    f.levy_gross = r1(sum(row["gross"] for row in f.levy))
    f.levy_offset = r1(sum(row["offset"] for row in f.levy))
    f.levy_net = r1(sum(row["net"] for row in f.levy))
    f.levy_budget = r1(sum(row["budget"] for row in f.levy))
    return f
