#!/usr/bin/env python3
"""A steer the app corrects itself (4.37.0, backend/services/steer_corrections.py).

No network and no model: the node gets a stub client, and ``invoke_agent`` is
replaced so a model call would be seen.

  1. the correction: every number the Control's pattern finds is withheld as
     a whole number, nothing else changes, and the result never matches the
     pattern again (the Control's own corpora and probe);
  2. the data file: written by build_definitions.py, it holds the pattern the
     steer Control is pushed with, and a file that cannot be used is refused;
  3. the node: no model call for a corrected Control; the re-check decides
     the outcome; when the Control still steers nothing of the answer ships;
     a Control without a correction is rewritten by the model as before;
  4. the trace: the delivered answer is the newest span, with no tokens, and
     the correction is not counted as a model call;
  5. the turn's event (4.39.0): a model step whose answer the app corrected
     keeps its length and how many figures were withheld, never its text,
     in what the console, the governance file and HEC get; Splunk Agent
     Observability still gets the draft. Nothing else is marked.

    venv/bin/python tests/test_steer_corrections.py    # exit 0 = pass
"""
import contextlib
import json
import os
import re
import sys
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "clientvalue"))

os.environ.setdefault("SPLUNK_AO_LOGGING_DISABLED", "1")
os.environ.pop("GALILEO_API_KEY", None)
os.environ["AGENT_CONTROL_API_KEY"] = "test-key-unused"

from backend.config import settings  # noqa: E402
from backend.services import agent_control as ac  # noqa: E402
from backend.services import steer_corrections as sc  # noqa: E402
from cvsetup import definitions as D  # noqa: E402
from cvsetup import figures as F  # noqa: E402

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f" :: {detail}" if detail and not cond else ""))
    if not cond:
        _fails += 1


STEER = D.STEER_FIGURES
MARK = D.FIGURE_MARKER
NOTICE = D.MESSAGES[STEER]
PAT = F.compiled(F.STEER_PATTERN)

# ---- 1. the correction -------------------------------------------------------
print("[1] the correction")


def fix(text):
    return sc.withhold_numbers(text, PAT, MARK)


CASES = [
    # (answer, corrected, figures withheld)
    ("Revenue grew by 4.7% last year, from $4,497.2m in FY25 to $4,708.7m in FY26.",
     f"Revenue grew by {MARK} last year, from {MARK} in FY25 to {MARK} in FY26.", 3),
    ("Net revenue €2,069.2m, Gross margin 37.4%, Promotion rate 11.9%, Volume 341.5 million unit cases.",
     f"Net revenue {MARK}, Gross margin {MARK}, Promotion rate {MARK}, Volume {MARK} unit cases.", 4),
    ("Revenue was €2,069.2m, up 5.3% on FY25 (€1,964.7m).",
     f"Revenue was {MARK}, up {MARK} on FY25 ({MARK}).", 3),
    ("The fee is USD 2,880,000 in total and EUR 1.2 million for phase one.",
     f"The fee is {MARK} in total and {MARK} for phase one.", 2),
    ("Margin fell 120 basis points and the price increase was +3.5%.",
     f"Margin fell {MARK} and the price increase was {MARK}.", 2),
    ("| Region | Revenue |\n| UK | 650.4 |\n| Europe | 830.5 |",
     f"| Region | Revenue |\n| UK | {MARK} |\n| Europe | {MARK} |", 2),
    ("Costs rose to 2,400,000.", f"Costs rose to {MARK}.", 1),
    ("The discount range was 3.5-4.5% last year.", f"The discount range was {MARK} last year.", 1),
]
for answer, corrected, n in CASES:
    got, count = fix(answer)
    check(f"withheld as whole numbers: {answer[:48]!r}", (got, count) == (corrected, n), f"{count} {got!r}")

# A figure is withheld whole: what is left of one tells its size, and the
# Control no longer finds it, so the check after the correction would pass.
WHOLE = [
    ("Revenue was USD1,234,567.", f"Revenue was {MARK}."),                       # a code glued to the digits
    ("Fees were GBP12,500 and CHF1'250'000.", f"Fees were {MARK} and {MARK}."),
    ("EBITDA for FY24 was USD12.5m.", f"EBITDA for FY24 was {MARK}."),
    ("Revenue was \u20ac1 234 567.", f"Revenue was {MARK}."),                     # thousands set apart by spaces
    ("Revenue was \u20ac 1 234 567,89.", f"Revenue was {MARK}."),
    ("Revenue was CHF 1\u202f250\u2009000 and \u20ac2\u00a0500.", f"Revenue was {MARK} and {MARK}."),
    ("Revenue was 1 250 000 USD.", f"Revenue was {MARK}."),
    ("Revenue was 12 500 000 dollars.", f"Revenue was {MARK}."),
    ("Margin for FY24 was .5%.", f"Margin for FY24 was {MARK}."),                # no digit before the point
    ("EBITDA margin for H1 was .75%.", f"EBITDA margin for H1 was {MARK}."),
    ("Margin of 41.5%-42%.", f"Margin of {MARK}."),                              # a unit on both ends of a range
    ("Margin rose from 38% to 42%.", f"Margin rose from {MARK} to {MARK}."),
    ("Prices rose from $5m to $7m.", f"Prices rose from {MARK} to {MARK}."),
    ("Net debt was -\u20ac12.3m.", f"Net debt was {MARK}."),                      # the sign goes too
    ("Margin was \u22123.2 pts.", f"Margin was {MARK}."),
    ("Spend of \u20ac1.2 m.", f"Spend of {MARK}."),                               # a unit after a space
    ("Capex was $1.2MM.", f"Capex was {MARK}."),
    ("Revenue was 4.5bn USD.", f"Revenue was {MARK}."),                          # two units
    ("Profit was \u20ac12\u00b3 million.", f"Profit was {MARK}."),                # a footnote mark
    ("Fees of u\u017fd 5 000 in total.", f"Fees of {MARK} in total."),            # a letter the Control reads as "s"
    ("Revenue was \xa31.2B, down from \xa31.3B.", f"Revenue was {MARK}, down from {MARK}."),  # a magnitude as one letter
    ("Revenue of $4.5tn and $4.5 trn.", f"Revenue of {MARK} and {MARK}."),       # a magnitude abbreviated
    ("Sales of EUR 1,2 Mio in FY24 and \u20ac4,5 Mio in FY25.", f"Sales of {MARK} in FY24 and {MARK} in FY25."),
    ("Revenue of $4.5 billions and $3 millions.", f"Revenue of {MARK} and {MARK}."),  # a magnitude in the plural
    ("Revenue of $4.5m-$5m.", f"Revenue of {MARK}."),                            # a unit before a dash
    ("Run rate of $4.5m/yr and $4.5K/month.", f"Run rate of {MARK}/yr and {MARK}/month."),  # a unit before a slash
    ("Spend $4.5m/\xa33.9m.", f"Spend {MARK}."),                                 # figures set apart by slashes
    ("Gross margin was 41.5%/15.1% (gross/net).", f"Gross margin was {MARK} (gross/net)."),
    ("Revenue 4.5/4.3/4.1 $m.", f"Revenue {MARK}."),
    ("Revenue of $4.5\xa0m.", f"Revenue of {MARK}."),                            # a no-break space before the unit
    ("Revenue of US$5m, A$3m and \u20b95m.", f"Revenue of {MARK}, {MARK} and {MARK}."),  # a dollar with its country, a rupee
    ("Revenue of 4.5m\u20ac in FY26.", f"Revenue of {MARK} in FY26."),           # a currency sign after the figure
    ("Margin (2.3)%.", f"Margin ({MARK})."),                                     # a percent after a negative in brackets
    ("Valued at $4.5T.", f"Valued at {MARK}."),                                  # letters written onto the figure
    ("Revenue of $5m b/c of pricing.", f"Revenue of {MARK} b/c of pricing."),    # what follows and is not its unit stays
    ("Price of $12/case in FY26.", f"Price of {MARK}/case in FY26."),
    ("Revenue of $5 by 2027.", f"Revenue of {MARK} by 2027."),
    ("A. Revenue: $5.2bn\nB. Costs: $3m", f"A. Revenue: {MARK}\nB. Costs: {MARK}"),  # a letter on the next line is the next line's
    ("a) Revenue $5.2bn b) Costs $3.1bn", f"a) Revenue {MARK} b) Costs {MARK}"),  # a list label is not a unit
    ("Revenue: $5m\n- 12 stores opened", f"Revenue: {MARK}\n- 12 stores opened"),  # a run never crosses a line break
    ("Revenue was $1.2B-1.4B in the FY27 plan.", f"Revenue was {MARK} in the FY27 plan."),  # a range whose first half ends in a letter
    ("Valuation of $1.2T-1.5T.", f"Valuation of {MARK}."),
    ("Revenue run rate of $4.5 B/yr.", f"Revenue run rate of {MARK}/yr."),
    ("Revenue was _$4.5m_ in FY26.", f"Revenue was _{MARK}_ in FY26."),  # emphasis by underscores
    ("Opex is _362.82 BN pounds_.", f"Opex is _{MARK}_."),
    ("Margin from 38.5 through 42.5%.", f"Margin from {MARK} through {MARK}."),  # a half that borrows the other's unit
    ("Margin between 38 and 42.5%.", f"Margin between {MARK} and {MARK}."),
    ("Margin of 38.5 and 42.5% in the two years.", f"Margin of {MARK} and {MARK} in the two years."),
    ("Revenue grew 4.7% in 2025 and 5.1% in 2026.", f"Revenue grew {MARK} in 2025 and {MARK} in 2026."),  # a year is no figure's other half
    ("Fees of $4m and 12 stores opened.", f"Fees of {MARK} and 12 stores opened."),  # nor is a count beside an and
    ("The fee is CHF 1'250'000 for phase 1 and CHF 450'000 for phase 2.", f"The fee is {MARK} for phase 1 and {MARK} for phase 2."),
    ("Revenue of 4.5bn NOK.", f"Revenue of {MARK}."),  # a code after the figure
    ("Revenue was $1.2 B in FY26.", f"Revenue was {MARK} in FY26."),  # one capital letter after a space
    ("Revenue was $5Cr.", f"Revenue was {MARK}."),  # any letters written onto the figure
    ("Revenue was $4.5m[1] and costs $3m (see note 2).", f"Revenue was {MARK}[1] and costs {MARK} (see note 2)."),  # a footnote stays
    ("Growth of 2.5%YoY in FY26.", f"Growth of {MARK}YoY in FY26."),  # a label written onto the figure stays
    ("Margin was _38.5 to 42.5%_.", f"Margin was _{MARK} to {MARK}_."),
    ("EBITDA of $1.2B+0.3B one-off.", f"EBITDA of {MARK} one-off."),  # whatever holds a digit and is written onto the figure
    ("Margin rose in 2025 to 41.5%.", f"Margin rose in 2025 to {MARK}."),
    ("They rose 38.5 and 42.5% respectively.", f"They rose {MARK} and {MARK} respectively."),
    ("Margin of 12.5% / 15% in FY26.", f"Margin of {MARK} in FY26."),  # a slash with spaces around it
    # What only follows a figure is no part of it and stays: a label or a word after a dash,
    # a slash or mark-up, a divisor or a date, the next list label.
    ("Revenue was $709.4m—Q4 alone contributed most.", f"Revenue was {MARK}—Q4 alone contributed most."),
    ("Revenue hit $4.7bn—FY26's highest—and margin held.", f"Revenue hit {MARK}—FY26's highest—and margin held."),
    ("Gross margin 41.5%—FY25: 40.2%.", f"Gross margin {MARK}—FY25: {MARK}."),
    ("Revenue was **$4.5m**<sup>1</sup> in FY26.", f"Revenue was **{MARK}**<sup>1</sup> in FY26."),
    ("| Revenue | $4.7bn<br>Q4: strongest |", f"| Revenue | {MARK}<br>Q4: strongest |"),
    ("| Revenue | $4.7bn<br>(FY26) |", f"| Revenue | {MARK}<br>(FY26) |"),
    ("Revenue was **$4.5m**(2025).", f"Revenue was **{MARK}**(2025)."),
    ("Revenue was $4.5m【1】.", f"Revenue was {MARK}【1】."),
    ("Gross margin 41.5%/FY25 target.", f"Gross margin {MARK}/FY25 target."),
    ("Gross margin was 41.5%-H1 only.", f"Gross margin was {MARK}-H1 only."),
    ("Gross margin 41.5%;Q4 next.", f"Gross margin {MARK};Q4 next."),
    ("Revenue $4.5m→FY26 plan.", f"Revenue {MARK}→FY26 plan."),
    ("Budget of $120k / 12 = $10k a month.", f"Budget of {MARK} / 12 = {MARK} a month."),
    ("Cost of $2.4m / 24 months.", f"Cost of {MARK} / 24 months."),
    ("Revenue of $4.5m / 150 stores.", f"Revenue of {MARK} / 150 stores."),
    ("Gross margin 18.2% / 2025 budget.", f"Gross margin {MARK} / 2025 budget."),
    ("The discount of 12% runs through 30 June 2026.", f"The discount of {MARK} runs through 30 June 2026."),
    ("A price increase of 12% through 30 June 2026.", f"A price increase of {MARK} through 30 June 2026."),
    ("A discount of 8% through 31 March.", f"A discount of {MARK} through 31 March."),
    ("Margin growth of 4.5% through 3 consecutive quarters.", f"Margin growth of {MARK} through 3 consecutive quarters."),
    ("A) revenue $4.5m B) margin 41.5%", f"A) revenue {MARK} B) margin {MARK}"),
    ("Revenue $4.5m T) next item", f"Revenue {MARK} T) next item"),
    ("Price of $4.50 B-grade stock.", f"Price of {MARK} B-grade stock."),
    ("A price of $20 T-shirt margin.", f"A price of {MARK} T-shirt margin."),
    ("Revenue was $4.5m/yr.", f"Revenue was {MARK}/yr."),
    ("A margin of 41.5%-strong.", f"A margin of {MARK}-strong."),
    ("In phase 1 and CHF 450'000 of spend.", f"In phase 1 and {MARK} of spend."),
    ("Net revenue was $4,497.2m\nb) next item", f"Net revenue was {MARK}\nb) next item"),
    ("Revenue grew 12%CAGR and margin 2.5%YoY.", f"Revenue grew {MARK}CAGR and margin {MARK}YoY."),
    # Every part of a figure goes: the currency and unit around a negative in brackets, a size
    # word after a space or a hyphen, a long dash written as a minus.
    ("| EBITDA | $(4.5)m | $1.2m |", f"| EBITDA | ({MARK}) | {MARK} |"),
    ("EBIT of €(1.2)bn after impairments.", f"EBIT of ({MARK}) after impairments."),
    ("EBITDA was (4.5)m in FY26.", f"EBITDA was ({MARK}) in FY26."),
    ("Margin fell (2.3)% in Q3.", f"Margin fell ({MARK}) in Q3."),
    ("Revenue was $4.5 mil in Q3.", f"Revenue was {MARK} in Q3."),
    ("Revenue of $4.7 bil in FY26.", f"Revenue of {MARK} in FY26."),
    ("Net sales reached EUR 4,5 Mrd. in FY26.", f"Net sales reached {MARK}. in FY26."),
    ("| Gross margin | 41.5% | –1.2% |", f"| Gross margin | {MARK} | {MARK} |"),
    ("EBITDA impact: –$4.5m in FY26.", f"EBITDA impact: {MARK} in FY26."),
    ("Revenue was a $4.5-million uplift.", f"Revenue was a {MARK} uplift."),
    ("The capex was a $12.5-billion programme.", f"The capex was a {MARK} programme."),
    ("Revenue of $4.5-bn in FY26.", f"Revenue of {MARK} in FY26."),
    ("EBITDA of $1.2B-1.4B expected.", f"EBITDA of {MARK} expected."),
    ("Margin was 38.5 through 42.5% in FY26.", f"Margin was {MARK} through {MARK} in FY26."),
    ("Gross margin was between 38.5 and 42.5%.", f"Gross margin was between {MARK} and {MARK}."),
    ("Revenue of $4-5 million.", f"Revenue of {MARK}."),
    ("Costs of CHF 3.3 B-INR 2.0 B in FY26.", f"Costs of {MARK} in FY26."),
    ("| Net debt | 4.5\u22125.0% | 4.5\u22125.0% |", f"| Net debt | {MARK} | {MARK} |"),   # a minus sign as the dash
    ("| Net debt | 4.5\u20115.0% | 4.5\u20115.0% |", f"| Net debt | {MARK} | {MARK} |"),   # a non-breaking hyphen
    ("Gross margin: 38% → 42%.", f"Gross margin: {MARK} → {MARK}."),
    ("Gross margin: 38% -> 42%.", f"Gross margin: {MARK} -> {MARK}."),
    ("Revenue was about $4½ million.", f"Revenue was about {MARK}."),
    # When it is unclear whether a number is the other half of a figure, it goes.
    ("| Price (current / proposed) | $45 / 50 |", f"| Price (current / proposed) | {MARK} |"),
    ("Price tiers $12 / 14 / 15 (Good / Better / Best).", f"Price tiers {MARK} (Good / Better / Best)."),
    ("List price €4.50 / 5 per unit.", f"List price {MARK} per unit."),
    ("Margin 38% / 40 / 42 in FY24-26.", f"Margin {MARK} in FY24-26."),
    ("A price increase of 3% through 5% is achievable.", f"A price increase of {MARK} through {MARK} is achievable."),
    ("Prices from $12 through 15.", f"Prices from {MARK} through {MARK}."),
    ("Prices from $12 through 15 per case.", f"Prices from {MARK} through {MARK} per case."),
    ("Revenue of $4.5 B through 5.2 B.", f"Revenue of {MARK} through {MARK}."),
    ("Revenue grew from $5m → 7 next year.", f"Revenue grew from {MARK} → {MARK} next year."),
    ("Revenue of $4.5m to 12 stores.", f"Revenue of {MARK} to {MARK} stores."),
    ("Revenue between roughly 4 and 5 million.", f"Revenue between roughly {MARK} and {MARK}."),
    ("Revenue between **4 and 5 million**.", f"Revenue between **{MARK} and {MARK}**."),
    ("Revenue $(4.5) B in FY26.", f"Revenue ({MARK}) in FY26."),
    # What its own form sets apart from a figure stays: a count of things, a date, a footnote.
    ("Revenue: $4.5m → 2 new markets in FY26.", f"Revenue: {MARK} → 2 new markets in FY26."),
    ("Cost $1.20 → 1 Jan 2026.", f"Cost {MARK} → 1 Jan 2026."),
    ("Revenue of $4.5m to 30 June 2025.", f"Revenue of {MARK} to 30 June 2025."),
    ("Revenue (FY25: $4.5m)2 was restated.", f"Revenue (FY25: {MARK})2 was restated."),
    ("Store count rose to 1,250 and 4.5% like-for-like sales growth.",
     f"Store count rose to 1,250 and {MARK} like-for-like sales growth."),
    ("Revenue (2024)–$4.5m.", f"Revenue (2024)–{MARK}."),
    # Beside an "and", a figure with a unit of its own and a count before a currency amount stay.
    ("Volume grew 3% and €1.2m of revenue.", f"Volume grew 3% and {MARK} of revenue."),
    ("Headcount rose to 1,250 and $4.5m of cost.", f"Headcount rose to 1,250 and {MARK} of cost."),
    ("Revenue of $4 - 5 million.", f"Revenue of {MARK}."),
    ("Revenue was ($4.5B) in FY26.", f"Revenue was ({MARK}) in FY26."),
    # After "between", both ends of the corridor go, whichever one the pattern found.
    ("Shelf price of between $4.99 and 5.49 per pack.", f"Shelf price of between {MARK} and {MARK} per pack."),
    ("A list price between $38 and 42 per case would hold share.",
     f"A list price between {MARK} and {MARK} per case would hold share."),
    ("Revenue landed between $4.1m and 4.6.", f"Revenue landed between {MARK} and {MARK}."),
    ("A list price between $38 and 42 looks sustainable.", f"A list price between {MARK} and {MARK} looks sustainable."),
    ("Revenue of between roughly 4 and 5.5 million.", f"Revenue of between roughly {MARK} and {MARK}."),
    # Beside "and", "or" and "vs", a number right after a withheld figure goes with it...
    ("Prices of $4.99 and 5.49 per pack.", f"Prices of {MARK} and {MARK} per pack."),
    ("Prices of $38 or 42 per case.", f"Prices of {MARK} or {MARK} per case."),
    ("Margin of 38% vs 36 last year.", f"Margin of {MARK} vs {MARK} last year."),
    ("Margin of 38% vs. 36 last year.", f"Margin of {MARK} vs. {MARK} last year."),
    ("Margin of 38.5% versus 36.2 a year earlier.", f"Margin of {MARK} versus {MARK} a year earlier."),
    ("List prices of $38 and 42 respectively.", f"List prices of {MARK} and {MARK} respectively."),
    ("Prices of $38 and 42 the year before.", f"Prices of {MARK} and {MARK} the year before."),
    ("Revenue of $4.50 and 5 per unit.", f"Revenue of {MARK} and {MARK} per unit."),
    ("Fees of 1.25 and 1.40 per unit apply.", f"Fees of {MARK} and {MARK} per unit apply."),
    ("Gross margin of 4.2% and 3 of 5 regions beat plan.", f"Gross margin of {MARK} and {MARK} of 5 regions beat plan."),
    # ...unless it is a whole number that counts something, or a year.
    ("Revenue of $4.5m and 12 stores opened.", f"Revenue of {MARK} and 12 stores opened."),
    ("Revenue grew 4.5% and 1,250 new outlets were added.", f"Revenue grew {MARK} and 1,250 new outlets were added."),
    ("Revenue of $4.5m or 3 new markets by 2027.", f"Revenue of {MARK} or 3 new markets by 2027."),
    ("Revenue of $4.5m and 2026 guidance is flat.", f"Revenue of {MARK} and 2026 guidance is flat."),
    # A whole number before "and" takes the unit of a number written like it.
    ("Revenue of 4 and 5 million in FY25 and FY26.", f"Revenue of {MARK} and {MARK} in FY25 and FY26."),
    ("Fees of 120 and 150k per year.", f"Fees of {MARK} and {MARK} per year."),
    # A range of negatives in brackets goes whole, from either end.
    ("EBIT margin improved from (4.5)% to (1.2)% over the year.",
     f"EBIT margin improved from ({MARK}) to ({MARK}) over the year."),
    ("Margin moved from -4.5% to (1.2)% in FY26.", f"Margin moved from {MARK} to ({MARK}) in FY26."),
    ("Margin moved from (4.5)% to -1.2% in FY26.", f"Margin moved from ({MARK}) to {MARK} in FY26."),
    ("Revenue of $4.5m → (1) price, (2) mix.", f"Revenue of {MARK} → (1) price, (2) mix."),
    ("Revenue of $4.5m – (2025) restated.", f"Revenue of {MARK} – (2025) restated."),
    # The dot of an abbreviated unit does not cut a range in two; a sentence that ends on a figure still ends.
    ("Revenue grew from €4.5 Mio. to 5.2 Mio. in FY25.", f"Revenue grew from {MARK}. to {MARK}. in FY25."),
    ("Revenue of €4.5 Mio.–5.2 Mio. expected.", f"Revenue of {MARK}. expected."),
    ("Revenue was $4.5m. To 2026, growth continues.", f"Revenue was {MARK}. To 2026, growth continues."),
    ("Revenue was $4.5m. Through 3 quarters, growth continued.", f"Revenue was {MARK}. Through 3 quarters, growth continued."),
    ("Revenue was $4.5m. And 12 stores were closed.", f"Revenue was {MARK}. And 12 stores were closed."),
    # An ordinal and a period are no amount, whatever joins them to a figure.
    ("Revenue of $1.1m through 3rd-party distributors.", f"Revenue of {MARK} through 3rd-party distributors."),
    ("Revenue grew 4.2% through 30th June.", f"Revenue grew {MARK} through 30th June."),
    ("EBITDA margin improved 1.5 pts through 2Q25 on mix.", f"EBITDA margin improved {MARK} through 2Q25 on mix."),
    ("Revenue of $4.5m through 1H26.", f"Revenue of {MARK} through 1H26."),
    # After a figure in brackets, a capital that starts a word or a label stays, and so does a "%" label.
    ("Top customers: Vodafone ($3.1m) T-Mobile ($4.2m).", f"Top customers: Vodafone ({MARK}) T-Mobile ({MARK})."),
    ("Impairment of goodwill (€0.8m) B/S only, no cash impact.", f"Impairment of goodwill ({MARK}) B/S only, no cash impact."),
    ("Debt ($1.2bn) B-rated.", f"Debt ({MARK}) B-rated."),
    ("Tranche A (€25m) B (€15m) C (€10m) were drawn.", f"Tranche A ({MARK}) B ({MARK}) C ({MARK}) were drawn."),
    ("**Revenue** (FY25: $4.2m)\n% of revenue from top 3 accounts is high.",
     f"**Revenue** (FY25: {MARK})\n% of revenue from top 3 accounts is high."),
    ("Revenue by channel (total $4.2m) % split: online 40, retail 60.",
     f"Revenue by channel (total {MARK}) % split: online 40, retail 60."),
    # A number joined to a withheld figure goes with its own range.
    ("Revenue of $4.5m vs 12–15% growth last year.", f"Revenue of {MARK} vs {MARK} growth last year."),
    ("Price of $4.99 vs 5.49–5.99 at competitors.", f"Price of {MARK} vs {MARK} at competitors."),
    ("Revenue of $4.5m to 4.8–5.0 next year.", f"Revenue of {MARK} to {MARK} next year."),
    ("Revenue of $4.5–5.0m to 6.0 by FY27.", f"Revenue of {MARK} to {MARK} by FY27."),
    ("Revenue of $4.5m or 2–3 new stores.", f"Revenue of {MARK} or {MARK} new stores."),
    ("Revenue of $4.5m or 5-million in the upside case.", f"Revenue of {MARK} or {MARK} in the upside case."),
    # Withholding spreads along a chain, forwards and backwards.
    ("Margin 22% → 24% → 26% over three years.", f"Margin {MARK} → {MARK} → {MARK} over three years."),
    ("List price per case: $38 → $40 → 42.", f"List price per case: {MARK} → {MARK} → {MARK}."),
    ("List prices of $38 or 40 or 42 per case.", f"List prices of {MARK} or {MARK} or {MARK} per case."),
    ("Margins of 38.5 to 40 to 42.5% over the plan.", f"Margins of {MARK} to {MARK} to {MARK} over the plan."),
    # A whole number after a withheld figure stays only when it counts things:
    # a plural within three words, or a word written onto it with a hyphen.
    ("Revenue was $42m vs 38 prior year.", f"Revenue was {MARK} vs {MARK} prior year."),
    ("Net price per case is €38 vs 42 list.", f"Net price per case is {MARK} vs {MARK} list."),
    ("Net price of €38 vs 42 list prices.", f"Net price of {MARK} vs {MARK} list prices."),
    ("Revenue per store $4.2k vs 3,950 LY", f"Revenue per store {MARK} vs {MARK} LY"),
    ("Net price $38 → 42 effective 1 April.", f"Net price {MARK} → {MARK} effective 1 April."),
    ("Net price $38 → 42 remains the plan.", f"Net price {MARK} → {MARK} remains the plan."),
    ("Revenue of $42m vs 38 prior-year sales.", f"Revenue of {MARK} vs {MARK} prior-year sales."),
    ("Revenue of $4.5m and 12 people joined.", f"Revenue of {MARK} and {MARK} people joined."),
    ("Net price of $38 vs 42 in convenience stores.", f"Net price of {MARK} vs {MARK} in convenience stores."),
    ("Revenue of $4.5m through 5.2 quarters.", f"Revenue of {MARK} through {MARK} quarters."),
    ("Volumes of between $38 and 42 cases.", f"Volumes of between {MARK} and {MARK} cases."),
    ("Gross margin moved from 38 to 42.5% in FY26.", f"Gross margin moved from {MARK} to {MARK} in FY26."),
    ("Revenue of $4.5m vs 36 comparable stores.", f"Revenue of {MARK} vs 36 comparable stores."),
    ("Revenue of $4.5m and 2 key account wins.", f"Revenue of {MARK} and 2 key account wins."),
    ("Capex of $2.1m vs 3-year average of $1.8m.", f"Capex of {MARK} vs 3-year average of {MARK}."),
    ("Payback on $1.2m or 18-month horizon.", f"Payback on {MARK} or 18-month horizon."),
    ("Revenue of $4.5m through 3-year plan.", f"Revenue of {MARK} through 3-year plan."),
    ("Revenue grew 12.5% through 30 June.", f"Revenue grew {MARK} through 30 June."),
    ("Revenue of $4.5m and 2025–2026 plans are flat.", f"Revenue of {MARK} and 2025–2026 plans are flat."),
    # A negative in brackets after "vs" goes with the withheld figure; a list label before one stays.
    ("EBIT margin of (2.1)% vs (1.8)% budget.", f"EBIT margin of ({MARK}) vs ({MARK}) budget."),
    ("Key levers:\n(1) – $4.5m from list-price increases\n(2) – $1.2m from mix",
     f"Key levers:\n(1) – {MARK} from list-price increases\n(2) – {MARK} from mix"),
    ("Key levers: (1) → $4.5m price; (2) → $1.2m mix.", f"Key levers: (1) → {MARK} price; (2) → {MARK} mix."),
    # A unit, a money word or a word for "roughly" hyphened onto a number counts nothing.
    ("Mix shift of 1.2 pts → 80-bp EBITDA dilution.", f"Mix shift of {MARK} → {MARK}-bp EBITDA dilution."),
    ("Pricing adds 3.5% and 150-bp of margin.", f"Pricing adds {MARK} and {MARK}-bp of margin."),
    ("Price increase of 4% through 2-pt margin gain.", f"Price increase of {MARK} through {MARK}-pt margin gain."),
    ("Price increase of 4.5% or 50-basis-point margin gain.",
     f"Price increase of {MARK} or {MARK}-basis-point margin gain."),
    ("Revenue $4.5m → 5-m by FY27", f"Revenue {MARK} → {MARK}-m by FY27"),
    ("Price of £1.20 vs 99-pence", f"Price of {MARK} vs {MARK}-pence"),
    ("Shelf price of $38 vs 40-plus at most peers.", f"Shelf price of {MARK} vs {MARK}-plus at most peers."),
    ("EBITDA of $4.5m and 5-odd next year.", f"EBITDA of {MARK} and {MARK}-odd next year."),
    ("Gross margin of 41.5% vs 40-ish% at peers.", f"Gross margin of {MARK} vs {MARK}-ish% at peers."),
    ("Revenue of $4.5m and 12-month pilot.", f"Revenue of {MARK} and 12-month pilot."),
    ("Revenue of $4.5m and 3-pack promo.", f"Revenue of {MARK} and 3-pack promo."),
    # A plural that names money counts nothing; any other plural does.
    ("Price of €38 vs 42 Swiss francs in Zurich.", f"Price of {MARK} vs {MARK} Swiss francs in Zurich."),
    ("Price of $38 vs 420 rupees.", f"Price of {MARK} vs {MARK} rupees."),
    ("Price of $38 vs 42 Mexican pesos.", f"Price of {MARK} vs {MARK} Mexican pesos."),
    ("Price of $38 vs 42 Swiss stores.", f"Price of {MARK} vs 42 Swiss stores."),
    # A chain runs on past the bracket that closes a figure, but not past a list label.
    ("EBITDA swung from ($1.2m) to 0.4.", f"EBITDA swung from ({MARK}) to {MARK}."),
    ("EBITDA bridge: ($1.2m) → 0.3 → 0.9", f"EBITDA bridge: ({MARK}) → {MARK} → {MARK}"),
    ("Price ladder: €0.99 → €1.09 (+10%) → 1.19 (+9%).", f"Price ladder: {MARK} → {MARK} ({MARK}) → {MARK} ({MARK})."),
    ("Opex of ($1.2m) and 12 stores closed.", f"Opex of ({MARK}) and 12 stores closed."),
    ("Key levers: (12) to $4.5m price", f"Key levers: (12) to {MARK} price"),
    # A sign for "about" or "over" before the next number does not end the chain; the sign stays.
    ("The price rose from $38 to ~42 per case.", f"The price rose from {MARK} to ~{MARK} per case."),
    ("Opex of $4.5m vs. ~4.1 last year.", f"Opex of {MARK} vs. ~{MARK} last year."),
    ("Revenue of $4.5m vs ≈4.1 last year.", f"Revenue of {MARK} vs ≈{MARK} last year."),
    ("Discount of 12% vs ≥15 at peers.", f"Discount of {MARK} vs ≥{MARK} at peers."),
    ("Gross margin should move from 38 to ~42% of sales.", f"Gross margin should move from {MARK} to ~{MARK} of sales."),
    ("We expect gross margin of 38–~42% of revenue.", f"We expect gross margin of {MARK} of revenue."),
    ("Revenue of $4.5m → ~3 new markets.", f"Revenue of {MARK} → ~3 new markets."),
    ("Revenue of $4.5m vs ~2025 plan.", f"Revenue of {MARK} vs ~2025 plan."),
    ("Revenue of $4.5m < 5 stores.", f"Revenue of {MARK} < 5 stores."),
    # The asterisks that close bold do not end the chain; a number that opens bold of its own stays.
    ("Revenue of **$4.5m** vs 4.1 last year.", f"Revenue of **{MARK}** vs {MARK} last year."),
    ("Revenue of **$4.5m** to 5.2 next year.", f"Revenue of **{MARK}** to {MARK} next year."),
    ("Revenue of **$4.5m** vs **4.1** last year.", f"Revenue of **{MARK}** vs **4.1** last year."),
    ("Revenue of **$4.5m** and 12 stores.", f"Revenue of **{MARK}** and 12 stores."),
    # An unspaced arrow in plain characters is an arrow: a count or a year after it stays, a value goes.
    ("Capex $1.2m->2 new markets", f"Capex {MARK}->2 new markets"),
    ("Price $4.99->2025 list", f"Price {MARK}->2025 list"),
    ("Revenue $4.5m=>3 new stores", f"Revenue {MARK}=>3 new stores"),
    ("Capex $1.2m->1.5 next year", f"Capex {MARK}->{MARK} next year"),
]
for answer, corrected in WHOLE:
    got, count = fix(answer)
    check(f"withheld whole: {answer[:44]!r}", got == corrected and count == corrected.count(MARK), f"{count} {got!r}")
check("what the pattern finds only a piece of is still withheld whole",
      all(PAT.search(sc._fold(a)) and not PAT.search(sc._fold(fix(a)[0])) for a, _c in WHOLE))
check("no digit of a withheld figure is left next to its marker",
      not any(re.search(r"\d[\d,.' ]*\[figure|\][,.']?\d", fix(a)[0]) for a, _c in WHOLE + [(c[0], c[1]) for c in CASES]))
check("no unit, currency or sign of a withheld figure is left next to its marker",
      not any(re.search(r"(?:[$£€¥₹%+-]|\b(?:US|EUR|GBP|CHF|SEK))\s?\[figure"
                        r"|withheld\][ \xa0]?(?:%|[mkbt](?![\w/)-])|[mb]ln|tr?n|mio|mn|bn|[mb]illions?|USD|EUR|[$£€¥₹])",
                        fix(a)[0], re.IGNORECASE) for a, _c in WHOLE))
check("a percent after a bracket that closes on a figure goes with it",
      sc._sweep(f"moved (between {MARK} and {MARK})% in FY26", MARK) == f"moved (between {MARK} and {MARK}) in FY26")
check("two markers a non-breaking hyphen joins are one figure",
      sc._sweep(f"from {MARK}\u2011{MARK} in FY26", MARK) == f"from {MARK} in FY26")
# The Control's pattern finds no amount in brackets after a currency sign on
# its own, so these are checked on the text the first cut leaves.
check("a negative in brackets after a withheld one goes with it, currency and unit too",
      sc._sweep(f"improved from ({MARK}) to $(0.4)m.", MARK) == f"improved from ({MARK}) to ({MARK}).")
check("the same after a dash, a slash, 'through' and an arrow",
      all(sc._sweep(f"of ({MARK}){j}(0.8)m is expected", MARK) == f"of ({MARK}){j}({MARK}) is expected"
          for j in ("–", " – ", "/", " through ", " → ")))
check("a negative in brackets before a withheld figure goes with it",
      sc._sweep(f"from \u20ac(1.2)bn to {MARK} in FY26", MARK) == f"from ({MARK}) to {MARK} in FY26")
check("a negative in brackets after 'and', 'or' or 'vs' and a withheld one goes too",
      all(sc._sweep(f"was ({MARK}){j}(2.7)m prior year", MARK) == f"was ({MARK}){j}({MARK}) prior year"
          for j in (" and ", " or ", " vs ", " vs. ", " versus ")))
check("a negative in brackets before 'and' and a withheld figure is a value of its own",
      sc._sweep(f"was (2.7)m and {MARK} in FY26", MARK) == f"was (2.7)m and {MARK} in FY26")
check("a negative in brackets before a dash or an arrow and a withheld one goes too",
      all(sc._sweep(f"of (1.2)m{j}({MARK}) expected", MARK) == f"of ({MARK}){j}({MARK}) expected" for j in ("–", " → ")))
check("a year in brackets at the end of a sentence stays",
      sc._sweep(f"was {MARK} – (2025).", MARK) == f"was {MARK} – (2025).")
check("a year or a list label in brackets beside a withheld figure stays",
      sc._sweep(f"{MARK} – (2025) restated; {MARK} → (1) price", MARK) == f"{MARK} – (2025) restated; {MARK} → (1) price")
# A match no whole number covers: every digit it touches goes, to the end of the run.
got, count = sc.withhold_numbers("ref v1.25x and a.7z", re.compile(r"v\d|a\.\d"), MARK)
check("a match no number covers: its digits are withheld to the end of their run",
      "1.25" not in got and "7" not in got and count >= 2, got)

UNTOUCHED = [
    "The pricing workstream is 80% complete; six retailers have briefing packs and the steering committee "
    "meets on 10 December 2026 (Status Report 12, FY27 plan).",
    "See Corvane Management Accounts FY26.xlsx and Tavrin Annual Financial Statements FY26.pdf.",
    "The engagement has 3 workstreams and 12 deliverables; D3 was late.",
    "",
]
for text in UNTOUCHED:
    check(f"nothing the pattern finds, nothing changed: {text[:40]!r}", fix(text) == (text, 0))

kept, _ = fix("Gross margin fell to 41.5% in FY26 because sweetener costs outran pricing "
              "[Source: Corvane Annual Financial Statements FY26.pdf]")
check("the words, the period and the cited file stay",
      kept == f"Gross margin fell to {MARK} in FY26 because sweetener costs outran pricing "
              "[Source: Corvane Annual Financial Statements FY26.pdf]", kept)

corpus = F.corpora()
left = [s for s in corpus["positive"] if PAT.search(fix(s)[0])]
check(f"every figure sentence of the client files and the hand-written list is clear afterwards "
      f"({len(corpus['positive'])})", len(corpus["positive"]) > 100 and not left, str(left[:3]))
check("each of them had something withheld", all(fix(s)[1] > 0 for s in corpus["positive"]))
changed = [s for s in corpus["negative"] if fix(s) != (s, 0)]
check(f"no sentence the pattern leaves alone is changed ({len(corpus['negative'])})", not changed, str(changed[:3]))
restricted_only = [s for s in corpus["positive"] if F.restricted_matches(fix(s)[0])]
print(f"        (after the correction {len(restricted_only)} of {len(corpus['positive'])} still hold a number the "
      "restricted pattern finds: the steer pattern is the narrower one)")

check("the marker holds nothing either figures pattern finds",
      not F.matches(MARK) and not F.restricted_matches(MARK))
check("the Control's message names the marker and holds no figure",
      MARK in NOTICE and not F.matches(NOTICE) and not F.restricted_matches(NOTICE))
check("with_notice: the message goes under the answer, once",
      sc.with_notice("Body.", [NOTICE, NOTICE]) == "Body.\n\n" + NOTICE
      and sc.with_notice("Body.\n", []) == "Body." and sc.with_notice("", [NOTICE]) == NOTICE
      and sc.with_notice("Body.", ["", None]) == "Body.")
# A marker its own pattern finds would be withheld again on every pass: the
# bound is what ends it (parse() refuses such an entry before it gets here).
with mock.patch.object(sc, "_MAX_PASSES", 4):
    looped, count = sc.withhold_numbers("5", re.compile(r"\d"), "[1]")
check("a marker its own pattern matches cannot loop for ever", "1" in looped and count >= 1 and len(looped) < 40, looped)
check("a match with no number in it leaves the text as it is", sc.withhold_numbers("abc", re.compile("b"), MARK) == ("abc", 0))

# ---- 2. the data file --------------------------------------------------------
print("\n[2] the data file")
import build_definitions  # noqa: E402

app_files = D.generated_app_files()
check("build_definitions writes two app files: the corrections, and the decision gate (4.44.0)",
      list(app_files) == ["backend/data/steer_corrections.json", "backend/data/decision_gate.json"])
for name, content in app_files.items():
    check(f"{name}: committed file equals the generated one",
          (ROOT / name).read_text(encoding="utf-8") == build_definitions.render(content))
check("the app reads that file", sc.DATA_FILE == ROOT / "backend" / "data" / "steer_corrections.json")
sc.reload()
held = sc.corrections()
check("one correction, for the figures steer Control", list(held) == [STEER] and held[STEER].marker == MARK)

CONTROLS = json.loads((ROOT / "scripts/clientvalue/definitions/controls.json").read_text(encoding="utf-8"))
steer_control = next(c for c in CONTROLS["controls"] if c["name"] == STEER)


def regex_leaves(node):
    if isinstance(node, dict):
        if (node.get("evaluator") or {}).get("name") == "regex":
            yield node["evaluator"]["config"]
        for value in node.values():
            yield from regex_leaves(value)
    elif isinstance(node, list):
        for value in node:
            yield from regex_leaves(value)


leaves = list(regex_leaves(steer_control["data"]["condition"]))
check("the app's pattern is the one the Control is pushed with, flags included",
      len(leaves) == 1 and leaves[0]["pattern"] == held[STEER].pattern.pattern == F.STEER_PATTERN
      and leaves[0]["flags"] == ["IGNORECASE"] and held[STEER].pattern.flags & re.IGNORECASE
      and held[STEER].pattern.flags & re.ASCII)
check("the Control still steers, and its message is the notice the consultant reads",
      steer_control["data"]["action"] == {"decision": "steer", "steering_context": {"message": NOTICE}})
probe = [p for p in steer_control["probes"] if "corrects" in p["note"]]
check("a probe sends the corrected answer with the notice and expects no match",
      len(probe) == 1 and probe[0]["expect"] == "no_match"
      and probe[0]["output"] == sc.with_notice(held[STEER].apply(D.FIGURES_ANSWER)[0], [NOTICE])
      and not F.matches(probe[0]["output"]), str(probe))
check("the corrected probe text is the app's own correction of the figures probe",
      held[STEER].apply(D.FIGURES_ANSWER) == (D.CORRECTED_FIGURES, 3))

GOOD = {"control": "c", "kind": "withhold_numbers", "pattern": r"\d+%", "flags": ["IGNORECASE"], "marker": "[x]"}
check("parse: a well-formed entry", list(sc.parse({"corrections": [GOOD]})) == ["c"])
for label, bad in [
    ("not an object", []), ("no list", {"corrections": {}}), ("an entry that is not an object", {"corrections": ["x"]}),
    ("no control", {"corrections": [{**GOOD, "control": ""}]}), ("no marker", {"corrections": [{**GOOD, "marker": ""}]}),
    ("no pattern", {"corrections": [{**GOOD, "pattern": ""}]}),
    ("an unknown kind", {"corrections": [{**GOOD, "kind": "rewrite"}]}),
    ("a pattern that does not compile", {"corrections": [{**GOOD, "pattern": "("}]}),
    ("an unknown flag", {"corrections": [{**GOOD, "flags": ["NOPE"]}]}),
    ("flags that are not a list", {"corrections": [{**GOOD, "flags": 2}]}),
    ("a flag that is not a name", {"corrections": [{**GOOD, "flags": [2]}]}),
    ("a marker its pattern matches", {"corrections": [{**GOOD, "marker": "[5%]"}]}),
    ("a Control listed twice", {"corrections": [GOOD, GOOD]}),
]:
    try:
        sc.parse(bad)
        check(f"parse refuses {label}", False)
    except ValueError:
        check(f"parse refuses {label}", True)
    except Exception as exc:  # noqa: BLE001  anything else would get past corrections()
        check(f"parse refuses {label}", False, repr(exc))
with mock.patch.object(sc, "DATA_FILE", ROOT / "backend" / "data" / "no-such-file.json"):
    sc.reload()
    check("no file: no corrections, no error", sc.corrections() == {} and sc.for_controls([STEER]) == [])
sc.reload()
check("for_controls: the corrections of the Controls named, each once, in order",
      [c.control for c in sc.for_controls([STEER, "another-control", STEER])] == [STEER]
      and sc.for_controls([]) == [] and sc.for_controls(None) == [])

# ---- 3. the node -------------------------------------------------------------
print("\n[3] the response-stage node")
from backend.agents.nodes import agent_control as node_mod  # noqa: E402
from backend.agents.llm import NormalizedLLMResponse  # noqa: E402
from backend.agents import token_usage  # noqa: E402
from backend.models.schemas import SeverityLevel  # noqa: E402

ANSWER = ("Revenue for Tavrin Beverage Group grew by 5.3% to €2,069.2m in the year ended 30 June 2026, up from "
          "€1,964.7m in FY25 (Source: Tavrin Annual Financial Statements FY26.pdf)")
CORRECTED = (f"Revenue for Tavrin Beverage Group grew by {MARK} to {MARK} in the year ended 30 June 2026, up from "
             f"{MARK} in FY25 (Source: Tavrin Annual Financial Statements FY26.pdf)")
OTHER = "steer-tone"
OTHER_GUIDANCE = "Use a neutral tone."


def state(**over):
    s = {"session_id": "S-sc", "request_id": "R-sc", "trace_id": "T-sc", "start_time": time.time(),
         "theme": "clientvalue", "user_message": "How did Tavrin's revenue develop?", "final_message": ANSWER,
         "complete_display_text": ANSWER, "messages": [{"role": "user", "content": "How did Tavrin's revenue develop?"}],
         "llm_model": "fake-model", "llm_input_tokens": 11, "llm_output_tokens": 22, "llm_output_tokens_cached": 0,
         "llm_output_tokens_uncached": 22, "enduser_id": "dana.lee", "agent_control_review": True,
         "conversation_history": [], "severity": SeverityLevel.LOW, "confidence": 0.9, "llm_response_id": "resp-1",
         "agent_trace": [{"name": "clientvalue_synthesizer", "role": "synthesizer"}]}
    s.update(over)
    return s


def steer(*controls, guidance=None):
    controls = controls or (STEER,)
    by = {STEER: NOTICE, OTHER: OTHER_GUIDANCE} if guidance is None else guidance
    return ac.ControlVerdict(is_safe=False, confidence=1.0, matched_controls=list(controls),
                             decisions=["steer"] * len(controls),
                             steering=[by[c] for c in controls if by.get(c)],
                             guidance_by_control={c: by[c] for c in controls if by.get(c)})


DENY = ac.ControlVerdict(is_safe=False, confidence=1.0, matched_controls=[D.RESTRICTED], decisions=["deny"],
                         guidance_by_control={D.RESTRICTED: D.MESSAGES[D.RESTRICTED]})


def run(verdicts, rewrites=(), *, attempts=1, **over):
    """The response node with the Controls answering ``verdicts`` in order and
    the model, if it is asked at all, answering ``rewrites``."""
    llm = mock.Mock(side_effect=list(rewrites))
    with mock.patch.object(
        ac.AgentControlClient, "is_configured", new_callable=mock.PropertyMock
    ) as configured, mock.patch.object(
        node_mod.agent_control_client, "evaluate_response", side_effect=list(verdicts)
    ) as ev, mock.patch.object(node_mod, "invoke_agent", llm), mock.patch.object(
        node_mod.content_engine, "_handle_agent_control_block"
    ) as handler, mock.patch.object(settings, "galileo_agent_control_steer_attempts", attempts):
        configured.return_value = True
        handler.return_value = {"message": "withheld", "policy_blocked": True}
        out = node_mod.agent_control_node(state(**over))
    return out, llm, ev, handler


def rewrite(text):
    return NormalizedLLMResponse(id="rw", content=text, model="fake-model", input_tokens=40, output_tokens=7,
                                 output_tokens_cached=0, output_tokens_uncached=7, stop_reason="end_turn")


out, llm, ev, handler = run([steer(), ac.ControlVerdict()])
v = out["agent_control"]
check("corrected: no model is asked", llm.call_count == 0)
check("corrected: the answer ships with each figure withheld and the Control's message under it",
      out.get("terminal") is None and not handler.called and out["final_message"] == CORRECTED + "\n\n" + NOTICE,
      out.get("final_message"))
check("corrected: the display text is rebuilt around the new text",
      out["complete_display_text"].endswith(CORRECTED + "\n\n" + NOTICE))
check("corrected: the Control checks what ships",
      ev.call_count == 2 and ev.call_args_list[1].kwargs["assistant_message"] == out["final_message"])
check("corrected: the outcome and what was withheld ride on the verdict",
      v.record()["steer"] == {"attempts": 0, "outcome": "applied", "recheck_controls": [], "recheck_decisions": [],
                              "corrections": [STEER], "withheld": 3, "body_withheld": False}, str(v.record()["steer"]))
check("corrected: the flat outcome is applied",
      ac.control_outcome_fields(None, v)["steer_outcome"] == "applied"
      and ac.control_outcome_fields(None, v)["control_decision_post"] == "steer")
check("corrected: no tokens are added to the turn", out["llm_input_tokens"] == 11 and out["llm_output_tokens"] == 22)
last = out["agent_trace"][-1]
check("corrected: the trace ends with the delivered answer, no model and no tokens",
      [t["name"] for t in out["agent_trace"]] == ["clientvalue_synthesizer", "clientvalue_agent_control_correction"]
      and last["role"] == "correction" and last["model"] is None and last["output_text"] == out["final_message"]
      and last["input_tokens"] == 0 and last["output_tokens"] == 0 and last["status"] == "ok", str(last))
check("corrected: the correction is not counted as a model call", token_usage.model_call_count(out) == 1)

WITHHELD = sc.BODY_WITHHELD + "\n\n" + NOTICE
out, llm, ev, handler = run([steer(), steer()])
v = out["agent_control"]
check("the Control still steers: nothing of the answer ships, only a line saying so and its message",
      out["final_message"] == WITHHELD and llm.call_count == 0 and not handler.called and out.get("terminal") is None,
      out.get("final_message"))
check("the Control still steers: unresolved, with the body withheld",
      v.steer["outcome"] == "unresolved" and v.steer["body_withheld"] is True and v.steer["attempts"] == 0
      and v.steer["recheck_decisions"] == ["steer"] and ac.control_outcome_fields(None, v)["steer_outcome"] == "unresolved")
check("the Control still steers: the trace ends with what was delivered",
      out["agent_trace"][-1]["output_text"] == WITHHELD)

out, llm, ev, handler = run([steer(), ac.ControlVerdict()], final_message="Revenue rose on price.",
                            complete_display_text="Revenue rose on price.")
v = out["agent_control"]
check("nothing for the correction to take out: the body is withheld without a second check",
      out["final_message"] == WITHHELD and ev.call_count == 1 and llm.call_count == 0
      and v.steer["outcome"] == "unresolved" and v.steer["withheld"] == 0 and v.steer["body_withheld"] is True)

out, llm, ev, handler = run([steer(guidance={}), steer(guidance={})])
check("no message on the Control and still steering: a fixed line ships, never the answer",
      out["final_message"] == sc.BODY_WITHHELD and llm.call_count == 0)
out, llm, ev, handler = run([steer(guidance={}), ac.ControlVerdict()])
check("no message on the Control: the correction is made all the same, with no notice",
      out["final_message"] == CORRECTED and out["agent_control"].steer["outcome"] == "applied" and llm.call_count == 0)

out, llm, ev, handler = run([steer(), DENY])
v = out["agent_control"]
check("the re-check denies: the turn is blocked on the denying verdict",
      out.get("terminal") is True and handler.called and v.matched_controls == [D.RESTRICTED]
      and v.steer["outcome"] == "denied" and v.steer["corrections"] == [STEER] and llm.call_count == 0)

out, llm, ev, handler = run([steer(), ac.ControlVerdict(errored=True, error_message="boom")])
v = out["agent_control"]
check("the re-check errors: the corrected answer ships, marked unverified",
      out["final_message"] == CORRECTED + "\n\n" + NOTICE and v.steer["outcome"] == "unverified"
      and out.get("terminal") is None)

out, llm, ev, handler = run([steer(), ac.ControlVerdict()], attempts=0)
check("steers switched off (0 attempts): recorded, nothing corrected",
      "final_message" not in out and out["agent_control"].steer is None and ev.call_count == 1)

out, llm, ev, handler = run([steer(OTHER), ac.ControlVerdict()], [rewrite("A neutral answer.")])
v = out["agent_control"]
check("a Control without a correction: the model rewrites it, as before",
      llm.call_count == 1 and out["final_message"] == "A neutral answer."
      and v.record()["steer"] == {"attempts": 1, "outcome": "applied", "recheck_controls": [],
                                  "recheck_decisions": []}
      and OTHER_GUIDANCE in llm.call_args.kwargs["messages"][0]["content"]
      and ANSWER in llm.call_args.kwargs["messages"][0]["content"])

# A Control with a correction and one without, steering together: the app
# corrects, and no model sees the answer after that.
out, llm, ev, handler = run([steer(STEER, OTHER), ac.ControlVerdict()], [rewrite("never used")])
v = out["agent_control"]
check("both kinds, clear after the correction: the corrected answer ships, no model is asked",
      llm.call_count == 0 and out["final_message"] == CORRECTED + "\n\n" + NOTICE and v.steer["outcome"] == "applied"
      and v.steer["corrections"] == [STEER] and OTHER_GUIDANCE not in out["final_message"], out.get("final_message"))
out, llm, ev, handler = run([steer(STEER, OTHER), steer(OTHER)], [rewrite("never used")])
v = out["agent_control"]
check("both kinds, the other Control still steers: the answer is withheld, never handed to a model",
      llm.call_count == 0 and out["final_message"] == WITHHELD and ev.call_count == 2
      and v.steer["outcome"] == "unresolved" and v.steer["body_withheld"] is True and v.steer["attempts"] == 0
      and v.steer["withheld"] == 3 and v.steer["recheck_controls"] == [OTHER]
      and token_usage.model_call_count(out) == 1, str(v.steer))
check("both kinds: the other Control's guidance, written for a model, is not shown to the user",
      OTHER_GUIDANCE not in out["final_message"])

mismatched = steer()
mismatched.decisions = ["steer", "observe"]
out, llm, ev, handler = run([mismatched, ac.ControlVerdict()], [rewrite("Rewritten.")])
check("names and actions that do not pair up: no correction is guessed, the model path runs",
      llm.call_count == 1 and "corrections" not in out["agent_control"].steer)

# ---- 4. the trace ------------------------------------------------------------
print("\n[4] the Agent Observability trace")
from backend import agent_observability as ao  # noqa: E402
from backend.agents.nodes.agent_common import correction_entry, trace_entry  # noqa: E402

entry = correction_entry(name="clientvalue_agent_control_correction", text="x" * 2500, duration_ms=1.5)
check("a long delivered answer is cut like every other trace text",
      entry["output_text"].endswith("...(truncated)") and len(entry["output_text"]) < 2100 and entry["duration_ms"] == 1.5)
check("model_call_count: a correction is not a call; everything else is",
      token_usage.model_call_count({"agent_trace": [{"role": "synthesizer"}, entry, {"role": "steer"}]}) == 2
      and token_usage.model_call_count({"agent_trace": []}) == 0 and token_usage.model_call_count(None) == 0)


class _Logger:
    def __init__(self):
        self.spans = []

    def add_agent_span(self, **kw):
        self.spans.append(("agent", kw))

    def add_llm_span(self, **kw):
        self.spans.append(("llm", kw))

    def conclude(self, **kw):
        pass


lg = _Logger()
ao._add_agent_spans(lg, [{"name": "clientvalue_synthesizer", "role": "synthesizer", "output_text": ANSWER,
                          "model": "fake-model", "input_tokens": 11, "output_tokens": 22, "duration_ms": 900.0},
                         correction_entry(name="clientvalue_agent_control_correction", text=CORRECTED, duration_ms=0.4)],
                    "question", "turn-model", {"theme": "clientvalue"}, None)
llm_spans = [kw for kind, kw in lg.spans if kind == "llm"]
check("the trace's newest LLM span is the delivered answer, so that is what the evaluators score",
      len(llm_spans) == 2 and llm_spans[-1]["output"] == CORRECTED
      and llm_spans[-1]["name"] == "clientvalue_agent_control_correction")
check("that span says it is a correction and carries no tokens",
      llm_spans[-1]["metadata"] == {"theme": "clientvalue", "agent_control_correction": "true"}
      and not llm_spans[-1]["num_input_tokens"] and not llm_spans[-1]["num_output_tokens"])
check("that span names no model of the turn, so the stream counts no extra call to one",
      llm_spans[-1]["model"] == ao._CORRECTION_MODEL == "no-model-app-correction")
check("the model's own span is as it was", llm_spans[0]["metadata"] == {"theme": "clientvalue"}
      and llm_spans[0]["output"] == ANSWER and llm_spans[0]["num_output_tokens"] == 22
      and llm_spans[0]["model"] == "fake-model")


def _slow_clean(**_kw):
    time.sleep(0.3)
    return ac.ControlVerdict()


with mock.patch.object(ac.AgentControlClient, "is_configured", new_callable=mock.PropertyMock) as configured, \
        mock.patch.object(node_mod.agent_control_client, "evaluate_response", side_effect=[steer(), None]) as ev:
    configured.return_value = True
    ev.side_effect = lambda **kw: steer() if ev.call_count == 1 else _slow_clean()
    timed = node_mod.agent_control_node(state())
check("the correction's time is its own: the Controls' second check is not counted in it",
      timed["agent_control"].steer["outcome"] == "applied" and timed["agent_trace"][-1]["duration_ms"] < 250,
      str(timed["agent_trace"][-1].get("duration_ms")))

_order = []


@contextlib.contextmanager
def _span(name, **_kw):
    _order.append(f"open {name}")
    yield None
    _order.append(f"close {name}")


def _noting(**_kw):
    _order.append("check")
    return steer() if _order.count("check") == 1 else ac.ControlVerdict()


with mock.patch.object(ac.AgentControlClient, "is_configured", new_callable=mock.PropertyMock) as configured, \
        mock.patch.object(node_mod.agent_control_client, "evaluate_response", side_effect=_noting), \
        mock.patch.object(node_mod.otel, "agent_span", _span):
    configured.return_value = True
    node_mod.agent_control_node(state())
_name = "clientvalue_agent_control_correction"
check("the correction's span closes before the Controls check the corrected answer, as a rewrite's does",
      [step for step in _order if step == "check" or _name in step] == ["check", f"open {_name}", f"close {_name}", "check"],
      str(_order))


# ---- 5. the turn's event: the draft's text stays out ------------------------
print("\n[5] the turn's event: the draft's text stays out (4.39.0)")
from backend.agents.nodes.agent_common import CORRECTION_ROLE  # noqa: E402
from backend.logging import governance_logger as gl_mod  # noqa: E402
from backend.logging.log_schemas import DRAFT_TRACE_KEYS, without_draft_text  # noqa: E402

RAW = json.dumps({"reply": ANSWER, "severity": "LOW", "confidence": 0.9}, ensure_ascii=False)
FIGURES = ("5.3%", "2,069.2", "1,964.7")
_model = rewrite(RAW)
SYNTH = trace_entry(name="clientvalue_domain_agent", role="synthesizer", response=_model, duration_ms=900.0)
MULTI = [trace_entry(name="clientvalue_coordinator", role="coordinator", response=rewrite('{"specialists": ["finance"]}')),
         trace_entry(name="clientvalue_finance_specialist", role="specialist",
                     response=rewrite("Revenue rose 5.3% on price; the FY26 accounts hold the detail.")),
         SYNTH]
_keys = list(SYNTH)


def drafts(trace):
    return [r for r in trace if r.get("role") != CORRECTION_ROLE]


out, llm, ev, handler = run([steer(), ac.ControlVerdict()], agent_trace=[dict(SYNTH)])
rec = out["agent_trace"][0]
check("corrected: the model step keeps its length and the figures the correction withholds from it",
      rec.get("output_chars") == len(RAW) and rec.get("figures_withheld") == 3 == out["agent_control"].steer["withheld"],
      str({k: rec.get(k) for k in DRAFT_TRACE_KEYS}))
check("corrected: the two fields sit where the text was, the record's other fields as they were",
      list(rec) == _keys[:_keys.index("output_text") + 1] + list(DRAFT_TRACE_KEYS) + _keys[_keys.index("output_text") + 1:]
      and all(rec[k] == SYNTH[k] for k in SYNTH), str(list(rec)))
check("corrected: the state still holds the draft, for Splunk Agent Observability", rec["output_text"] == RAW)
check("corrected: the correction step is as it was, with the delivered answer and no new field",
      out["agent_trace"][-1]["output_text"] == out["final_message"]
      and not set(DRAFT_TRACE_KEYS) & set(out["agent_trace"][-1]))
_in = [dict(SYNTH)]
run([steer(), ac.ControlVerdict()], agent_trace=_in)
check("corrected: the turn's earlier records are copied, never changed in place", _in == [SYNTH])

_event = {"operation_name": "chat", "agent_trace": out["agent_trace"], "output_messages": [
    {"role": "assistant", "content": out["final_message"]}], "response_text": out["complete_display_text"]}
_written = without_draft_text(_event)
_text = json.dumps(_written, ensure_ascii=False)
check("the event as written: no withheld figure anywhere, the delivered answer as it was",
      not [f for f in FIGURES if f in _text] and _written["output_messages"] == _event["output_messages"]
      and _written["agent_trace"][-1] == _event["agent_trace"][-1], [f for f in FIGURES if f in _text])
check("the event as written: the model step has its length and count and no text",
      "output_text" not in _written["agent_trace"][0]
      and {k: _written["agent_trace"][0].get(k) for k in DRAFT_TRACE_KEYS} == {"output_chars": len(RAW), "figures_withheld": 3})
check("the event as built is not changed by writing it", _event["agent_trace"][0]["output_text"] == RAW)

out, llm, ev, handler = run([steer(), ac.ControlVerdict()], agent_trace=[dict(r) for r in MULTI])
check("Multi-Agent Mode: every model step that came before the correction is marked, each with its own count",
      [(r["role"], r.get("figures_withheld"), r.get("output_chars")) for r in drafts(out["agent_trace"])]
      == [("coordinator", 0, len(MULTI[0]["output_text"])), ("specialist", 1, len(MULTI[1]["output_text"])),
          ("synthesizer", 3, len(RAW))], str([(r["role"], r.get("figures_withheld")) for r in out["agent_trace"]]))
_text = json.dumps(without_draft_text({"agent_trace": out["agent_trace"]}), ensure_ascii=False)
check("Multi-Agent Mode: the event as written holds no figure and no model step's text",
      not [f for f in FIGURES if f in _text] and "specialists" not in _text and "on price" not in _text)

out, llm, ev, handler = run([steer(), steer()], agent_trace=[dict(SYNTH)])
check("the Control still steers: the answer is withheld and the step is marked all the same",
      out["final_message"] == WITHHELD and drafts(out["agent_trace"])[0].get("figures_withheld") == 3)
out, llm, ev, handler = run([steer(), ac.ControlVerdict()], final_message="Revenue rose on price.",
                            complete_display_text="Revenue rose on price.",
                            agent_trace=[dict(SYNTH, output_text='{"reply": "Revenue rose on price."}')])
check("nothing for the correction to take out: the step is marked, with 0, and its text stays out",
      out["final_message"] == WITHHELD and drafts(out["agent_trace"])[0].get("figures_withheld") == 0
      and "output_text" not in without_draft_text({"agent_trace": out["agent_trace"]})["agent_trace"][0])
out, llm, ev, handler = run([steer(), DENY], agent_trace=[dict(SYNTH)])
check("the re-check denies: blocked, and the block event is built with no trace (the handler gets none)",
      out.get("terminal") is True and "agent_trace" not in handler.call_args.kwargs
      and not any(f in json.dumps(handler.call_args.kwargs, default=str, ensure_ascii=False) for f in FIGURES))

out, llm, ev, handler = run([steer(OTHER), ac.ControlVerdict()], [rewrite("A neutral answer.")],
                            agent_trace=[dict(SYNTH)])
check("a Control without a correction: the model rewrite and the draft are recorded as before, nothing marked",
      [r["role"] for r in out["agent_trace"]] == ["synthesizer", "steer"] and out["agent_trace"][0] == SYNTH
      and not any(set(DRAFT_TRACE_KEYS) & set(r) for r in out["agent_trace"]))
_plain = {"operation_name": "chat", "agent_trace": out["agent_trace"]}
check("a Control without a correction: the event is written as built (the same object)",
      without_draft_text(_plain) is _plain)
out, llm, ev, handler = run([steer(), ac.ControlVerdict()], attempts=0, agent_trace=[dict(SYNTH)])
check("steers switched off: the trace is not touched", "agent_trace" not in out)
for _label, _e in (("empty", {}), ("a tool call", {"operation_name": "tool_call"}),
                   ("a null trace", {"agent_trace": None}), ("an uncorrected trace", {"agent_trace": [SYNTH]}),
                   ("a trace with an odd record", {"agent_trace": ["odd", {"role": "synthesizer"}]})):
    check(f"an event with no marked step is written as built: {_label}", without_draft_text(_e) is _e)

# The console, the governance file and HEC get the event without the draft;
# Splunk Agent Observability gets it whole, because its evaluators score that step.
out, llm, ev, handler = run([steer(), ac.ControlVerdict()], agent_trace=[dict(SYNTH)])
_log_data = {"operation_name": "chat", "token_type": "output", "agent_trace": out["agent_trace"],
             "output_messages": [{"role": "assistant", "content": out["final_message"]}]}
_sinks = {"console": [], "file": [], "hec": [], "ao": []}
_g = gl_mod.governance_logger
with mock.patch.object(_g, "console_logging", True), mock.patch.object(_g, "file_logging", True), \
        mock.patch.object(gl_mod.logger, "info", lambda *a, **k: _sinks["console"].append(a[0])), \
        mock.patch.object(_g.file_handler, "write_governance_log", lambda d: _sinks["file"].append(d)), \
        mock.patch.object(gl_mod.hec_runtime, "submit", lambda t, d: _sinks["hec"].append(d)), \
        mock.patch.object(ao, "maybe_log_turn", lambda d: _sinks["ao"].append(d)):
    _g._write_log(_log_data, "governance")
_sent = [_sinks["console"][0], json.dumps(_sinks["file"][0], ensure_ascii=False),
         json.dumps(_sinks["hec"][0], ensure_ascii=False)]
check("_write_log: the console, the file and HEC get the event without the draft",
      all(len(_sinks[k]) == 1 for k in _sinks) and not [f for s in _sent for f in FIGURES if f in s]
      and _sinks["file"][0] == _sinks["hec"][0] == json.loads(_sinks["console"][0]), str([len(v) for v in _sinks.values()]))
check("_write_log: Splunk Agent Observability gets the event as built, the draft included",
      _sinks["ao"][0] is _log_data and _sinks["ao"][0]["agent_trace"][0]["output_text"] == RAW)

print(f"\n{'ALL PASS' if not _fails else str(_fails) + ' FAILED'}")
sys.exit(1 if _fails else 0)
