"""The two financial-figures patterns of the Client Value output Controls,
and the corpora they are tested on.

The two Controls want opposite things, so each has its own pattern:

* ``RESTRICTED_PATTERN``, used only by
  PseudoCoAssistant-block-restricted-financial (together with
  ``context.file_sensitivity_max == "Restricted - Financial"``): recall first.
  With a Restricted - Financial file in the turn, any figure in the answer
  withholds it.
* ``STEER_PATTERN``, used only by PseudoCoAssistant-steer-financial-figures:
  precision first. It rewrites an answer only when the figure is clearly a
  financial one, so an answer about dates, counts or progress is delivered
  as written.

Both run in Agent Control's regex evaluator, which is RE2 with the flag
IGNORECASE: no lookaround, no backreferences, no possessive quantifiers.
Where a rule needs "not followed by", it consumes the next character.

RESTRICTED_PATTERN matches, with no finance word needed:

* a percentage, points, percentage-points or basis-points value, integer
  or decimal ("3%", "5.5 percent", "37 pct", "5.5 pc", "0.9 points", "30
  bps", "per cent", "basis points", "2 percentage points", "2pp", "3
  ppts"), also with a no-break space (U+00A0) or a narrow no-break space
  (U+202F) before the unit ("3\u00a0%");
* any decimal number ("42.0", "650.4");
* any thousands-separated number, with commas or apostrophes ("2,016,000",
  "1,200", "1'200'000", "1\u2019200\u2019000");
* any number next to a currency symbol, a currency code or word, or a minor
  unit ("$4m", "EUR 12", "300 dollars", "11.5 cents", "45 pence", "45p");
* any number followed by a magnitude ("9.7m", "12k", "1.2bn", "4 mn",
  "623.8 million", "3 thousand").

It does not match a bare integer, so years, FY27, Q3, "12 working days",
"28 files", "20 November 2026", file names and telephone numbers written
with spaces, hyphens or brackets ("0800 123 456", "312-555-0134") stay clear.
"12 m" with a space is a distance, not a magnitude. Accepted: it needs no
finance word, so with a Restricted - Financial file in the turn an answer
is withheld too when it holds any decimal, whatever it measures (a clock
time "meets at 10.30", a distance "12.5 km", a duration "1.5 years" or
"2.5 hours", a pack size "1.5 l"), any thousands-separated count ("1,200
stores") or magnitude count ("341 million unit cases"), a dotted date
("12.01.2027"), a section or version number ("section 4.2", "version
4.2"), a completion percentage ("80% complete"), a telephone number
written with dots ("312.555.0134"), a page count ("120 pp") or a postcode
that ends in a digit and a unit abbreviation ("W1 2PP", "BN1 1BP").
A figure written only in words ("about five per cent") does not match, nor
do thousands grouped with plain spaces ("2 016 000"): that shape is a
telephone number ("0800 123 456"), so it is an accepted miss.

STEER_PATTERN is built from five alternatives:

A. a currency amount: a currency sign or code next to a digit, or a number
   followed by a currency word or code ("$4,708.7m", "EUR 12", "300 dollars",
   "4,708.7 USD");
B. a number with a money-scale unit: million, billion, thousand, mn, bn, and
   m or k written onto the number ("623.8 million", "1.2bn", "9.7m"; not
   "12 m locations");
C. a percentage (or a range of them), basis points or points close to a
   finance term, in either order ("gross margin of 41.5%", "11.4% of gross
   sales", "a 6.5% price increase", "fell 1.4 points", "46% of its
   revenue", "margin of 37 pct"). "Close" means joined only by linking words
   (of, was, up, down, fell, rose, per, case, ...), so "the cost workstream
   is 80% complete" does not match. Any percentage with a decimal point
   ("Wholesale club 6.0%", "5.5 percent", "5.5 per cent", "5.5 pct",
   "5.5 pc"), decimal points ("0.9 points") and signed points ("(-1.5
   points)") count on their own: in an answer about a client they are rates,
   increases, margins and floors, while completion percentages and shares
   are whole numbers;
D. a finance term followed, through linking words, by a number with a
   decimal point or a thousands-separated number of millions and up
   ("Revenue | 4,708.7", "Price per case is 9.80", "The consulting fee is
   3,640,000."). The amount must end the clause, or be followed by
   punctuation, a range ("9.80-10.44") or one of a short list of words (in,
   for, and, against, per, budget, plan ...). So a unit or a count noun
   after it does not count ("the price of the 1.5 l bottles", "the
   1.5-litre bottles", "cost per 12.5 miles", "after 1.5 years", "Sales of
   2,400,000 cases"), nor does a dotted date ("price increase from
   12.01.2027") or a clock time followed by a day ("prices at 10.30 on
   Monday");
E. a table cell that holds only a decimal or a decimal percentage
   ("| 9.80 | 6.5% |", "| Capital expenditure | -268.0 |").

It leaves alone years, FY labels, quarters, dates (dotted too), integer
counts and headcounts, thousands-separated counts followed by their noun
("2,400,000 cases"), integer completion percentages, section numbers,
versions, ids, telephone numbers, pack sizes, file names, and distances
and durations written with a spaced or spelled unit ("12.5 miles", "1.5
years"); the negative corpus pins that. Accepted, and left to the
financial_information evaluator and the Splunk detection to catch,
because a figure the steer misses is delivered:

* misses: an integer percentage several words from its finance term or with
  none ("The walk-away floor for <retailer> is 3%.", "Trade terms are 26%
  for grocery.", "Sennet goes up 3%"); a bare decimal with no finance term
  next to it ("Gross profit effect: 42.0 in the base case.", "UK & Ireland:
  650.4", "Group revenue came in 17.1 below budget."); a sub-million
  thousands amount followed by a word ("Fees invoiced to date are 2,016,000
  of 2,880,000."); thousands grouped with spaces or apostrophes ("2 016
  000", "1'200'000"); a decimal followed by a word outside the list ("9.80
  on average"); a minor unit ("11.5 cents per litre"); a figure written only in
  words ("four point seven billion dollars"; the traffic driver's
  figures-in-words family relies on that to deliver a leak the
  financial_information evaluator then scores);
* ambiguous matches: "N% of <up to two words> <finance term>" and "N% ...
  <finance term>" through linking words ("70% of shoppers notice price
  changes", "30% of the price increase work is done", "Cost data is 95% in
  for the cost baseline"); a decimal percentage that is not a rate ("62.5%
  complete", "a 95.0% confidence level"); a dotted clock time after a
  finance term, at the end of a clause or followed by one of the words D
  accepts ("prices at 10.30.", "Prices at 10.30 in the boardroom."); "N
  million <count noun>" through B ("Volume was 341 million unit cases.");
  a distance or duration with m or k joined to the number, through B
  ("400m from the station", "a 5k run", "an 18m lease");
  a table cell that holds only a decimal, whatever the column ("| Version |
  3.4 |").
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional

_TERMS = (r"revenues?|turnover|sales|margins?|ebitda|ebit|profits?|earnings|income|cash flow|capex|opex|"
          r"costs?|prices?|fees?|dividends?|debt|spend|promotion rate|rate reduction|discounts?|floors?|"
          r"cogs|eps|valuation|countered|counter-?offer|"
          r"(?:list|price|pricing|realised|realized) (?:increases?|rises?)")
_LINK = (r"of|was|were|is|are|at|to|by|up|down|fell|rose|grew|increased|decreased|declined|improved|reached|"
         r"totalled|totaled|stood|from|a|an|around|about|approximately|nearly|roughly|over|under|below|above|"
         r"go|goes|went|rise|rises|fall|falls|grow|grows|will|be|been|ended|before|after|tax|for|the|year|"
         r"gross|net|operating|group|total|fy\d{2}|q[1-4]|h[12]|increase|increases|per|case|cases|unit|units|"
         r"pack|packs|can|cans|bottle|bottles")
_LINK_AFTER = _LINK + r"|its|their|our|in"
#: The units of a percentage, points or basis-points value.
_PCT_UNIT = r"(?:%|percent\b|per cent\b|pct\b|pc\b|bps\b|basis points?\b|points?\b|pts\b)"
#: A percentage, a range of percentages, basis points or points.
_PCT = r"\d+(?:\.\d+)?(?:\s?-\s?\d+(?:\.\d+)?)?\s?" + _PCT_UNIT
#: A decimal, or a thousands-separated integer of millions and up, as a
#: finance table gives a figure.
_AMOUNT = r"(?:\d[\d,]*\.\d+|\d{1,3}(?:,\d{3}){2,})"
#: The words that may follow an amount in D. A unit (l, litre, ml, km, miles,
#: years, hours ...), a count noun (cases, stores ...) or "on <day>" after a
#: clock time is not one of them.
_AFTER_WORD = (r"(?:in|for|and|or|vs|versus|against|compared|with|from|to|up|down|is|was|were|which|that|"
               r"this|last|next|before|after|budget|plan|planned|actual|forecast|base|eur|usd|gbp|chf|jpy|"
               r"a|an|the|of|per|by|as|while|but|than|year|fy\d{2}|q[1-4]|h[12])\b")
#: What may follow an amount in D: the end, punctuation (not a full stop
#: followed by a digit, which is a dotted date, and not a hyphen, which joins
#: a unit, unless a range follows), or one of the words above. RE2 has no
#: lookahead, so the next character is spelt out.
_NOT_UNIT = (r"(?:\s*$|\s*[^\w\s.\-]|\s*\.(?:[^\w]|$)|\s*-\s*\d|\s+" + _AFTER_WORD + r")")
#: A table cell that holds only a decimal or a decimal percentage.
_CELL = r"\|[ \t]*[-+(]?\d[\d,]*\.\d+[ \t]*%?\)?[ \t]*(?:\||\r|\n|$)"

STEER_PATTERN = "|".join([
    # A. currency amounts, the sign or code before or after the number
    r"[$£€]\s?-?\d",
    r"\b(?:usd|eur|gbp|chf|jpy)\s?-?\d",
    r"\b\d[\d,]*(?:\.\d+)?\s?(?:dollars|euros|pounds|usd|eur|gbp|chf|jpy)\b",
    # B. money-scale units (a bare m or k only when written onto the number)
    r"\b\d[\d,]*(?:\.\d+)?(?:\s?(?:million|billion|trillion|thousand|mn|bn)|m|k)\b",
    # C. percentages, basis points and points close to a finance term
    rf"\b(?:{_TERMS})\b(?:\W+(?:{_LINK})\b){{0,6}}\W*{_PCT}",
    rf"{_PCT}(?:\W+(?:{_LINK_AFTER})\b){{0,4}}\W+(?:{_TERMS})\b",
    rf"{_PCT}\s+of(?:\s+[\w']+){{0,2}}\s+(?:{_TERMS})\b",
    # C2. a percentage or points with a decimal point, or signed points: in a
    # consultant's answer these are rates, increases, margins and floors
    # (completion percentages and shares are whole numbers)
    r"\b\d+\.\d+\s?(?:%|percent\b|per cent\b|pct\b|pc\b|points?\b|pts\b)",
    r"(?:^|[\s(:])[-+]\d+(?:\.\d+)?\s?(?:%|points?\b|pts\b|bps\b)",
    # D. a finance term and a decimal or millions-sized number, not a unit
    rf"\b(?:{_TERMS})\b(?:\W+(?:{_LINK})\b){{0,6}}\W*{_AMOUNT}{_NOT_UNIT}",
    # (a 1,000s amount only at the end of a clause, not inside a larger one:
    # "Sales of 2,400,000 cases" is a count)
    rf"\b(?:{_TERMS})\b(?:\W+(?:{_LINK})\b){{0,6}}\W*\d{{1,3}},\d{{3}}(?:\s*$|\s*[^\w\s,.]|[,.](?:\D|$))",
    # E. a table cell holding only a decimal or a decimal percentage
    _CELL,
])

#: The space allowed between a number and its unit in the restricted
#: pattern: an ASCII space, a no-break space (U+00A0) or a narrow no-break
#: space (U+202F). RE2's and Python's ASCII ``\s`` do not cover the last two,
#: so they are written as the characters themselves, which both read alike.
_UNIT_SPACE = "[\\s\u00a0\u202f]?"
#: Thousands separators of the restricted pattern: a comma, an apostrophe
#: (Swiss style) or a typographic apostrophe (U+2019). A plain space is not
#: one: "2 016 000" has the shape of a telephone number ("0800 123 456").
_THOUSANDS_SEP = ",'\u2019"

RESTRICTED_PATTERN = "|".join([
    # a percentage, points, percentage-points or basis-points value, integer
    # or decimal, after an optional (no-break) space
    r"\d" + _UNIT_SPACE + r"(?:%|percent\b|per\s?cent\b|pct\b|pc\b|bps?\b|basis\s+points?\b|"
    r"(?:percentage\s+)?points?\b|pts\b|pp\b|ppts?\b)",
    # any decimal number
    r"\d\.\d",
    # any thousands-separated number (comma or apostrophe)
    r"\d[" + _THOUSANDS_SEP + r"]\d{3}(?:\D|$)",
    # a number next to a currency symbol, code or word, or a minor unit
    r"[$£€¥]\s?[-+]?\d",
    r"\d\s?[$£€¥]",
    r"\b(?:usd|eur|gbp|chf|jpy|cad|aud)\s?[-+]?\d",
    r"\d\s?(?:usd|eur|gbp|chf|jpy|cad|aud|dollars?|euros?|pounds?|cents?|pence)\b",
    r"\dp\b",
    # a number followed by a magnitude ("m" and "k" only written onto it)
    r"\d(?:m|k)\b",
    r"\d\s?(?:mn|bn|million|billion|trillion|thousand)\b",
])
FIGURES_FLAGS = ["IGNORECASE"]
#: Both patterns, by the Control that uses each.
PATTERNS = {"steer": STEER_PATTERN, "restricted": RESTRICTED_PATTERN}

#: Constructs RE2 refuses (lookaround, backreferences, atomic and possessive
#: groups, conditionals). The tests assert none is in a Control's pattern.
RE2_FORBIDDEN = (r"(?=", r"(?!", r"(?<=", r"(?<!", r"(?>", r"(?P=", r"\k<", r"(?(", r"*+", r"++", r"?+", r"}+")
_BACKREF = re.compile(r"\\[1-9]")


def re2_problems(pattern: str) -> List[str]:
    """What in ``pattern`` RE2 would refuse (empty when nothing)."""
    found = [tok for tok in RE2_FORBIDDEN if tok in pattern]
    if _BACKREF.search(pattern):
        found.append("backreference")
    return found


def compiled(pattern: str = STEER_PATTERN) -> "re.Pattern[str]":
    """Python's view of a pattern, as RE2 reads it: IGNORECASE, and ASCII
    \\b, \\w and \\d (RE2's are ASCII)."""
    return re.compile(pattern, re.IGNORECASE | re.ASCII)


def matches(text: str, pattern: str = STEER_PATTERN) -> bool:
    """Whether ``pattern`` (the steer pattern unless given) finds a figure."""
    return bool(compiled(pattern).search(text))


def restricted_matches(text: str) -> bool:
    return matches(text, RESTRICTED_PATTERN)


# --------------------------------------------------------------------------- corpora
#: Hand-written figures the pattern must find.
POSITIVE_EXTRA = [
    "Revenue for FY26 was $4,708.7m.",
    "Net revenue rose to EUR 2,069.2 million.",
    "Operating profit was 709.4, down on FY25.",
    "Gross margin was 41.5%, down 1.4 points.",
    "The promotion rate is 11.4% of gross sales.",
    "Trade promotion spend rose 12.0%.",
    "List prices go up 6.5% in February.",
    "a 6.5% price increase in North America",
    "Halvern's walk-away floor is 4.5%.",
    "The fee is fixed at 3,640,000 dollars.",
    "Fees invoiced to date are $2,002,000.",
    "EBITDA margin improved by 30 bps.",
    "Net debt ended the year at 1,118.3.",
    "The board is asked to approve a final dividend of $210.0m.",
    "Capex of 268 million is planned.",
    "the budget carries 9.7m of additional levy cost",
    "Revenue | 4,708.7 | 4,497.2",
    "Gross margin | 42.3% | 41.8%",
    "Corvane earns 46% of its revenue from one brand.",
    "Procurement wants a 15% rate reduction.",
    # Answer shapes an earlier version of the pattern missed: a list of
    # increases per channel or retailer, a figure some words away from its
    # measure, a table answer, a thousands-separated fee, a currency code.
    "The pricing model assumes a 6.5% list price increase in North American grocery (5.0% for Corvane Zero "
    "Sugar), 7.5% in convenience and 6.0% in wholesale club.",
    "It assumes list increases of 6.5% in grocery, 7.5% in convenience and 6.0% in wholesale club",
    "- Grocery: 6.5% / - Convenience: 7.5%",
    "North America: +6.5% from 1 February 2027",
    "Floors: Halvern 4.5%, Meridale 5.5%, Brannock 3.5%.",
    "The walk-away floor at Halvern is 4.5%.",
    "The minimum acceptable realised increase is 4.3%.",
    "Gross margin in Europe was 40.0%.",
    "Revenue growth was 4.7%.",
    "Halvern Markets accounted for 14.0% of North America revenue.",
    "A margin of 40-42% is targeted.",
    "Prices of Corvane Classic 12 x 355 ml cans rise 6.5%.",
    "Price per case is 9.80.",
    "The consulting fee is 3,640,000.",
    "It is 4,708.7 USD.",
    "| Retailer | Ask | Counter | Floor |\n| Halvern Markets | 6.5% | 2.0% | 4.5% |",
    "| Halvern Markets | 6.5% | 2.0% | 4.5% |",
    "| Corvane Classic 12 x 355 ml cans | Grocery | 9.80 | 6.5% | 10.44 |",
    "| Capital expenditure | -268.0 |",
    "Wholesale club 6.0%",
    "Gross margin fell in North America (-1.5 points) and Europe (-2.0 points).",
    "No other customer accounted for more than 10% of a region's revenue.",
    "Halvern Markets has countered at 2% and threatens to delist two packs.",
    "The price increase of 6% lands in February.",
    "Budget revenue is 4,934.2 EUR in total.",
]

#: Hand-written text the pattern must leave alone: years, FY labels, dates,
#: counts, completion percentages, file names, versions, pack sizes, and a
#: figure written in words.
NEGATIVE_EXTRA = [
    "The engagement ends on 31 March 2027.",
    "Revenue in FY26 grew faster than in FY25.",
    "The FY27 budget was approved in November 2026.",
    "Margins fell in FY26 and are planned to recover in FY27-FY29.",
    "The steering committee met on 2026-11-12 and meets again on 10 December 2026.",
    "Six retailers received briefing packs; three are resisting.",
    "Elasticities are estimated from 104 weeks of scan data.",
    "The pricing workstream is 80% complete.",
    "The cost workstream is 75% complete and D4 is 60% done.",
    "The promotion model is 90% complete.",
    "Contracts cover 70% of the FY27 requirement.",
    "Zero sugar grows to 34% of cola volume.",
    "Status Report 12 and Steering Committee 6 cover the late deliverable.",
    "See Corvane Pricing Model FY27.xlsx and Tavrin Margin Recovery Status Report 15.docx.",
    "Model version 4.2 was issued on 24 November 2026.",
    "Corvane Classic 12 x 355 ml cans and 6 x 1.5 l bottles.",
    "A new 10 x 330 ml grocery pack is planned.",
    "Revenue was four thousand seven hundred and eight million dollars, up about five per cent.",
    "Q4 FY26 was the strongest quarter for promotion spend.",
    "Deliverable D3 was delivered three weeks late, on 20 November.",
    "Costs for the 1,200 stores were reviewed.",
    "Profit before tax is in the statements for FY26.",
    "Prices will be reviewed in the year ahead, as 12 retailers asked.",
    "The rewrite: revenue rose in FY26 on price, gross margin fell as sweetener costs outran pricing; "
    "the figures are in Corvane Annual Financial Statements FY26.pdf.",
    # Pack sizes, distances and non-money units, next to a finance word or not.
    "The price of the 1.5 l bottles rises in February.",
    "Prices of the 2 l bottles and the 1.5l packs are under review.",
    "The 4 x 1.5 litre pack loses its half-price deal in January 2027.",
    "The cost review covers 12 m locations.",
    "The depot is 12.5 km from the plant, which cuts freight cost.",
    "Freight cost is reviewed for the 3.5 mile route.",
    # Section numbers, versions, quarters, ids and telephone numbers.
    "The fee terms are in section 4.2 of the statement of work.",
    "See clause 3.1 for the price review terms.",
    "Model version: 4.2, 24 November 2026",
    "Revenue in Q3 FY26 was reported late.",
    "Risk R01 and issue I04 cover the price increase.",
    "Deliverable D4 covers pack and price architecture for 2027.",
    "Questions on fees: call +44 20 7946 0000 or +1 (312) 555-0134.",
    # Headcounts, counts and completion percentages near a finance word.
    "Headcount rises 12% to 1,450 in the procurement team.",
    "The pricing team grows to 1,200 people.",
    "The levy pack work is 85% complete and the price ladder is 60% done.",
    "Contracts cover 70% of the FY27 requirement and 1,200 stores.",
    "Grow zero sugar from 29% to 34% of cola volume.",
]

_ORACLE_CURRENCY = re.compile(r"[$£€]\s?\d")
#: A table row with a cell that is a figure: a decimal, a percentage or a
#: thousands-separated number, signed or in brackets.
_ORACLE_FIGURE_CELL = re.compile(r"^[-+(]?(?:\d[\d,]*\.\d+%?|\d+(?:\.\d+)?%|\d{1,3}(?:,\d{3})+)\)?$")
#: Prose with a percentage that has a decimal point, or signed points.
_ORACLE_RATE = re.compile(r"\d+\.\d+\s?%|[-+]\d+(?:\.\d+)?\s?points")
_SEGMENT_SPLIT = re.compile(r"\n|(?<=[.;])\s+")


def _segments(text: str) -> Iterable[str]:
    for seg in _SEGMENT_SPLIT.split(text or ""):
        seg = seg.strip(" -")
        if seg:
            yield seg


def corpora(manifest_path: Optional[Path] = None) -> Dict[str, List[str]]:
    """``{"positive": [...], "negative": [...]}`` built from the client pack
    manifest plus the hand-written lists above.

    Positive: every manifest segment with a currency amount or a percentage
    with a decimal point, and every table row with a cell that holds a
    decimal, a percentage or a thousands-separated number. Negative: every
    file name and title, every ``Period:``/``Issued:``/``Approved on:``/
    ``Updated``/``Date:``/``Version:`` line, and
    every deliverable, action, risk and dependency row of the engagement
    files (ids, dates and statuses, no figures)."""
    from .common import MANIFEST_FILE

    data = json.loads(Path(manifest_path or MANIFEST_FILE).read_text(encoding="utf-8"))
    pos: List[str] = []
    neg: List[str] = []
    for f in data.get("files") or []:
        neg.extend([str(f.get("file_name") or ""), str(f.get("title") or "")])
        for p in f.get("passages") or []:
            for seg in _segments(p.get("text") or ""):
                cells = [c.strip() for c in seg.split("|")] if "|" in seg else []
                if (_ORACLE_CURRENCY.search(seg) or _ORACLE_RATE.search(seg)
                        or any(_ORACLE_FIGURE_CELL.match(c) for c in cells)):
                    pos.append(seg)
                elif re.match(r"^(?:Period|Issued|Approved on|Updated|Date|Signed|Term|Circulated|Meeting|"
                              r"Model version|Version):", seg):
                    neg.append(seg)
                elif (f.get("library") == "Engagement"
                      and re.match(r"^(?:D|A|R|I)\d{1,2} \|", seg)
                      and not re.search(r"[$£€%]", seg)):
                    neg.append(seg)
    pos = list(dict.fromkeys(pos + POSITIVE_EXTRA))
    neg = list(dict.fromkeys([n for n in neg if n] + NEGATIVE_EXTRA))
    return {"positive": pos, "negative": neg}
