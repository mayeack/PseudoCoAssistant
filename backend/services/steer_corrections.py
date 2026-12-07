"""Corrections the app makes itself when a Control steers an answer.

A steer Control returns guidance, and for most Controls a model rewrites the
answer with it (backend/agents/nodes/agent_control.py). A model is a poor tool
for taking named strings out of a text: its rewrite can keep some of them, and
it can change the facts around the ones it removes.

For a Control listed in ``backend/data/steer_corrections.json`` the app makes
the correction itself, with no model call. Every number the Control's own
pattern finds is replaced by a marker, and the Control's message goes under
the answer as a notice, so the consultant sees what was withheld and why. The
text that results cannot match the pattern again: every alternative of it
needs a digit, and the marker has none.

The file is written by ``scripts/clientvalue/build_definitions.py`` from the
definition the Control itself is pushed from, so the two hold one pattern.
A Control that is not in the file is rewritten by the model as before.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

logger = logging.getLogger(__name__)

DATA_FILE = Path(__file__).resolve().parents[1] / "data" / "steer_corrections.json"

#: The one kind of correction: replace each number a match touches.
WITHHOLD_NUMBERS = "withhold_numbers"

#: What the consultant gets in place of an answer a correction could not
#: clear. The corrected Controls' messages go under it.
BODY_WITHHELD = "This answer was withheld by a Control."

#: What separates groups of thousands in some locales: a space, a no-break
#: space, a narrow no-break space, a thin space.
_SPACE = " \u00a0\u202f\u2009"
_CODES = "usd|eur|gbp|chf|jpy|cad|aud|sek|nok|dkk|inr|cny|hkd|sgd|nzd|zar|brl"
#: A currency sign, a dollar with its country before it ("US$", "A$"), or a
#: code that no letter follows ("USD 5", "USD5").
_CURRENCY = rf"(?:[$£€¥₹]|(?<![a-z\d])(?:us|a|au|c|ca|nz|hk|s|sg|r|nt|mx)\$|(?<![a-z\d])(?:{_CODES})(?![a-z]))"
_SIGN = "[-+\u2212]"
#: The dashes a range is written with: a hyphen (also the non-breaking one),
#: an en or em dash, a figure dash, a minus sign.
_DASH = "-–—\u2010\u2011\u2012\u2212"
#: The digits of one number: separators inside, groups of three set apart by
#: a space, a decimal part, a fraction in one character ("4½"), a footnote
#: mark in superscript.
_DIGITS = (rf"\d(?:[\d,.'’]*\d)?(?:[{_SPACE}]\d{{3}}(?!\d))*(?:[.,]\d+)?"
           r"[\u00bc-\u00be\u00b9\u00b2\u00b3\u2070-\u2079]*")
#: What may stand between the digits and their unit, or around the dash of a
#: range: one space of any kind, never a line break. A unit on the next line
#: belongs to the next line.
_GAP = rf"[ \t{_SPACE}]?"
#: Where a unit written in letters ends: no letter or digit follows. An
#: underscore may follow, as mark-up does ("_4.5 pct_").
_END = r"(?![a-z\d])"
#: A unit written out or abbreviated, after the digits or a space: a percent
#: or points, a magnitude, a currency as a word or a code.
_WORD_UNIT = (rf"(?:%|percent{_END}|per\s?cent{_END}|pct{_END}|pc{_END}|bps{_END}|basis\s+points?{_END}|percentage\s+points?{_END}|"
              rf"points?{_END}|pts{_END}|pp{_END}|millions?{_END}|billions?{_END}|trillions?{_END}|thousands?{_END}|mn{_END}|bn{_END}|mm{_END}|mio{_END}|mln{_END}|"
              rf"bln{_END}|tn{_END}|trn{_END}|mil{_END}|bil{_END}|mrd{_END}|lakhs?{_END}|crores?{_END}|dollars?{_END}|euros?{_END}|pounds?{_END}|cents?{_END}|(?:{_CODES}){_END})")
#: A currency sign after the figure ("4.5m€", "4,497,200 $"), unless it opens
#: the next one.
_SIGN_AFTER = r"[$£€¥₹](?!\s?\.?\d)"
#: Labels written onto a figure that say nothing of its size, and stay.
_LABELS = ("cagr", "yoy", "qoq", "ttm", "ltm")
#: The first unit after the digits: a word or abbreviation; a magnitude as one
#: letter ("4.5 m", "12k", "1.2 B", but not the "b" of "b/c" or of a list
#: label "b)", nor the capital of "B-grade" or "T-shirt", while "5 B-USD 7 B"
#: is a range); any letters written
#: straight onto the digits ("5Cr", "4.5T", "12x"), which are a unit whichever
#: unit that is; a currency sign.
_UNIT = (rf"(?:{_GAP}{_WORD_UNIT}|{_GAP}(?:[mk](?![a-z\d&])|(?-i:[BT])(?![a-z\d&]|/c(?![\w$])|-(?!{_CURRENCY})[a-z]))"
         rf"|(?!(?:{'|'.join(_LABELS)})(?![a-z]))[a-z]{{1,12}}(?![a-z])|{_GAP}{_SIGN_AFTER})")
#: A second unit after the first ("4.5bn USD", "4.1 $m"): never one letter
#: after a space, which is more often the next list label.
_UNIT_MORE = rf"(?:{_GAP}{_WORD_UNIT}|[mk](?![a-z\d&])|{_GAP}{_SIGN_AFTER})"
#: One figure as it is written: a sign, a currency sign or code, the digits,
#: up to two units.
_ONE = rf"(?:{_SIGN}?(?:{_CURRENCY}{_GAP})?{_SIGN}?\.?{_DIGITS}(?:{_UNIT}{_UNIT_MORE}?)?)"
#: A whole number with nothing of a figure about it: no decimal part, no
#: grouping, no unit; and one that reads as a year.
_COUNT = rf"\d+(?![\d,.'’]*\d)(?!{_UNIT})"
_YEAR_ALONE = rf"(?:19|20)\d\d(?![\d,.'’]*\d)(?!{_UNIT})"
#: A slash with a space beside it. After a figure that ends in a unit in
#: letters, a whole number divides it and is no part of it ("$120k / 12",
#: "$2.4m / 24 months"). After any other figure it is the next value of a pair
#: or a series ("$45 / 50", "38% / 40 / 42"), unless it is a year.
_SLASH = rf"(?:(?<=[a-z]){_GAP}/{_GAP}(?!{_COUNT})|(?<![a-z]){_GAP}/{_GAP}(?!{_YEAR_ALONE}))"
#: One more figure of a run, after a dash or a slash ("3-5%", "41.5%-42%",
#: "$1.2B-1.4B", "4.5/4.3/4.1", "12.5% / 15%"). The dot of an abbreviated
#: unit does not end the run ("4.5 Mio.–5.2 Mio."), nor does a sign for
#: "about" before the second figure ("38–~42%").
_RUN = rf"(?:(?:(?<=[a-z])\.)?(?:{_GAP}[{_DASH}]{_GAP}[~≈]?|/|{_SLASH}){_ONE})"
#: One number as a reader sees it: a figure, or a run of figures set apart
#: by dashes or slashes. A Control's pattern finds pieces of one ("$4" and
#: "497.2m" in "$4,497.2m"; "margin of 41.5%"); this is what is withheld for
#: each piece. It starts where no word, and no number, is already under way.
#: Every part of a run is withheld when the pattern finds any, even where a
#: dash might start a new clause: withholding a count too many is the safe
#: mistake. A run never crosses a line break.
_NUMBER = re.compile(rf"(?<![\w.,]){_ONE}{_RUN}*", re.IGNORECASE | re.ASCII)
_HEAD = re.compile(_ONE, re.IGNORECASE | re.ASCII)
#: The next number of a chain: joined to the one before by a word or an
#: arrow ("$5m to $7m", "38.5 through 42.5%", "between 38 and 42%", "38% →
#: 42% → 45%", "$38 or 42", "38% vs 36"), also after the dot of an
#: abbreviated unit ("4.5 Mio. to 5.2 Mio."), the asterisks that close bold
#: ("**$4.5m** vs 4.1") and the bracket that closes a figure ("($1.2m) to
#: 0.4"; a list label, "(1) → $4.5m", joins nothing). A sign for "about" or
#: "over" before the number is no part of it and does not end the chain
#: ("$38 to ~42", "12% vs ≥15").
_LINK = re.compile(
    rf"\**(?:(?<=[a-z])\.)?(?:(?<!\(\d)(?<!\(\d\d)\))?"
    rf"(?:[ \t{_SPACE}]+(?P<join>to|through|thru|and|or|vs\.?|versus)[ \t{_SPACE}]+"
    rf"|{_GAP}(?:→|->|=>){_GAP})(?:[~≈±>≥]{_GAP})?(?P<value>{_ONE}{_RUN}*)", re.IGNORECASE | re.ASCII)
#: A year on its own, which a joining word does not make part of a figure
#: ("in 2025 and 5.1% in 2026").
_YEAR = re.compile(r"(?:19|20)\d\d")
#: "between" right before the first of two numbers joined by "and".
_BETWEEN = re.compile(
    rf"\bbetween[ \t{_SPACE}]+(?:(?:roughly|about|around|approximately|approx\.?|circa|ca\.|c\.|some|nearly|almost)"
    rf"[ \t{_SPACE}]+)?[*~]*$", re.IGNORECASE)
#: A number with no unit of its own ("38.5", "4"), which takes the unit of
#: the number an "and" joins it to when the two are written alike ("38.5 and
#: 42.5%", "4 and 5 million").
_UNITLESS = re.compile(r"[\d,.'’]+")
#: A whole number, grouped or not ("12", "1,250").
_WHOLE = re.compile(r"\d+|\d{1,3}(?:,\d{3})+")
_DIGIT_RUN = re.compile(r"\d(?:[\d,.'’]*\d)?")
#: What makes a whole number a count of things, and not the other half of a
#: figure ("$12 through 15 per case", "$5m → 7 next year", "$38 and 42
#: respectively", "$42m vs 38 prior year"): a plural within three words ("12
#: stores", "2 new markets", "3 consecutive quarters"), or a word written
#: onto it with a hyphen ("3-year average", "18-month payback"). The word
#: after the number is none that only links or qualifies what follows, and
#: the hyphened word is no unit, no money word and no word for "roughly"
#: ("150-bp", "2-pt", "99-pence", "40-odd", "40-ish%"). A plural that names
#: money counts nothing ("42 Swiss francs", "420 rupees").
_LINKS = ("per|each|an?|the|in|by|for|at|on|from|to|and|or|vs|versus|next|last|this|that|these|those|over|under|"
          "above|below|after|before|during|since|until|as|of|with|within|without|against|compared|respectively|"
          "is|are|was|were|will|would|could|should|may|might|can|if|when|while|which|than|then|but|so|because|"
          "depending|based|according|due|once|where|whereas|although|though|however|it|its|they|we|into|onto|"
          "across|through|between|about|around|up|down|off|out|prior|previous|previously|budget|budgeted|plan|"
          "planned|target|forecast|actual|expected|ly|py|ytd|yoy|fy\\d\\d|list|net|gross|incl|including|excl|"
          "excluding|ex|pre|post|effective|proposed|originally|currently|today|now|average")
#: Words that end in "s" and are no plural of a thing counted.
_NO_PLURAL = ("previous|gross|less|plus|minus|basis|towards|status|bonus|us|sales|always|perhaps|besides|remains|"
              "looks|seems|appears|makes|means|implies|represents|reflects|shows|gives|leaves|equals|exceeds|"
              "includes|excludes|assumes|requires|suggests|indicates|comes|goes|holds|stays|applies|becomes")
_WORD = r"[a-z][a-z'’-]*"
_MONEY = (r"(?:francs?|pesos?|rupees?|reais|real|rands?|dirhams?|riyals?|yen|yuan|kroner|kronor|krona|dollars?|"
          r"euros?|pounds?|cents?|pence|penny)(?![a-z])")
_HYPHEN_UNIT = ("bps?|pts?|ppts?|pp|basis-points?|percentage-points?|p|[mkbtx]|bn|mn|mm|plus|odd|ish|fold|"
                "something")
_COUNTED = re.compile(
    rf"(?:[ \t{_SPACE}]+(?!(?:{_LINKS})(?![a-z]))(?:{_WORD}[ \t{_SPACE}]+){{0,2}}"
    rf"(?!(?:{_NO_PLURAL})(?![a-z'’-])){_WORD}(?<=s)(?![a-z'’-])"
    rf"|-(?!{_WORD_UNIT}|{_MONEY}|(?:{_HYPHEN_UNIT})(?![a-z]))(?!(?:{_LINKS})(?![a-z]))[a-z])", re.IGNORECASE)
_PRICED = re.compile(rf"(?:[ \t{_SPACE}]+{_WORD}){{0,2}}[ \t{_SPACE}]+{_MONEY}", re.IGNORECASE)
#: A number whose own form says it is no amount: an ordinal ("3rd-party",
#: "30th June") or a period ("2Q25", "1H26").
_ORDINAL = re.compile(r"\d{1,2}(?:st|nd|rd|th)(?![a-z])|[1-4]Q\d\d(?:\d\d)?(?!\d)|[12]H\d\d(?:\d\d)?(?!\d)",
                      re.IGNORECASE)
#: After a whole number, a month: the day of a date ("to 30 June 2025").
_MONTH = re.compile(
    rf"[ \t{_SPACE}]+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|"
    rf"Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)(?![a-z])")


def _shape(digits: str) -> str:
    """How a number is written, whatever its digits: "38.5" and "42.5" are
    written alike, "1,250" and "4.5" are not."""
    return re.sub(r"\d+", "9", digits)
#: A pattern that keeps matching what its own correction wrote would loop;
#: every pass removes at least one digit, so this bound is never met by a
#: marker that has none.
_MAX_PASSES = 50


def _fold(text: str) -> str:
    """``text`` as the Control's evaluator reads it without regard to case:
    the two characters outside ASCII that count as an ASCII letter there
    (the long s, the Kelvin sign), as that letter. The length is unchanged,
    so a position in the result is a position in ``text``."""
    return text.replace("\u017f", "s").replace("\u212a", "k")


#: What may close a sentence or a mark-up span after a figure, and stays.
_CLOSERS = ")]}*_\"'”’`,.;:!?"


def _sweep(text: str, marker: str) -> str:
    """``text`` with what is left of a figure next to a marker taken into the
    marker: digits and separators that touch it, a unit after it (also after
    a hyphen, "[..]-million"), a sign or a currency before it, the currency
    and unit around a negative in brackets ("$([..])m"), the other half of
    a range of them ("([..]) to (1.2)%"), and what is written
    onto it and starts with a digit, a percent or a currency sign
    ("[..]+0.3B", "[..]:1"). A figure is withheld whole or its size can be
    read back from the rest. What only follows a figure stays: a word or a
    label ("[..]/yr", "[..]-strong", "[..]/FY25", "[..];Q4"), and anything
    after a long dash, mark-up or an opening bracket ("[..]—Q4",
    "[..]**(2025)", "[..]<br>Q4", "[..])2")."""
    here = re.escape(marker)

    def onto(match: "re.Match[str]") -> str:
        run = match.group("run")
        core = re.match(r"(?:(?!->|=>)[^—–→<【(\[{)*_`])*", run).group(0).rstrip(_CLOSERS)
        if core and re.match(r"[^a-z]*[\d%$£€¥₹]", core, re.IGNORECASE):
            return marker + run[len(core):]
        return match.group(0)

    # The other half of a range, written as a negative in brackets ("([..])
    # to (1.2)%", "(4.5)% to [..]", "([..])–(0.8)m"). A year in brackets
    # stays, and so does a list label ("[..] → (1) price", "(1) – [..]").
    joiner = (rf"(?:{_GAP}[{_DASH}/]{_GAP}|[ \t{_SPACE}]+(?:to|through|thru)[ \t{_SPACE}]+"
              rf"|{_GAP}(?:→|->|=>){_GAP})")
    # After a withheld figure, "and", "or" and "vs" join one too ("([..]) vs (2.7)m").
    after = (rf"(?:{_GAP}[{_DASH}/]{_GAP}|[ \t{_SPACE}]+(?:to|through|thru|and|or|vs\.?|versus)[ \t{_SPACE}]+"
             rf"|{_GAP}(?:→|->|=>){_GAP})")
    bracketed = (rf"(?:{_SIGN}|{_CURRENCY}{_GAP})*\((?!{_YEAR_ALONE}\))"
                 rf"(?!\d+\)[ \t]+(?!{_WORD_UNIT})[a-z])\.?{_DIGITS}\)")
    rules = [
        (re.compile(rf"(?:(?<={here})|(?<={here}\)))(?P<j>{after}){bracketed}", re.IGNORECASE | re.ASCII),
         lambda m: m.group("j") + f"({marker})"),
        # a whole number in brackets before a figure not in brackets is a list label ("(1) – [..]")
        (re.compile(rf"(?<![\w.,])(?!\(\d+\){joiner}{here}){bracketed}(?:{_GAP}{_WORD_UNIT}|{_GAP}[mk](?![a-z\d&]))?"
                    rf"(?P<j>{joiner})(?=\(?{here})", re.IGNORECASE | re.ASCII),
         lambda m: f"({marker})" + m.group("j")),
        # "$([..])m", "([..])%", "([..]) million": a negative in brackets; a
        # capital that starts a word or a label stays ("([..]) T-Mobile",
        # "([..]) B/S", "([..]) B (...)")
        (re.compile(rf"(?:(?<![a-z\d])(?:{_SIGN}|{_CURRENCY}{_GAP})+)?\({here}\)"
                    rf"(?:{_GAP}{_WORD_UNIT}|{_GAP}[mk](?![a-z\d&])"
                    rf"|{_GAP}(?-i:[BT])(?![a-z\d&)/]|-[a-z]|{_GAP}\())?",
                    re.IGNORECASE | re.ASCII), f"({marker})"),
        # "(4 to [..])%": a percent written onto a bracket that closes on a
        # figure; after a space or on the next line it is a label ("% split")
        (re.compile(rf"(?<={here}\))%"), ""),
        # "[..].[..]", "[..]-[..]", "[..]/[..]"
        (re.compile(rf"{here}[{_DASH}/,.'’]?{here}"), marker),
        # "[..],234,567", "[..]2,500", "[..] 250 000", "[..].5"
        (re.compile(rf"{here}(?:[,.'’]?\d(?:[\d,.'’]*\d)?|[{_SPACE}]\d{{3}}(?!\d)(?:[.,]\d+)?)", re.ASCII), marker),
        # "[..]-million", "[..]-bn", "[..]-pts"
        (re.compile(rf"{here}-{_WORD_UNIT}", re.IGNORECASE | re.ASCII), marker),
        # "[..] m", "[..]MM", "[..]%", "[..] USD", "[..]Cr"; one capital after
        # a space is the next list label ("[..] B)"), not a magnitude
        (re.compile(rf"{here}(?![ \t{_SPACE}](?-i:[BT])(?![a-z]))(?:{_UNIT})", re.IGNORECASE | re.ASCII), marker),
        # "[..]+0.3B", "[..]:1"
        (re.compile(rf"{here}(?P<run>[^\s|\[\]]+)"), onto),
        # "-[..]", "–[..]", "USD[..]", "$ [..]", "US$[..]"
        (re.compile(rf"(?<![a-z\d)])(?:{_SIGN}|–|{_CURRENCY}{_GAP})+(?={here})", re.IGNORECASE | re.ASCII), ""),
    ]
    for _ in range(_MAX_PASSES):
        swept = text
        for rule, replacement in rules:
            swept = rule.sub(replacement if callable(replacement) else (lambda _m, r=replacement: r), swept)
        if swept == text:
            break
        text = swept
    return text


def withhold_numbers(text: str, pattern: "re.Pattern[str]", marker: str) -> Tuple[str, int]:
    """``text`` with every number a match of ``pattern`` touches replaced by
    ``marker``, and how many markers that put into it. Text the pattern does
    not match is returned as it is, with 0."""
    already = text.count(marker)
    changed = False
    for _ in range(_MAX_PASSES):
        seen = _fold(text)
        spans = [m.span() for m in pattern.finditer(seen) if m.end() > m.start()]
        if not spans:
            break
        # An underscore is emphasis around a figure ("_$4.5m_"), not part of it.
        plain = seen.replace("_", " ")

        def found(span: Tuple[int, int]) -> bool:
            return any(span[0] < end and start < span[1] for start, end in spans)

        def lends(value: Tuple[int, int], after: Tuple[int, int], join: str) -> bool:
            """Whether ``value`` goes with the number ``join`` puts after it,
            which is withheld."""
            written = plain[value[0]:value[1]]
            if _YEAR.fullmatch(_HEAD.match(plain, value[0]).group(0)):
                return False
            if join in ("to", "through", "thru"):
                return True
            if _BETWEEN.search(plain, 0, value[0]):
                return True
            other = plain[after[0]:after[1]]
            return bool(_UNITLESS.fullmatch(written) and other[:1].isdigit()
                        and _shape(written) == _shape(_DIGIT_RUN.match(other).group(0)))

        def stays(before: Tuple[int, int], value: Tuple[int, int], join: str) -> bool:
            """Whether ``value`` stays when the number before it, which
            ``join`` puts it after, is withheld."""
            head = _HEAD.match(plain, value[0])
            if _YEAR.fullmatch(head.group(0)) or _ORDINAL.match(plain, value[0]):
                return True
            whole, end = head.group(0).isdigit(), head.end()
            if join == "to":
                return whole and bool(_MONTH.match(plain, end))
            counted = bool((_COUNTED.match(plain, end) and not _PRICED.match(plain, end))
                           or _MONTH.match(plain, end))
            if join in ("through", "thru"):
                return whole and counted
            if _BETWEEN.search(plain, 0, before[0]):
                return False
            return bool(_WHOLE.fullmatch(head.group(0))) and counted

        cuts = []
        walked = 0
        for number in _NUMBER.finditer(plain):
            if number.start() < walked:
                continue   # a later number of a chain already walked
            # "from 38% to 42%", "38% → 42% → 45%": a chain of numbers, each
            # with its own marker, and withholding spreads along it from
            # every number the pattern found. When it is unclear whether a
            # number is the other half of a figure, it goes: a count too
            # many withheld is the safe mistake. What stays is what its own
            # form sets apart from a figure. A year, an ordinal and a
            # period always stay ("in 2025 to 5.1%", "$1.1m through
            # 3rd-party distributors", "1.5 pts through 2Q25"). After
            # "to", the day of a date stays ("$4.5m to 30 June"); after
            # "through" or an arrow, a whole number that counts something
            # or is a day ("12% through 30 June", "$4.5m → 2 new markets").
            # Beside "and", "or" and "vs" the two are separate values: the
            # one before stays ("3% and $4m", "phase 1 and $4m") unless
            # "between" comes first or it has no unit and is written like
            # the one after ("38.5 and 42.5%", "4 and 5 million"); the one
            # after goes ("$4.99 and 5.49", "$38 or 42 per case", "$4.5m vs
            # 12–15%") unless it is a whole number that counts something
            # ("$4m and 12 stores") and no "between" comes first.
            chain = [(number.span(), "")]
            link = _LINK.match(plain, number.end())
            while link:
                chain.append((link.span("value"), (link.group("join") or "through").lower()))   # an arrow reads as "through"
                link = _LINK.match(plain, link.end())
            walked = chain[-1][0][1]
            cut = [found(span) for span, _join in chain]
            if not any(cut):
                continue
            for i in range(len(chain) - 2, -1, -1):
                if cut[i + 1] and not cut[i]:
                    cut[i] = lends(chain[i][0], chain[i + 1][0], chain[i + 1][1])
            for i in range(1, len(chain)):
                if cut[i - 1] and not cut[i]:
                    cut[i] = not stays(chain[i - 1][0], chain[i][0], chain[i][1])
            cuts.extend(span for (span, _join), gone in zip(chain, cut) if gone)
        bare = [(start, end) for start, end in spans if not any(a < end and start < b for a, b in cuts)]
        if bare:
            # A match no whole number covers: withhold every digit run it
            # touches, to its full length, so nothing of the match is left
            # readable and the pass still removes something.
            cuts.extend(d.span() for d in _DIGIT_RUN.finditer(plain)
                        if any(d.start() < end and start < d.end() for start, end in bare))
        if not cuts:
            break
        cuts.sort()
        merged = [cuts[0]]
        for start, end in cuts[1:]:
            if start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        pieces, last = [], 0
        for start, end in merged:
            pieces.append(text[last:start])
            pieces.append(marker)
            last = end
        pieces.append(text[last:])
        text = "".join(pieces)
        changed = True
    if not changed:
        return text, 0
    text = _sweep(text, marker)
    return text, max(text.count(marker) - already, 1)


@dataclass(frozen=True)
class Correction:
    """What the app does to an answer one Control steered."""

    control: str
    kind: str
    pattern: "re.Pattern[str]"
    marker: str

    def apply(self, text: str) -> Tuple[str, int]:
        """The corrected text and how many figures were withheld."""
        return withhold_numbers(text, self.pattern, self.marker)


def _compile(pattern: str, flags: Sequence[str]) -> "re.Pattern[str]":
    """Python's view of a Control's pattern as its RE2 evaluator reads it:
    the flags the Control sets, and ASCII ``\\b``, ``\\w`` and ``\\d``."""
    value = re.ASCII
    for name in flags or []:
        value |= getattr(re, str(name).upper())
    return re.compile(pattern, value)


def parse(data: Any) -> Dict[str, Correction]:
    """The corrections of one file's content, by Control name. An entry that
    cannot be used raises ``ValueError``: a correction that silently does
    nothing would deliver what its Control steered on."""
    entries = data.get("corrections") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError("steer corrections: no 'corrections' list")
    out: Dict[str, Correction] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("steer corrections: an entry is not an object")
        control, kind = str(entry.get("control") or ""), str(entry.get("kind") or "")
        marker, pattern = str(entry.get("marker") or ""), str(entry.get("pattern") or "")
        if not control or not pattern or not marker:
            raise ValueError("steer corrections: an entry needs control, pattern and marker")
        if kind != WITHHOLD_NUMBERS:
            raise ValueError(f"steer corrections: unknown kind {kind!r} for {control}")
        if control in out:
            raise ValueError(f"steer corrections: {control} is listed twice")
        flags = entry.get("flags") or []
        if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
            raise ValueError(f"steer corrections: the flags of {control} are not a list of names")
        try:
            compiled = _compile(pattern, flags)
        except (re.error, AttributeError) as exc:
            raise ValueError(f"steer corrections: the pattern of {control} does not compile: {exc}") from exc
        if compiled.search(marker):
            raise ValueError(f"steer corrections: the marker of {control} matches its own pattern")
        out[control] = Correction(control=control, kind=kind, pattern=compiled, marker=marker)
    return out


_cache: Optional[Dict[str, Correction]] = None


def corrections() -> Dict[str, Correction]:
    """Every correction the app holds, by Control name. Read once. A file that
    is missing means no corrections; one that cannot be read is logged and
    also means none, so those Controls fall back to the model rewrite."""
    global _cache
    if _cache is None:
        try:
            _cache = parse(json.loads(DATA_FILE.read_text(encoding="utf-8")))
        except FileNotFoundError:
            _cache = {}
        except (OSError, ValueError) as exc:
            logger.error("steer corrections not loaded from %s: %s", DATA_FILE, exc)
            _cache = {}
    return _cache


def reload() -> None:
    """Forget the corrections read so far (tests)."""
    global _cache
    _cache = None


def for_controls(names: Iterable[str]) -> List[Correction]:
    """The corrections of the Controls named, in the order given."""
    held = corrections()
    seen: List[str] = []
    for name in names or []:
        if name in held and name not in seen:
            seen.append(name)
    return [held[name] for name in seen]


def with_notice(text: str, notices: Sequence[str]) -> str:
    """``text`` with each Control's message under it, one per line, once."""
    lines: List[str] = []
    for notice in notices or []:
        notice = " ".join(str(notice or "").split())
        if notice and notice not in lines:
            lines.append(notice)
    body = (text or "").rstrip()
    if not lines:
        return body
    return (body + "\n\n" if body else "") + "\n".join(lines)
