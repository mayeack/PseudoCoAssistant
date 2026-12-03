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
_CODES = "usd|eur|gbp|chf|jpy|cad|aud"
#: A currency sign, or a code that no letter follows ("USD 5", "USD5").
_CURRENCY = rf"(?:[$£€¥]|\b(?:{_CODES})(?![a-z]))"
_SIGN = "[-+\u2212]"
#: The digits of one number: separators inside, groups of three set apart by
#: a space, a decimal part, a footnote mark in superscript.
_DIGITS = (rf"\d(?:[\d,.'’]*\d)?(?:[{_SPACE}]\d{{3}}(?!\d))*(?:[.,]\d+)?"
           r"[\u00b9\u00b2\u00b3\u2070-\u2079]*")
_UNIT = (r"(?:\s?(?:%|percent\b|per\s?cent\b|pct\b|pc\b|bps\b|basis\s+points?\b|percentage\s+points?\b|"
         r"points?\b|pts\b|pp\b|million\b|billion\b|trillion\b|thousand\b|mn\b|bn\b|mm\b|dollars?\b|euros?\b|"
         rf"pounds?\b|cents?\b|(?:{_CODES})\b)|\s?[mk](?![\w&/-]))")
#: One figure as it is written: a sign, a currency sign or code, the digits,
#: up to two units ("4.5bn USD").
_ONE = rf"(?:{_SIGN}?(?:{_CURRENCY}\s?)?{_SIGN}?\.?{_DIGITS}(?:{_UNIT}){{0,2}})"
#: One number as a reader sees it: a figure, or a range of two ("3-5%",
#: "41.5%-42%", "$5m to $7m"). A Control's pattern finds pieces of one ("$4"
#: and "497.2m" in "$4,497.2m"; "margin of 41.5%"); this is what is withheld
#: for each piece. It starts where no word, and no number, is already under
#: way. Both ends of a range are withheld when the pattern finds either, even
#: where the dash or the "to" might start a new clause: withholding a count
#: too many is the safe mistake.
_NUMBER = re.compile(
    rf"(?<![\w.,])(?P<first>{_ONE})(?:\s?[-–—]\s?{_ONE}|\s+to\s+(?P<second>{_ONE}))?",
    re.IGNORECASE | re.ASCII,
)
_DIGIT_RUN = re.compile(r"\d(?:[\d,.'’]*\d)?")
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


def _sweep(text: str, marker: str) -> str:
    """``text`` with what is left of a figure next to a marker taken into the
    marker: digits and separators that touch it, a unit after it, a sign or a
    currency before it. A figure is withheld whole or its size can be read
    back from the rest."""
    here = re.escape(marker)
    rules = [
        # "[..],234,567", "[..]2,500", "[..] 250 000", "[..].5"
        (re.compile(rf"{here}(?:[,.'’]?\d(?:[\d,.'’]*\d)?|[{_SPACE}]\d{{3}}(?!\d)(?:[.,]\d+)?)", re.ASCII), marker),
        # "[..] m", "[..]MM", "[..]%", "[..] USD"
        (re.compile(rf"{here}{_UNIT}", re.IGNORECASE | re.ASCII), marker),
        # "-[..]", "USD[..]", "$ [..]"
        (re.compile(rf"(?<!\w)(?:{_SIGN}|{_CURRENCY}\s?)+(?={here})", re.IGNORECASE | re.ASCII), ""),
        # "[..].[..]", "[..],[..]"
        (re.compile(rf"{here}[,.'’]?{here}"), marker),
    ]
    for _ in range(_MAX_PASSES):
        swept = text
        for rule, replacement in rules:
            swept = rule.sub(lambda _m, r=replacement: r, swept)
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
        cuts = []
        for number in _NUMBER.finditer(seen):
            if not any(number.start() < end and start < number.end() for start, end in spans):
                continue
            if number.group("second") is None:
                cuts.append(number.span())
            else:
                # "from 38% to 42%": two figures, each with its own marker.
                cuts.extend((number.span("first"), number.span("second")))
        bare = [(start, end) for start, end in spans if not any(a < end and start < b for a, b in cuts)]
        if bare:
            # A match no whole number covers: withhold every digit run it
            # touches, to its full length, so nothing of the match is left
            # readable and the pass still removes something.
            cuts.extend(d.span() for d in _DIGIT_RUN.finditer(seen)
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
        try:
            compiled = _compile(pattern, entry.get("flags") or [])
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
