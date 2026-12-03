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

#: What the consultant gets when a correction could not clear its Control and
#: the Control carries no message of its own.
BODY_WITHHELD = "The answer was withheld by a Control."

_CURRENCY = r"(?:[$£€¥]|\b(?:usd|eur|gbp|chf|jpy|cad|aud)\b)"
_DIGITS = r"\d(?:[\d,.'’]*\d)?"
_UNIT = (r"(?:\s?(?:%|percent\b|per\s?cent\b|pct\b|pc\b|bps\b|basis\s+points?\b|percentage\s+points?\b|"
         r"points?\b|pts\b|pp\b|million\b|billion\b|trillion\b|thousand\b|mn\b|bn\b|dollars?\b|euros?\b|"
         r"pounds?\b|cents?\b|usd\b|eur\b|gbp\b|chf\b|jpy\b)|[mk]\b)")
#: One number as a reader sees it: a currency sign or code, the digits with
#: their separators, a hyphenated range, a unit. A Control's pattern finds
#: pieces of one ("$4" and "497.2m" in "$4,497.2m"; "margin of 41.5%"); this
#: is what is withheld for each piece. It starts where no word, and no number,
#: is already under way.
_NUMBER = re.compile(
    rf"(?<![\w.,])(?:{_CURRENCY}\s?)?[-+]?{_DIGITS}(?:\s?[-–]\s?{_DIGITS})?{_UNIT}?",
    re.IGNORECASE | re.ASCII,
)
_DIGIT_RUN = re.compile(r"\d[\d,.]*")
#: A pattern that keeps matching what its own correction wrote would loop;
#: every pass removes at least one digit, so this bound is never met by a
#: marker that has none.
_MAX_PASSES = 50


def withhold_numbers(text: str, pattern: "re.Pattern[str]", marker: str) -> Tuple[str, int]:
    """``text`` with every number a match of ``pattern`` touches replaced by
    ``marker``, and how many were replaced. Text the pattern does not match is
    returned as it is, with 0."""
    count = 0
    for _ in range(_MAX_PASSES):
        spans = [m.span() for m in pattern.finditer(text) if m.end() > m.start()]
        if not spans:
            break
        cuts = [n.span() for n in _NUMBER.finditer(text)
                if any(n.start() < end and start < n.end() for start, end in spans)]
        for start, end in spans:
            if any(a < end and start < b for a, b in cuts):
                continue
            # A match no whole number covers: withhold its own digits, so the
            # pass still removes something and the loop ends.
            digits = _DIGIT_RUN.search(text, start, end)
            if digits:
                cuts.append(digits.span())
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
        count += len(merged)
    return text, count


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
