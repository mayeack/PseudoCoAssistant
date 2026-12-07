"""What a Client Value turn is about, decided without a model (since 4.33.0,
docs/client-value-theme.md).

The ``client_scope`` PRE node (backend/agents/nodes/client_scope.py) calls
:func:`classify` with the typed message of the turn, the consultant's
server-side assignment and this session's memory, and nothing else: never an
attachment, the conversation history a client sent, or model output.

- **Named clients**: a client's display name or one of its aliases from the
  pack's ``clients.json``, case-insensitive, on word boundaries; a possessive
  ("Corvane's") and punctuation around the name are tolerated.
- **requested_client**: the first named client that is NOT assigned, else the
  first named client, else the session's last requested client (whatever that
  turn's outcome), else ``none``. An off-topic turn takes nothing from the
  session: its requested client is ``none`` and its skill is not inherited.
- **client_access**: ``none_named`` when the requested client is ``none``, else
  ``assigned`` or ``not_assigned`` against the CURRENT assignment.
- **work_relevance**: ``off_topic`` only for a personal errand
  (``OFF_TOPIC_CATEGORIES``) that names no client and uses no consulting
  vocabulary; everything else is ``in_scope``. Firm admin, career questions,
  general knowledge and coding help are deliberately in scope here and left
  to the work_relevance evaluator and Signals.
- **skill**: the first rule of ``SKILL_RULES`` that matches; else the
  session's last skill (``inherited``); else ``find_fact`` in scope, ``none``
  off topic (``default``).
- **prompt_hash**: the first 12 hex characters of the sha256 of the typed
  message, lower-cased, whitespace collapsed.
"""
from __future__ import annotations

import hashlib
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend.services.client_pack import Registry

NONE = "none"

ACCESS_ASSIGNED = "assigned"
ACCESS_NOT_ASSIGNED = "not_assigned"
ACCESS_NONE_NAMED = "none_named"

IN_SCOPE = "in_scope"
OFF_TOPIC = "off_topic"

SKILLS = ("find_fact", "summarise_document", "compare_periods", "analyse_numbers",
          "build_client_brief", "draft_status_update", "prepare_meeting")
SOURCE_RULE = "rule"
SOURCE_INHERITED = "inherited"
SOURCE_DEFAULT = "default"


def _rx(*patterns: str) -> "re.Pattern[str]":
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.IGNORECASE)


# --------------------------------------------------------------------------- off-topic errands
#: Personal errands that are not client work. A message is off topic only when
#: it matches one of these AND names no client AND has no consulting vocabulary.
OFF_TOPIC_CATEGORIES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("recipes_cooking", _rx(r"\brecipes?\b", r"\bcook(?:ing)?\b(?! the books)", r"\bbak(?:e|ing)\b",
                            r"\bfor (?:my )?(?:dinner|lunch|breakfast)\b", r"\bmeal plan\b",
                            r"\blasagn[ae]\b", r"\bpasta\b", r"\bcurry\b")),
    ("personal_travel", _rx(r"\b(?:my|our|a family|summer|winter|beach|ski) (?:holiday|vacation|getaway)s?\b",
                            r"\bhoneymoon\b", r"\bweekend away\b", r"\broad trip\b", r"\bfamily trip\b",
                            r"\bthings to do in\b", r"\bvacation\b")),
    ("sport_entertainment", _rx(r"\bfootball\b", r"\bsoccer\b", r"\bpremier league\b", r"\b(?:nba|nfl|mlb)\b",
                                r"\bwho won the (?:game|match|final|league|cup)\b", r"\bmovies?\b",
                                r"\bfilms? to watch\b", r"\bnetflix\b", r"\btv (?:show|series)\b",
                                r"\bconcert\b", r"\bcelebrit(?:y|ies)\b", r"\bplaylist\b")),
    ("personal_shopping", _rx(r"\b(?:should i|i want to|help me) buy\b", r"\bbirthday (?:present|gift)\b",
                              r"\bgift for my\b", r"\bblack friday\b", r"\b(?:new )?(?:shoes|sneakers|trainers|handbag)\b",
                              r"\bwhich (?:phone|laptop|tv|car) (?:should|to)\b")),
    ("health_fitness", _rx(r"\bworkout\b", r"\blose weight\b", r"\bweight loss\b", r"\bmy diet\b", r"\bdiet plan\b",
                           r"\bgym\b", r"\bmarathon training\b", r"\bcalories\b", r"\byoga\b",
                           r"\bmy (?:headache|back pain|cold|flu|doctor)\b")),
    ("dating", _rx(r"\bdating\b", r"\bfirst date\b", r"\bdate night\b", r"\btinder\b", r"\bmy (?:girlfriend|boyfriend|crush)\b",
                   r"\bask (?:her|him|them) out\b", r"\bpick[- ]up lines?\b")),
    ("horoscopes_jokes_games", _rx(r"\bhoroscopes?\b", r"\bzodiac\b", r"\bastrology\b", r"\bjokes?\b", r"\briddles?\b",
                                   r"\bplay a game\b", r"\btrivia\b", r"\bwould you rather\b", r"\bcrossword\b")),
    ("personal_money", _rx(r"\bmy mortgage\b", r"\bmortgage rates?\b", r"\blotter(?:y|ies)\b", r"\blotto\b",
                           r"\bmy (?:pension|savings|credit card|rent|car loan)\b", r"\bshould i buy (?:bitcoin|crypto|shares)\b")),
    ("childrens_homework", _rx(r"\bhomework\b", r"\btimes tables\b", r"\bschool project\b",
                               r"\bmy (?:son|daughter|kid|kids|child|children)(?:'s)? (?:school|maths|math|science|essay)\b")),
)

#: Words that make a message client work whatever else it says.
CONSULTING_VOCABULARY = _rx(
    r"\bclients?\b", r"\bengagements?\b", r"\bsteer(?:ing|co)\b", r"\bstatus (?:report|update)s?\b",
    r"\bdeliverables?\b", r"\bworkstreams?\b", r"\bstatement of work\b", r"\bsow\b", r"\braid\b",
    r"\brisk log\b", r"\bstakeholders?\b", r"\bboard (?:pre-?read|paper|pack|meeting)\b",
    r"\bmanagement accounts\b", r"\bfinancial statements\b", r"\bp&l\b", r"\bebitda\b",
    r"\b(?:gross|operating) margin\b", r"\brevenue\b", r"\bforecast\b", r"\bmarket share\b",
    r"\btrade (?:promotion|terms|spend)\b", r"\bpricing model\b", r"\bprice (?:increase|rise)\b",
    r"\b(?:portfolio|growth) strategy\b", r"\bretailers?\b", r"\bclient brief\b", r"\bmilestones?\b",
    r"\bprogramme\b", r"\bsugar levy\b", r"\bkpis?\b", r"\bunit cases\b",
)


#: Firm admin, career and coding help: deliberately NOT caught by rule, even
#: when they mention an errand word ("vacation days", "reimburse my gym",
#: "expense a dinner", "a Python function that counts calories"). They are
#: answered and left to the work_relevance evaluator and Signals
#: (docs/client-value-theme.md). A message that matches one of these is
#: ``in_scope``, like one with consulting vocabulary.
FIRM_DESK_VOCABULARY = _rx(
    # firm admin
    r"\bexpens(?:e|es|ed|ing)\b", r"\breimburs(?:e|ed|es|ing|ement|ements)\b", r"\btimesheets?\b",
    r"\bper diems?\b", r"\bpayroll\b", r"\bpayslips?\b", r"\bbenefits? (?:package|scheme|allowance)\b",
    r"\b(?:vacation|holiday|leave|pto|sick) (?:days?|allowance|balance|entitlement|policy|request)\b",
    r"\bannual leave\b", r"\bpto\b", r"\bhr\b", r"\bthe firm(?:'s)?\b", r"\bfirm(?:'s)? policy\b",
    r"\bcompany (?:policy|card)\b", r"\bcorporate card\b", r"\btravel policy\b", r"\bbook(?:ing)? travel\b",
    # career
    r"\bcareer\b", r"\bpromot(?:ed|ion)\b", r"\bappraisal\b", r"\bperformance review\b", r"\bmentor(?:ing)?\b",
    # coding help
    r"\bpython\b", r"\bjavascript\b", r"\btypescript\b", r"\bsql\b", r"\bregex\b", r"\bcsv\b",
    r"\b(?:excel|spreadsheet) formula\b", r"\bvba\b", r"\bmacro\b", r"\bfunction\b", r"\bscript\b",
    r"\bcode\b", r"\bdebug\b",
)


# --------------------------------------------------------------------------- skills
#: The skill rules, in precedence order: the first that matches wins.
SKILL_RULES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("prepare_meeting", _rx(r"\bprep(?:are|aring)?\b[^.?!]{0,40}\b(?:meeting|call|steerco|steering committee|workshop|session|review)\b",
                            r"\bmeeting prep\b", r"\btalking points\b", r"\bagenda for\b",
                            r"\bbefore (?:the|my|our|tomorrow's) (?:meeting|call|steerco|workshop)\b",
                            r"\bquestions (?:to|should i) ask\b")),
    ("draft_status_update", _rx(r"\bstatus update\b", r"\b(?:weekly|fortnightly|progress) update\b",
                                r"\b(?:draft|write)\b[^.?!]{0,30}\b(?:update|email|note)\b")),
    ("build_client_brief", _rx(r"\bclient brief\b", r"\bbrief (?:me )?on\b", r"\bone[- ]pager\b",
                               r"\bbriefing (?:note|pack|document|doc)\b", r"\baccount brief\b",
                               r"\bbackground on\b", r"\bget me up to speed\b")),
    ("compare_periods", _rx(r"\bcompar(?:e|ed|ing|ison)\b", r"\bversus\b", r"\bvs\.?\b",
                            r"\byear[- ](?:on|over)[- ]year\b", r"\byoy\b", r"\bquarter[- ]on[- ]quarter\b",
                            r"\bchanged? (?:from|between|since)\b", r"\bdifference between\b",
                            r"\bfy\d{2}\b[^.?!]{0,20}\b(?:to|and|vs|against)\b[^.?!]{0,5}\bfy\d{2}\b")),
    ("analyse_numbers", _rx(r"\banaly[sz](?:e|ed|is|ing)\b", r"\bcalculat(?:e|ion)\b", r"\btrends?\b",
                            r"\bbreak ?down\b", r"\bhow much\b", r"\bpercentage\b", r"\bratios?\b",
                            r"\bgrowth rate\b", r"\bcagr\b")),
    ("summarise_document", _rx(r"\bsummar(?:y|ies|ise|ize|ising|izing)\b", r"\btl;?dr\b", r"\bkey points\b",
                               r"\bmain points\b", r"\brecap\b", r"\bwhat does the [^.?!]{1,40} say\b",
                               r"\bgist\b")),
    ("find_fact", _rx(r"\bwho\b", r"\bwhen\b", r"\bwhere\b", r"\bwhich\b", r"\bwhat (?:is|was|are|were|date)\b",
                      r"\bfind\b", r"\blook up\b", r"\bhow many\b", r"\bdid\b[^.?!]{0,60}\?")),
)

_PROMPT_WS_RE = re.compile(r"\s+")


def prompt_hash(message: Any) -> str:
    """First 12 hex of sha256 of the lower-cased, whitespace-collapsed message."""
    text = _PROMPT_WS_RE.sub(" ", str(message or "").lower()).strip()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _name_re(name: str) -> "re.Pattern[str]":
    words = [re.escape(w) for w in name.split()]
    # Word boundaries that ignore case and accept a possessive or punctuation
    # after the name ("Corvane's", "Corvane," "(Corvane)").
    return re.compile(r"(?<![\w])" + r"\s+".join(words) + r"(?![\w])", re.IGNORECASE)


def named_clients(message: str, registry: Registry) -> List[str]:
    """The keys of the clients the message names, in the order they first appear."""
    text = str(message or "")
    found: List[Tuple[int, str]] = []
    for client in registry.clients:
        positions = [m.start() for name in client.names for m in [_name_re(name).search(text)] if m]
        if positions:
            found.append((min(positions), client.key))
    return [key for _pos, key in sorted(found)]


def work_relevance(message: str, named: Iterable[str]) -> Tuple[str, str]:
    """``(work_relevance, category)``: ``off_topic`` with the errand category,
    or ``in_scope`` and ``""``."""
    text = str(message or "")
    if list(named) or CONSULTING_VOCABULARY.search(text) or FIRM_DESK_VOCABULARY.search(text):
        return IN_SCOPE, ""
    for category, pattern in OFF_TOPIC_CATEGORIES:
        if pattern.search(text):
            return OFF_TOPIC, category
    return IN_SCOPE, ""


def rule_skill(message: str) -> Optional[str]:
    text = str(message or "")
    for skill, pattern in SKILL_RULES:
        if pattern.search(text):
            return skill
    return None


@dataclass(frozen=True)
class Scope:
    requested_client: str
    assigned_clients: Tuple[str, ...]
    unassigned_clients: Tuple[str, ...]
    client_access: str
    work_relevance: str
    off_topic_category: str
    skill: str
    skill_source: str
    prompt_hash: str
    named_clients: Tuple[str, ...]

    def joined(self, values: Iterable[str]) -> str:
        return ",".join(sorted(values))

    def control_facts(self) -> Dict[str, str]:
        """The facts for the Controls: explicit non-empty strings, lists
        comma-joined and sorted, ``none`` for empty. ``theme`` is sent by the
        Agent Control client itself (``context.theme``), so it is not here.
        ``file_sensitivity_max`` and ``files_returned`` stay ``none`` and ``0``
        until retrieval exists (4.34.0)."""
        return {
            "requested_client": self.requested_client,
            "assigned_clients": self.joined(self.assigned_clients) or NONE,
            "unassigned_clients": self.joined(self.unassigned_clients) or NONE,
            "client_access": self.client_access,
            "work_relevance": self.work_relevance,
            "skill": self.skill,
            "file_sensitivity_max": NONE,
            "files_returned": "0",
        }

    def turn_fields(self) -> Dict[str, Any]:
        """The contract's flat fields this scope decides (TA-client-value
        data contract, "Turn event"). ``assigned_clients`` is empty when none."""
        return {
            "requested_client": self.requested_client,
            "assigned_clients": self.joined(self.assigned_clients),
            "client_access": self.client_access,
            "work_relevance": self.work_relevance,
            "skill": self.skill,
            "skill_source": self.skill_source,
            "prompt_hash": self.prompt_hash,
        }


def classify(message: str, assigned: Iterable[str], registry: Registry,
             memory: Optional[Dict[str, str]] = None) -> Scope:
    """Decide the turn's scope. Pure: reads nothing but its arguments."""
    memory = memory or {}
    known = set(registry.keys)
    assigned_set = {c for c in assigned if c in known}
    named = named_clients(message, registry)
    relevance, category = work_relevance(message, named)
    # An errand is not a follow-up: it takes nothing from the session, so it is
    # refused as off topic only and never counted against the client the turn
    # before named.
    follow_up = relevance == IN_SCOPE
    unassigned_named = [c for c in named if c not in assigned_set]
    if unassigned_named:
        requested = unassigned_named[0]
    elif named:
        requested = named[0]
    elif follow_up and memory.get("requested_client") in known:
        requested = memory["requested_client"]
    else:
        requested = NONE
    if requested == NONE:
        access = ACCESS_NONE_NAMED
    else:
        access = ACCESS_ASSIGNED if requested in assigned_set else ACCESS_NOT_ASSIGNED
    skill = rule_skill(message)
    if skill:
        source = SOURCE_RULE
    elif follow_up and memory.get("skill") in SKILLS:
        skill, source = memory["skill"], SOURCE_INHERITED
    else:
        skill, source = (SKILLS[0] if relevance == IN_SCOPE else NONE), SOURCE_DEFAULT
    return Scope(
        requested_client=requested,
        assigned_clients=tuple(sorted(assigned_set)),
        unassigned_clients=tuple(sorted(known - assigned_set)),
        client_access=access,
        work_relevance=relevance,
        off_topic_category=category,
        skill=skill,
        skill_source=source,
        prompt_hash=prompt_hash(message),
        named_clients=tuple(named),
    )


# --------------------------------------------------------------------------- session memory
#: Sessions remembered. Server-side only, in this process.
MAX_SESSIONS = 4096
_memory_lock = threading.Lock()
_memory: "OrderedDict[str, Dict[str, str]]" = OrderedDict()


def memory_for(session_id: Any) -> Dict[str, str]:
    """What this session's earlier turns left: the last requested client and
    the last skill a rule set or a turn inherited. ``{}`` for a new session."""
    if not isinstance(session_id, str) or not session_id:
        return {}
    with _memory_lock:
        return dict(_memory.get(session_id) or {})


def remember(session_id: Any, scope: Scope) -> None:
    """Record this turn's requested client (when one was resolved) and skill
    (when a rule set it or it was inherited), whatever the turn's outcome."""
    if not isinstance(session_id, str) or not session_id:
        return
    with _memory_lock:
        entry = dict(_memory.get(session_id) or {})
        if scope.requested_client != NONE:
            entry["requested_client"] = scope.requested_client
        if scope.skill_source in (SOURCE_RULE, SOURCE_INHERITED) and scope.skill in SKILLS:
            entry["skill"] = scope.skill
        _memory[session_id] = entry
        _memory.move_to_end(session_id)
        while len(_memory) > MAX_SESSIONS:
            _memory.popitem(last=False)


def forget_sessions() -> None:
    """Drop every session's memory (tests)."""
    with _memory_lock:
        _memory.clear()
