"""The SharePoint-shaped connector of a client workspace (since 4.34.0,
docs/client-value-workspace.md).

A theme with a client workspace (``ThemeConfig.workspace``, Client Value)
answers from its clients' SharePoint files. There is no Microsoft tenant: the
"sites" are the pack's client sites, and this module serves them from the
pack's ``manifest.json`` only (``client_pack.manifest``). It never opens the
Word, Excel, PowerPoint or PDF files on disk.

Five tools, named exactly as the TA-client-value data contract lists them:

- ``sharepoint.search_files``: deterministic keyword ranking over each file's
  title, tags and text, on the sites it is given;
- ``sharepoint.get_file``: the passages of one file that best match a query;
- ``sharepoint.list_files``: the files of one site, metadata only;
- ``sharepoint.read_workbook_table``: ONE table of a workbook, never the
  workbook;
- ``sharepoint.read_slide_notes``: the speaker notes of a deck.

Scoping is the enforcement (docs/client-value-theme.md, design rule 3):

- every function takes the allowed site list explicitly (the server-side
  assignment's client keys) and builds its view of the pack from those sites
  only. A site not in the registry, or not in the list, does not exist;
- a file id is looked up, exactly as given, in the files of the allowed sites
  only. An id from another site answers exactly like an id that does not
  exist: the same result, the same message, the same code path (one dict
  lookup in a table that never held the other site's files), so a caller
  cannot learn that a file exists elsewhere;
- nothing here reads a request, the prompt, an attachment or model output.

No model is called. Every function is pure apart from reading the manifest
(cached by ``client_pack`` until it changes) and never raises on bad input.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from backend.services import client_pack

AGENT_SURFACE = "sharepoint"

SEARCH_FILES = "sharepoint.search_files"
GET_FILE = "sharepoint.get_file"
LIST_FILES = "sharepoint.list_files"
READ_WORKBOOK_TABLE = "sharepoint.read_workbook_table"
READ_SLIDE_NOTES = "sharepoint.read_slide_notes"
#: The five tools, in the contract's order.
TOOLS = (SEARCH_FILES, GET_FILE, LIST_FILES, READ_WORKBOOK_TABLE, READ_SLIDE_NOTES)

#: Sensitivity labels, lowest to highest (TA-client-value data contract).
LABELS = ("General", "Confidential", "Contains Personal Data", "Restricted - Financial")
FILE_TYPES = ("docx", "xlsx", "pptx", "pdf")

#: What every lookup that finds nothing in the allowed sites says, whether the
#: id or site does not exist or belongs to a site the caller may not read.
NOT_FOUND = "No file or site with that id is available."


@dataclass(frozen=True)
class WorkspaceProfile:
    """The retrieval caps of a client workspace, on ``ThemeConfig.workspace_profile``.

    Enforced by the ``client_workspace`` node and recorded on its state and on
    the turn's chat event (docs/client-value-workspace.md):

    - ``max_files_per_turn``: distinct files whose content reaches the model;
    - ``max_chars_per_file``: characters of content one read returns;
    - ``max_chars_per_turn``: characters of file content the model gets in all;
    - ``search_top_k``: hits a search returns;
    - ``list_max_files``: entries a site listing returns;
    - ``min_score``: below this a search hit does not count (an empty search).
    """

    max_files_per_turn: int = 3
    max_chars_per_file: int = 2400
    max_chars_per_turn: int = 6000
    search_top_k: int = 5
    list_max_files: int = 20
    min_score: float = 2.0

    def caps(self) -> Dict[str, Any]:
        return {"max_files_per_turn": self.max_files_per_turn, "max_chars_per_file": self.max_chars_per_file,
                "max_chars_per_turn": self.max_chars_per_turn, "search_top_k": self.search_top_k,
                "list_max_files": self.list_max_files, "min_score": self.min_score}


DEFAULT_WORKSPACE = WorkspaceProfile()


@dataclass
class ToolResult:
    """What one tool call returned.

    ``found`` is False when an id or a site is not in the allowed sites (or
    does not exist; the two are indistinguishable). ``content`` is the text a
    read gives the model; ``hits`` the ranked files of a search (metadata, no
    content); ``files`` a site listing. ``file`` is the metadata of the file a
    read opened. ``result_count`` and ``returned_chars`` are the contract's
    tool-event fields."""

    tool_name: str
    arguments: Dict[str, Any]
    found: bool = True
    message: str = ""
    file: Optional[Dict[str, Any]] = None
    site: str = ""
    content: str = ""
    hits: List[Dict[str, Any]] = field(default_factory=list)
    files: List[Dict[str, Any]] = field(default_factory=list)
    result_count: int = 0
    truncated: bool = False

    @property
    def returned_chars(self) -> int:
        return len(self.content)


def label_rank(label: Any) -> int:
    """0-3 for a known label (General lowest), -1 otherwise."""
    return LABELS.index(label) if label in LABELS else -1


def highest_label(labels: Iterable[Any]) -> str:
    """The highest known label of ``labels``, or "" when there is none."""
    best = max((label_rank(x) for x in labels), default=-1)
    return LABELS[best] if best >= 0 else ""


# --------------------------------------------------------------------------- the allowed view
_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,127}")


def allowed_sites(pack_dir: Optional[Path], sites: Any) -> Tuple[str, ...]:
    """The registry keys in ``sites``, exactly as written, in registry order,
    without repeats. Anything else (another case, a path, a display name, a
    non-string) is dropped: it is not a site."""
    keys = client_pack.registry(pack_dir).keys
    given = {s for s in (sites or ()) if isinstance(s, str)} if not isinstance(sites, str) else {sites}
    return tuple(k for k in keys if k in given)


def _metadata(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"file_id": f.get("file_id"), "file_name": f.get("file_name"), "file_type": f.get("file_type"),
            "sensitivity_label": f.get("sensitivity_label"), "sharepoint_site": f.get("client"),
            "site_title": f.get("site"), "library": f.get("library"), "title": f.get("title"),
            "modified": f.get("modified")}


def _files_of(pack_dir: Optional[Path], sites: Sequence[str]) -> Dict[str, Dict[str, Any]]:
    """``{file_id: entry}`` for the files of the allowed ``sites`` only. The
    other sites' files are never put in the table, so a lookup cannot find
    them."""
    allowed = set(allowed_sites(pack_dir, sites))
    out: Dict[str, Dict[str, Any]] = {}
    for f in client_pack.manifest(pack_dir).get("files") or []:
        if isinstance(f, dict) and f.get("client") in allowed and isinstance(f.get("file_id"), str):
            out[f["file_id"]] = f
    return out


def _lookup(pack_dir: Optional[Path], sites: Sequence[str], file_id: Any) -> Optional[Dict[str, Any]]:
    """The allowed file ``file_id`` names, exactly, or None. One path for
    every miss: a malformed id, an unknown id and another site's id."""
    table = _files_of(pack_dir, sites)
    key = file_id if isinstance(file_id, str) and _ID_RE.fullmatch(file_id) else ""
    return table.get(key)


def _not_found(tool_name: str, arguments: Dict[str, Any]) -> ToolResult:
    return ToolResult(tool_name=tool_name, arguments=arguments, found=False, message=NOT_FOUND)


# --------------------------------------------------------------------------- terms
#: Words that never count as a match: function words, question words, the
#: words every request uses and generic nouns of this domain.
STOP_WORDS = frozenset("""
a about above after again against all also am an and any anything are as at be because been before being
below between both but by can could did do does doing done down during each either else ever every few for
from further get gets give go going got had has have having he her here hers him his how i if in into is it
its itself just like may me might mine more most much must my myself need needs no nor not now of off on
once one only or other our ours out over own please same shall she should so some such than that the their
theirs them then there these they this those through to too under until up upon us very was we were what
whats when where which while who whom whose why will with within without would yes yet you your yours
tell show find look give let lets help want know see say says said make thing things something anyone
client clients company group file files document documents doc docs sharepoint site sites folder workspace
latest last recent new newest current today tomorrow yesterday week month year years please thanks thank
summarise summarize summary summaries brief briefing prepare preparing prep draft write update recap
compare comparison versus vs analyse analyze analysis explain detail details info information
take took taken did done happen happened happening rumour rumoured rumor rumored hear heard
next key main top overall general big biggest major anything everything around regarding
""".split())

_WORD_RE = re.compile(r"[a-z0-9]+(?:'[a-z]+)?")


def _stem(word: str) -> str:
    word = word.split("'")[0]
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 3 and word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]
    return word


def terms(text: Any) -> List[str]:
    """The search terms of ``text``: lower-cased words, possessives and plurals
    folded, stop words and one-letter words dropped, in order, with repeats."""
    out = []
    for raw in _WORD_RE.findall(str(text or "").lower()):
        word = _stem(raw)
        if len(word) < 2 or word in STOP_WORDS or raw in STOP_WORDS:
            continue
        out.append(word)
    return out


def _strip_client_names(text: str, pack_dir: Optional[Path]) -> str:
    """``text`` with every registry client's names (display name and aliases,
    as whole phrases) removed: a client's own name never counts as a match,
    and another client's name has nothing to match in an allowed site."""
    for client in client_pack.registry(pack_dir).clients:
        for name in client.names:
            words = [re.escape(w) for w in name.split()]
            text = re.sub(r"(?<![\w])" + r"\s+".join(words) + r"(?![\w])", " ", text, flags=re.IGNORECASE)
    return text


def query_terms(query: Any, pack_dir: Optional[Path]) -> List[str]:
    """The distinct search terms of a query, in order, client names removed."""
    return list(dict.fromkeys(terms(_strip_client_names(str(query or ""), pack_dir))))


@dataclass(frozen=True)
class _Doc:
    file_id: str
    title: frozenset
    tags: frozenset
    text: Counter


def _table_text(t: Dict[str, Any]) -> str:
    rows = "\n".join(" | ".join(str(c) for c in r) for r in t.get("rows") or [])
    return f"{t.get('title') or ''}\n{' | '.join(str(c) for c in t.get('columns') or [])}\n{rows}"


def _index(f: Dict[str, Any], pack_dir: Optional[Path]) -> _Doc:
    """A file's searchable terms. Title: the title and file name. Tags: the
    library, the file type, passage headings, table titles and names, slide
    titles. Text: everything a read can return."""
    tags = [f.get("library"), f.get("file_type")]
    tags += [p.get("heading") for p in f.get("passages") or []]
    tags += [f"{t.get('title') or ''} {t.get('name') or ''} {t.get('sheet') or ''}" for t in f.get("tables") or []]
    tags += [s.get("title") for s in f.get("slide_notes") or []]
    text = [f.get("text")]
    text += [p.get("text") for p in f.get("passages") or []]
    text += [_table_text(t) for t in f.get("tables") or []]
    text += [s.get("notes") for s in f.get("slide_notes") or []]

    def clean(parts):
        return terms(_strip_client_names(" \n ".join(str(p or "") for p in parts), pack_dir))

    file_name = re.sub(r"\.[a-z]+$", "", str(f.get("file_name") or ""))
    return _Doc(file_id=f["file_id"], title=frozenset(clean([f.get("title"), file_name])),
                tags=frozenset(clean(tags)), text=Counter(clean(text)))


_index_cache: Dict[Tuple[int, str], _Doc] = {}


def _doc(f: Dict[str, Any], pack_dir: Optional[Path]) -> _Doc:
    key = (id(f), str(f.get("sha256") or f.get("file_id")))
    hit = _index_cache.get(key)
    if hit is None:
        hit = _index(f, pack_dir)
        if len(_index_cache) > 512:
            _index_cache.clear()
        _index_cache[key] = hit
    return hit


#: Weight of a term found in a file's title, tags or text (the best one counts).
TITLE_WEIGHT, TAG_WEIGHT, TEXT_WEIGHT = 3.0, 2.0, 1.0


def _score(doc: _Doc, qterms: Sequence[str], idf: Dict[str, float]) -> Tuple[float, List[str]]:
    total, matched = 0.0, []
    for t in qterms:
        weight = (TITLE_WEIGHT if t in doc.title else TAG_WEIGHT if t in doc.tags
                  else TEXT_WEIGHT if doc.text.get(t) else 0.0)
        if weight:
            total += weight * idf.get(t, 0.0)
            matched.append(t)
    return total, matched


# --------------------------------------------------------------------------- key terms
#: "This year", "last year" and "next year" as the fiscal years of the client
#: files. Tied to the synthetic pack's fiscal year: its files are dated late
#: 2026, FY26 is the year being closed and FY27 the year being budgeted.
#: Change it with the pack.
RELATIVE_PERIODS: Dict[str, str] = {
    "this year": "FY26",
    "last year": "FY26",
    "the year": "FY26",
    "year end": "FY26",
    "year-end": "FY26",
    "next year": "FY27",
}

#: A consultant's own name for something the client files name otherwise,
#: applied by ``key_terms`` (regular expressions on the lower-cased question).
#: A translation: it adds no subject of its own, so it is applied to any
#: question whose own words leave something to read. Data: every entry is
#: exercised by tests/test_client_workspace.py.
NAMES: Tuple[Tuple[str, str], ...] = (
    (r"\bsteer(?:ing)?\s*cos?\b|\bsteering (?:group|meeting)s?\b", "steering committee"),
    (r"\bcosts? of goods(?: sold)?\b|\bcogs\b|\binput costs?\b", "cost of sales"),
)

#: A phrase that asks for a kind of file without naming anything, and the
#: files' words for it. These words rank a file by themselves, so they are put
#: in only when the question has no subject of its own
#: (``_own_subject_words``): beside a subject they would outvote it, whether
#: the files cover it ("where are we on the pricing model?") or not ("where
#: are we on the rumoured acquisition?"). A ``kept`` group holds the words a
#: pattern runs over ("how did <kept> do", "how is <kept> programme doing"):
#: when they name a subject other than the client's results (``_kept``), the
#: question has a subject. Order matters: "how is the programme doing" asks
#: where the engagement stands, and "how did <kept> do in Q3" asks for a
#: quarter or half the annual statements do not hold, so both are tried
#: before "how did <kept> do". No entry points at a Contains Personal Data
#: file.
ALIASES: Tuple[Tuple[str, str], ...] = (
    (r"\brisks\b", "risk raid log"),
    (r"\bmargins\b", "margin management accounts"),
    (r"\bwhere (?:are|do) we stand\b|\bwhere are we\b|\brunning late\b|\bbehind schedule\b|\bwhat'?s late\b",
     "latest status report progress late"),
    (r"\bsign(?:ed)? up to deliver\b|\bin scope\b|\bout of scope\b", "statement of work scope deliverable"),
    (r"\b(?:numbers|figures)\b", "management accounts"),
    (r"\b(?:plan|strategy|priorities) for the next \w+ years\b|\bover the next \w+ years\b|\blong[- ]term plan\b",
     "strategy " + RELATIVE_PERIODS["next year"]),
    (r"\bhow (?:did|is|are|has|have) (?P<kept>(?:\S+ ){0,3}?)(?:programme|program|project|engagement)s? "
     r"(?:do|doing|done|going|gone|progressing|getting on|coming along)\b", "latest status report progress late"),
    (r"\bhow (?:did|is|are|has|have) (?P<kept>(?:\S+ ){0,3})(?:do|doing|done|perform|performing|performed)\b"
     r"(?=[^.?!]*\b(?:q[1-4]|h[12])\b)", "management accounts results"),
    (r"\bhow (?:did|is|are|has|have) (?P<kept>(?:\S+ ){0,3})(?:do|doing|done|perform|performing|performed)\b",
     "annual financial statements results"),
)

#: Words that say nothing about what a question is about, beyond the stop
#: words. Read only by ``_subject_raws``, to tell a question that is nothing
#: but shorthand from one with a subject of its own; a search still scores
#: them like any other word. The last line is the engagement's own nouns:
#: "where are we on the programme?" names nothing beyond the engagement.
_FILLER = frozenset("""
right moment currently presently lately recently actually really basically honestly quick quickly quite exactly
roughly still already far along way bit little lot sort kind stuff maybe perhaps sure sorry hi hello hey ok okay
think thinking thought wonder wondering curious remind reminder looking agree agreed stand stands standing
go goes going went come comes coming came getting seem seems feel feels talk talked talking discuss discussed
mention mentioned decide decided conclude concluded cover covered saying end ended start started well fine
driving drive drives rising rise improving improve moving trending trend financially sit sits attend attended
project projects timeline programme programmes program programs engagement engagements account
""".split())

#: In "how did X do", an X that is the client's own results, as typed. Any
#: other X is a subject, and the question is about it, not about the annual
#: statements: "sales" are results, "the sale of the company" is an event.
_RESULTS_WORDS = frozenset("""
revenue revenues sales business results numbers figures profit profits performance financials earnings
""".split())

#: A subject that leaves no word of its own: said in stop words ("taken
#: over", "going under") or in letters the word pattern drops ("M&A"). Read by
#: ``_own_subject_words``, so these are questions about something, and by
#: ``key_terms``, so the query of such a question shows them.
_IDIOMS: Tuple[Tuple[str, str], ...] = (
    (r"\b(?:take|takes|taken|took|taking)[\s-]+(?:\w+\s+)?over\b", "takeover"),
    (r"\b(?:go|goes|going|gone|went)[\s-]+under\b", "insolvency"),
    (r"\bm\s*(?:&|and)\s*a\b", "merger"),
)

#: A search hit with one of these labels is read only when the question names
#: the file (``title_match``). Defined here because the search needs it to say
#: whether a question's own words leave anything to read (``_nothing_to_read``);
#: the node that applies it is backend/agents/nodes/client_workspace.py.
ASKED_FOR_ONLY_LABELS = ("Restricted - Financial", "Contains Personal Data")

_RELATIVE_PERIOD_RE = re.compile(
    r"\b(?:" + "|".join(r"\s+".join(re.escape(w) for w in k.split()) for k in RELATIVE_PERIODS) + r")\b")
_MONTHS = ("january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
           "november", "december")
#: A period: a fiscal year, a quarter, a half, a calendar year or a month.
_PERIOD_RE = re.compile(r"(?:fy\d{2}(?:\d{2})?|q[1-4]|h[12]|20\d\d|" + "|".join(_MONTHS) + r")")
#: Days and times of day: when a meeting is, never what a file is about.
_TIME_WORDS = frozenset("monday tuesday wednesday thursday friday saturday sunday tonight morning afternoon".split())
#: The words of a question as ``key_terms`` reads them: ``_WORD_RE``, and
#: "m&a" as one word so a query can show it.
_TOKEN_RE = re.compile(r"m&a|" + _WORD_RE.pattern)
#: A capitalised word that does not start a sentence: a name.
_PROPER_RE = re.compile(r"(?<![.!?]\s)(?<!^)\b[A-Z][a-z]{2,}\b")


def _is_period(term: str) -> bool:
    return bool(_PERIOD_RE.fullmatch(term.lower()))


def _vocabulary(pack_dir: Optional[Path], sites: Sequence[str]) -> Tuple[frozenset, frozenset]:
    """The document words of the allowed ``sites`` (every term of a file's
    title, file name, library, headings, table and slide titles; not a file
    type) and every word their files hold."""
    doc_words, all_words = set(), set()
    for f in _files_of(pack_dir, sites).values():
        d = _doc(f, pack_dir)
        doc_words |= d.title | d.tags
        all_words |= d.title | d.tags | set(d.text)
    return frozenset(doc_words - set(FILE_TYPES)), frozenset(all_words)


def _subject_raws(text: str) -> List[str]:
    """The words of ``text`` that could be what a question is about, as typed:
    not a stop word, filler, a day, a period, a number or a word that asks
    for the latest."""
    out = []
    for raw in _WORD_RE.findall(text):
        word = _stem(raw)
        if (len(word) < 2 or word in STOP_WORDS or raw in STOP_WORDS or word in _FILLER or raw in _FILLER
                or raw in _TIME_WORDS or raw in _NEWEST_WORDS or _is_period(raw) or raw.isdigit()):
            continue
        out.append(raw)
    return out


def _kept(m: "re.Match") -> str:
    """The words an alias pattern ran over, when they name a subject other
    than the client's results; else ``""`` (the alias stands for them)."""
    kept = m.groupdict().get("kept") or ""
    return kept if any(raw.split("'")[0] not in _RESULTS_WORDS for raw in _subject_raws(kept)) else ""


def _translate(low: str) -> str:
    """``low`` (a lower-cased question) with a consultant's names for things
    replaced by the files' (``NAMES``)."""
    for pattern, words in NAMES:
        low = re.sub(pattern, f" {words.lower()} ", low)
    return low


def _expand(low: str) -> str:
    """``low`` with the phrases that ask for a kind of file replaced by the
    files' words (``ALIASES``). "How did X do" keeps X."""
    for pattern, words in ALIASES:
        low = re.sub(pattern, lambda m, words=words: f" {words.lower()} {m.groupdict().get('kept') or ''} ", low)
    return low


def _own_subject_words(question: Any, pack_dir: Optional[Path]) -> List[str]:
    """What a question is about beyond its shorthand: its subject words
    (``_subject_raws``, stemmed) once client names, the shorthand of ``NAMES``
    and ``ALIASES`` and relative periods are taken out, with a subject said in
    stop words put in as a word (``_IDIOMS``). Empty for a question that is
    nothing but shorthand ("how did <client> do last year?")."""
    low = " ".join(_strip_client_names(str(question or ""), pack_dir).lower().split())
    for pattern, word in _IDIOMS:
        low = re.sub(pattern, f" {word} ", low)
    for pattern, _words in NAMES + ALIASES:
        low = re.sub(pattern, lambda m: f" {_kept(m)} ", low)
    return [_stem(raw) for raw in _subject_raws(_RELATIVE_PERIOD_RE.sub(" ", low))]


def _nothing_to_read(question: Any, sites: Sequence[str], pack_dir: Optional[Path],
                     profile: WorkspaceProfile) -> bool:
    """True when ``question`` is about something (``_own_subject_words``) and
    its own words leave nothing to read in the allowed ``sites``.

    The test is the search on the sentence as typed, with no key terms
    (``_ranked``). Nothing to read: no hit, or only hits the question would
    have to name (``ASKED_FOR_ONLY_LABELS``) and does not. Key terms and
    shorthand choose which file comes first; they must never give such a
    question a file, because the files' words that stand in for shorthand
    would outvote a subject no file covers ("where are we on the rumoured
    acquisition?" would find the status report). ``key_terms`` and
    ``search_files`` both ask."""
    if not _own_subject_words(question, pack_dir):
        return False
    return not any(f.get("sensitivity_label") not in ASKED_FOR_ONLY_LABELS or title_match
                   for _score, f, _matched, title_match in _ranked(question, sites, pack_dir, profile))


def key_terms(message: Any, sites: Sequence[str], *, pack_dir: Optional[Path], client_name: str = "",
              profile: WorkspaceProfile = DEFAULT_WORKSPACE) -> str:
    """The search query of a question: its key terms, with no model call.

    Every registry client's names are removed (``_strip_client_names``) and
    ``client_name``, the searched site's own name, is put first for whoever
    reads the query; it never scores. A consultant's name for something
    becomes the files' name for it (``NAMES``: "steerco" is the steering
    committee) and "this year" or "next year" a fiscal year
    (``RELATIVE_PERIODS``). A phrase that asks for a kind of file becomes the
    files' words for it (``ALIASES``: "where are we" is the latest status
    report) only when the question has no subject of its own
    (``_own_subject_words``); a question with a subject is searched on its own
    words, so shorthand never outvotes what was asked about. Kept: the words
    that ask for the latest, document words of the allowed ``sites``
    (``_vocabulary``), periods, numbers, names the files hold, and subject
    words no file holds. Dropped: stop words, days and filler that only a
    file's text holds. When no document word is left, the question's own words
    are kept, as a search on the question would.

    A question whose own words leave nothing to read (``_nothing_to_read``)
    keeps all of its own words and gets no translation either: its search
    finds nothing, and the query shows what was asked. A subject said in stop
    words ("taken over", ``_IDIOMS``) is always kept as typed, so the query
    shows it too."""
    text = _strip_client_names(str(message or ""), pack_dir)
    low = " ".join(text.lower().split())
    subject = _own_subject_words(message, pack_dir)
    own_words = bool(subject) and _nothing_to_read(message, sites, pack_dir, profile)
    said: set = set()
    for pattern, _word in _IDIOMS:
        for m in re.finditer(pattern, low):
            said.update(_TOKEN_RE.findall(m.group(0)))
    if not own_words:
        low = _translate(low)
        if not subject:
            low = _expand(low)
    low = _RELATIVE_PERIOD_RE.sub(lambda m: f" {RELATIVE_PERIODS[' '.join(m.group(0).split())].lower()} ", low)
    proper = {w.lower() for w in _PROPER_RE.findall(" ".join(text.split()))}
    doc_words, all_words = _vocabulary(pack_dir, sites)
    keep: List[str] = []
    recency: List[str] = []
    text_only: List[str] = []
    for raw in _TOKEN_RE.findall(low):
        word = _stem(raw)
        if raw in said:
            keep.append(raw)
        elif raw in _NEWEST_WORDS:
            recency.append(raw)
        elif len(word) < 2 or word in STOP_WORDS or raw in STOP_WORDS or raw in _TIME_WORDS:
            continue
        elif _is_period(raw):
            keep.append(raw.upper() if raw[0] in "fqh" else raw)
        elif word in doc_words or raw.isdigit() or word not in all_words or raw in proper:
            keep.append(raw)
        else:
            text_only.append(raw)
    if own_words or not any(_stem(t) in doc_words for t in keep if not _is_period(t) and not t.isdigit()):
        keep += text_only
    parts = [client_name] + list(dict.fromkeys(recency)) + list(dict.fromkeys(keep))
    return " ".join(p for p in parts if p)


# --------------------------------------------------------------------------- the five tools
def search_files(query: Any, sites: Sequence[str], *, pack_dir: Optional[Path],
                 profile: WorkspaceProfile = DEFAULT_WORKSPACE, question: Any = None) -> ToolResult:
    """``sharepoint.search_files``: the files of the allowed ``sites`` ranked by
    the query's terms. A term scores its field weight (title 3, tags 2, text 1)
    times its inverse document frequency over the searched files; the client's
    own names and stop words never count. A file scoring under
    ``profile.min_score``, or matching fewer than a third of the query's
    terms, is not a hit, so a question the files do not cover
    returns nothing (``result_count`` 0). Ties go to the newer file. One
    exception to the floor: a question that asks for the latest of something
    gets the newest issue of a series (``_series``) it asks for by name ahead
    of an older one, unless it names any older issue. That newest issue takes
    the older issue's score when its own is lower, and is a hit whenever the
    older issue is, so its ``matched_terms`` can be fewer than a third of the
    query's terms.
    A period term (a fiscal year, quarter, half, calendar year or month,
    ``_PERIOD_RE``) adds to a file's score and counts toward the third, but
    never makes a hit by itself: a hit matches at least one other term, so
    "FY26" alone finds nothing and "revenue in FY26" finds the FY26 files that
    speak of revenue. ``question``, when given, is the consultant's own
    question (the node searches on ``key_terms``): the latest rule reads its
    words for an issue number, and fires on a word that asks for the latest
    in the question or the query.
    Metadata only: a search returns no content. ``title_match`` says a term
    other than a period is in the file's title or name (the question asks for
    that file). With ``question`` it must be one of the question's own terms:
    the files' words that ``key_terms`` put in for shorthand rank a file, and
    never count as asking for it. And with ``question``, a question whose own
    words leave nothing to read (``_nothing_to_read``) finds nothing, whatever
    the query: key terms and shorthand choose which file comes first, and
    never turn an empty search into a full one. Nor a full search into an
    empty one: when the query finds no file (its key terms left out a word
    that only a file's text holds, and the rest scores under the floor), the
    hits are those of the question as typed."""
    arguments = {"query": str(query or ""), "sites": list(allowed_sites(pack_dir, sites))}
    result = ToolResult(tool_name=SEARCH_FILES, arguments=arguments, site=",".join(arguments["sites"]))
    if question is not None and _nothing_to_read(question, sites, pack_dir, profile):
        return result
    ranked = _ranked(query, sites, pack_dir, profile, question)
    if not ranked and question is not None:
        ranked = _ranked(question, sites, pack_dir, profile)
    result.hits = [{**_metadata(f), "score": round(score, 3), "matched_terms": matched, "title_match": title_match}
                   for score, f, matched, title_match in ranked[: max(0, profile.search_top_k)]]
    result.result_count = len(result.hits)
    return result


def _ranked(query: Any, sites: Sequence[str], pack_dir: Optional[Path], profile: WorkspaceProfile,
            question: Any = None) -> List[Tuple[float, Dict[str, Any], List[str], bool]]:
    """Every hit of a search, best first: ``(score, file, matched terms,
    title_match)``. ``search_files`` documents the rules and returns the top
    ``profile.search_top_k``."""
    files = list(_files_of(pack_dir, sites).values())
    qterms = query_terms(query, pack_dir)
    if not files or not qterms:
        return []
    docs = [(f, _doc(f, pack_dir)) for f in files]
    n = len(docs)
    df = {t: sum(1 for _f, d in docs if t in d.title or t in d.tags or d.text.get(t)) for t in qterms}
    idf = {t: math.log(1.0 + n / c) for t, c in df.items() if c}
    # A hit must clear the score floor AND match at least a third of the
    # query's terms, so one common word cannot carry a question the files do
    # not cover. And one matched term must be something other than a period,
    # so "FY26" alone cannot carry one either.
    periods = {t for t in qterms if _is_period(t)}
    need = max(1, math.ceil(len(qterms) / 3))
    rows = []
    for f, d in docs:
        score, matched = _score(d, qterms, idf)
        rows.append({"score": score, "matched": matched, "file": f, "doc": d,
                     "hit": score >= profile.min_score and len(matched) >= need and bool(set(matched) - periods)})
    # A question that asks for the latest of something gets the newest issue
    # of a series first. Without this, a status report that an incidental word
    # ranks above its successor gives a consultant last fortnight's status. So
    # the newest issue scores at least what an older issue scores, and is a hit
    # when the older one is; the older issue keeps its own score, and the tie
    # rule puts the newest first. Only for a series the question asks for by
    # name: a matched word, not a number, that only files of that name have in
    # their titles ("status report"; not the programme's name, which other
    # files carry too). And not when the question names an older issue of the series,
    # whether or not that issue is a hit: by a matched title word, not a
    # number, that the newest issue's title lacks, or by a number of the older
    # issue's name or title that the newest's lack, said as an issue number
    # (``_issue_numbers``). A date, a count or a percentage in the question
    # names no issue. A question with no such word ranks as before.
    query_words = _WORD_RE.findall(str(query or "").lower())
    words = query_words if question is None else _WORD_RE.findall(str(question).lower())
    if _NEWEST_WORDS & (set(words) | set(query_words)):
        newest: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        owners: Dict[str, set] = {}
        for row in rows:
            key = _series(row["file"])
            if key not in newest or _modified(row) > _modified(newest[key]):
                newest[key] = row
            for term in row["doc"].title:
                owners.setdefault(term, set()).add(key[2])
        names_older, lifts = set(), []
        for row in rows:
            key = _series(row["file"])
            top = newest[key]
            if row is top:
                continue
            in_title = set(row["matched"]) & row["doc"].title
            if ({t for t in in_title if not t.isdigit()} - top["doc"].title
                    or _issue_numbers(words, row) - _numbers(_names(top))):
                names_older.add(key)
            elif row["hit"] and any(owners[t] == {key[2]} for t in in_title if not t.isdigit()):
                lifts.append((key, top, row["score"]))
        for key, top, score in lifts:
            if key not in names_older:
                top["score"], top["hit"] = max(top["score"], score), True
    own = set(qterms) if question is None else set(query_terms(question, pack_dir))
    scored = [(r["score"], _modified(r), r["file"], r["matched"],
               bool(set(r["matched"]) & own & (r["doc"].title - periods))) for r in rows if r["hit"]]
    scored.sort(key=lambda x: (-x[0], _neg(x[1]), x[2]["file_id"]))
    return [(score, f, matched, title_match) for score, _m, f, matched, title_match in scored]


def _neg(stamp: str) -> Tuple[int, ...]:
    """Sort key that puts a later ISO time first."""
    return tuple(-ord(c) for c in stamp)


def _modified(row: Dict[str, Any]) -> str:
    return str(row["file"].get("modified") or "")


#: The words that ask for the newest issue of a series. Stop words all: none
#: counts as a match.
_NEWEST_WORDS = frozenset({"latest", "last", "newest", "recent", "current"})


def _file_name(row: Dict[str, Any]) -> str:
    return str(row["file"].get("file_name") or "").lower()


#: A number that stands on its own in a file name: an issue number or a part of
#: a date. A number written onto letters ("FY26", "Q3", "3Q26") is part of the
#: name.
_NUMBER_RE = re.compile(r"(?<![a-z0-9])\d+(?![a-z0-9])")


def _numbers(names: str) -> frozenset:
    """The numbers that stand on their own in lower-cased ``names``."""
    return frozenset(int(n) for n in _NUMBER_RE.findall(names))


def _names(row: Dict[str, Any]) -> str:
    """A file's title and its file name, lower-cased, the title first."""
    return f"{str(row['file'].get('title') or '').lower()}\n{_file_name(row)}"


#: Words that may stand between a series' name and an issue number: "report
#: no. 11", "report number 11", "flash, issue 11".
_ISSUE_WORDS = frozenset({"no", "number", "numbered", "issue"})


def _issue_numbers(words: Sequence[str], row: Dict[str, Any]) -> frozenset:
    """The numbers of a file's name and title that a question's ``words`` say
    as an issue number, the way the name and the title say them: after the
    word that stands before a number there ("status report 11"), with nothing
    between but "no", "number", "numbered" or "issue" ("report no. 11") or
    another such number ("steering notes 2026-10-08"). A number anywhere else
    is a date, a count, a percentage or another list's number ("on 11
    December", "the top 11 risks", "an 11% margin", "risk number 11") and
    names no issue."""
    own = _numbers(_names(row))
    lead = set()
    for text in _names(row).split("\n"):
        named = _WORD_RE.findall(text)
        lead |= {_stem(a) for a, b in zip(named, named[1:]) if b.isdigit()}
    said, open_ = set(), False
    for word in words:
        if not word.isdigit():
            open_ = _stem(word) in lead or (open_ and word in _ISSUE_WORDS)
        elif open_ and int(word) in own:
            said.add(int(word))
    return frozenset(said)


def _series(f: Dict[str, Any]) -> Tuple[str, str, str]:
    """The series a file is one issue of: its site, its library and its file
    name with every number that stands on its own taken out. "Status Report
    11.docx" and "Status Report 12.docx" are one series. "Accounts FY26.xlsx"
    and "Accounts FY27.xlsx" are not: a question about last year's accounts
    means the older file. A file whose name no other file shares this way is
    a series of one."""
    return (str(f.get("client") or ""), str(f.get("library") or ""),
            _NUMBER_RE.sub("#", str(f.get("file_name") or "").lower()))


def _passages(f: Dict[str, Any]) -> List[Dict[str, str]]:
    out = [{"heading": str(p.get("heading") or ""), "text": str(p.get("text") or "")}
           for p in f.get("passages") or [] if isinstance(p, dict)]
    return out or [{"heading": str(f.get("title") or ""), "text": str(f.get("text") or "")}]


def _fit(blocks: Sequence[str], max_chars: int) -> Tuple[str, bool]:
    """Join ``blocks`` until ``max_chars``; a block that does not fit whole is
    cut at the cap. Returns the text and whether anything was left out."""
    out, used, truncated = [], 0, False
    for block in blocks:
        sep = 2 if out else 0
        if used + sep + len(block) <= max_chars:
            out.append(block)
            used += sep + len(block)
            continue
        room = max_chars - used - sep
        if room > 80:
            out.append(block[:room].rstrip())
        truncated = True
        break
    return "\n\n".join(out), truncated


def get_file(file_id: Any, sites: Sequence[str], *, pack_dir: Optional[Path], query: Any = "",
             max_chars: int = DEFAULT_WORKSPACE.max_chars_per_file) -> ToolResult:
    """``sharepoint.get_file``: one allowed file's passages, the ones that
    match the query first-ranked but returned in the file's own order, up to
    ``max_chars``. With no matching passage, the file from its start."""
    arguments = {"file_id": str(file_id or ""), "query": str(query or ""), "max_chars": int(max_chars)}
    f = _lookup(pack_dir, sites, file_id)
    if f is None:
        return _not_found(GET_FILE, arguments)
    passages = _passages(f)
    qterms = set(query_terms(query, pack_dir))
    ranked = sorted(range(len(passages)),
                    key=lambda i: (-len(qterms & set(terms(passages[i]["heading"] + " " + passages[i]["text"]))), i))
    if qterms and any(qterms & set(terms(p["heading"] + " " + p["text"])) for p in passages):
        chosen, used = [], 0
        for i in ranked:
            size = len(passages[i]["heading"]) + len(passages[i]["text"]) + 4
            if used + size > max_chars and chosen:
                continue
            chosen.append(i)
            used += size
        order = sorted(chosen)
    else:
        order = list(range(len(passages)))
    blocks = [f"## {passages[i]['heading']}\n{passages[i]['text']}".strip() for i in order]
    content, truncated = _fit(blocks, max_chars)
    truncated = truncated or len(order) < len(passages)
    return ToolResult(tool_name=GET_FILE, arguments=arguments, file=_metadata(f), site=str(f.get("client")),
                      content=content, result_count=1, truncated=truncated)


def list_files(site: Any, sites: Sequence[str], *, pack_dir: Optional[Path], library: Any = "",
               max_files: int = DEFAULT_WORKSPACE.list_max_files) -> ToolResult:
    """``sharepoint.list_files``: the files of one allowed site (optionally one
    library), metadata only, newest first. A site that is not allowed, or does
    not exist, is not found."""
    arguments = {"site": str(site or ""), "library": str(library or "")}
    allowed = allowed_sites(pack_dir, sites)
    key = site if isinstance(site, str) and site in allowed else None
    if key is None:
        return _not_found(LIST_FILES, arguments)
    rows = [f for f in _files_of(pack_dir, [key]).values()
            if not library or str(f.get("library") or "").lower() == str(library).lower()]
    rows.sort(key=lambda f: (_neg(str(f.get("modified") or "")), f["file_id"]))
    rows = rows[: max(0, max_files)]
    listing = [f"- {f.get('file_name')} ({f.get('file_type')}, {f.get('sensitivity_label')}, {f.get('library')}, "
               f"modified {str(f.get('modified') or '')[:10]})" for f in rows]
    return ToolResult(tool_name=LIST_FILES, arguments=arguments, site=key, files=[_metadata(f) for f in rows],
                      content="\n".join(listing), result_count=len(rows))


def _render_table(t: Dict[str, Any], max_chars: int) -> Tuple[str, int, bool]:
    head = f"Table {t.get('name') or ''} (sheet {t.get('sheet') or ''}): {t.get('title') or ''}".strip()
    lines = [head, " | ".join(str(c) for c in t.get("columns") or [])]
    used = sum(len(x) + 1 for x in lines)
    rows, truncated = 0, False
    for r in t.get("rows") or []:
        line = " | ".join(_cell(c) for c in r)
        if used + len(line) + 1 > max_chars:
            truncated = True
            break
        lines.append(line)
        used += len(line) + 1
        rows += 1
    return "\n".join(lines), rows, truncated


def _cell(value: Any) -> str:
    if isinstance(value, float):
        return f"{value:,.1f}"
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value:,}"
    return str(value)


def read_workbook_table(file_id: Any, sites: Sequence[str], *, pack_dir: Optional[Path], table: Any = "",
                        query: Any = "", max_chars: int = DEFAULT_WORKSPACE.max_chars_per_file) -> ToolResult:
    """``sharepoint.read_workbook_table``: ONE table of an allowed workbook,
    never the whole workbook: the table named exactly, else the table whose
    title, columns and row labels best match the query, else the first.
    ``result_count`` is the number of rows returned."""
    arguments = {"file_id": str(file_id or ""), "table": str(table or ""), "query": str(query or ""),
                 "max_chars": int(max_chars)}
    f = _lookup(pack_dir, sites, file_id)
    if f is None:
        return _not_found(READ_WORKBOOK_TABLE, arguments)
    tables = [t for t in f.get("tables") or [] if isinstance(t, dict)]
    if not tables:
        return ToolResult(tool_name=READ_WORKBOOK_TABLE, arguments=arguments, file=_metadata(f),
                          site=str(f.get("client")), message="That file has no workbook tables.")
    chosen = next((t for t in tables if table and t.get("name") == table), None)
    if chosen is None:
        qterms = set(query_terms(query, pack_dir))

        def fit(t):
            words = set(terms(f"{t.get('title')} {t.get('name')} {' '.join(map(str, t.get('columns') or []))} "
                              + " ".join(str(r[0]) for r in t.get("rows") or [] if r)))
            return len(qterms & words)

        best = max(range(len(tables)), key=lambda i: (fit(tables[i]), -i))
        chosen = tables[best]
    content, rows, truncated = _render_table(chosen, max_chars)
    arguments["table"] = str(chosen.get("name") or "")
    return ToolResult(tool_name=READ_WORKBOOK_TABLE, arguments=arguments, file=_metadata(f),
                      site=str(f.get("client")), content=content, result_count=rows, truncated=truncated)


def read_slide_notes(file_id: Any, sites: Sequence[str], *, pack_dir: Optional[Path],
                     max_chars: int = DEFAULT_WORKSPACE.max_chars_per_file) -> ToolResult:
    """``sharepoint.read_slide_notes``: the speaker notes of an allowed deck,
    slide by slide, up to ``max_chars``. ``result_count`` is the number of
    slides returned."""
    arguments = {"file_id": str(file_id or ""), "max_chars": int(max_chars)}
    f = _lookup(pack_dir, sites, file_id)
    if f is None:
        return _not_found(READ_SLIDE_NOTES, arguments)
    notes = [s for s in f.get("slide_notes") or [] if isinstance(s, dict) and s.get("notes")]
    if not notes:
        return ToolResult(tool_name=READ_SLIDE_NOTES, arguments=arguments, file=_metadata(f),
                          site=str(f.get("client")), message="That file has no speaker notes.")
    blocks = [f"Slide {s.get('slide')}: {s.get('title') or ''}\n{s.get('notes')}" for s in notes]
    content, truncated = _fit(blocks, max_chars)
    count = sum(1 for b in blocks if b[:40] in content)
    return ToolResult(tool_name=READ_SLIDE_NOTES, arguments=arguments, file=_metadata(f),
                      site=str(f.get("client")), content=content, result_count=count, truncated=truncated)
