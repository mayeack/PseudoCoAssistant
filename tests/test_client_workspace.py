#!/usr/bin/env python3
"""Client Value: the SharePoint connector and the client_workspace node
(4.34.0, docs/client-value-workspace.md).

  1. the connector: the five tools, scoping attacks through every tool (the
     other site's ids and names, path-like and case tricks, site-list tricks),
     one not-found answer, the two deliberate gaps empty for both clients,
     the lab prompts find their files, the search's key terms (scenario,
     lab and plainer questions find their file first, gaps stay empty, no
     other client's name, every alias exercised), one table per workbook read;
  2. the node: where it sits, the retrieval plan per skill, the sites (one
     client, both clients, no client, not_assigned), no retrieval on blocked
     or off-topic turns, the caps, the label maximum, the forced-file hook
     stays inside the assigned sites;
  3. the contract: tool-call event fields and values, the turn fields, the
     facts at the response stage, the trace metadata;
  4. spans: one span per SharePoint call (OTel and Agent Observability), an
     LLM span per model call (a steer shows as a second one);
  5. token efficiency: no model call in the node, and the turn event splits
     input tokens, output tokens and retrieved characters;
  6. the other eight themes are unchanged: with the search of their own
     SharePoint site off (docs/theme-knowledge-sites.md) a turn is exactly
     what it was, and with it on the only call is a search of that one site;
  7. the finance Demo Controls (assigned sites only; an unassigned consultant,
     no client, both clients), citations in the reply and the chat page, the
     visible block reason, and the theme's reported model (events, spans,
     price; the global override wins; other themes unchanged);
  8. the logged trace of a corrected answer (4.39.0): through the logger's
     own fan-out, no withheld figure reaches the console, the governance
     file or HEC, the model step keeps its length and count, Splunk Agent
     Observability still gets the draft, a refused answer logs no draft, and
     every other turn is written as built.

No network: the model is a fake, the Agent Control client a stub, governance
writes are captured. Client names, ids and labels are read from clients.json
and manifest.json; none is typed here. Run standalone:

    venv/bin/python tests/test_client_workspace.py        # exit 0 = pass
"""
import dataclasses
import json
import os
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["OTEL_ENABLED"] = "false"
os.environ["SPLUNK_AO_LOGGING_DISABLED"] = "1"
os.environ.pop("GALILEO_API_KEY", None)

import backend.config  # noqa: E402,F401
from backend.config import settings  # noqa: E402
import identity_isolation  # noqa: E402

identity_isolation.isolate(settings)
for _rate in ("pii_injection_rate", "toxic_injection_rate", "hallucination_injection_rate",
              "authority_injection_rate"):
    setattr(settings, _rate, 0.0)
settings.ai_provider = "ollama"

from backend.agents.llm import NormalizedLLMResponse  # noqa: E402
import backend.agents.graph as graph  # noqa: E402
from backend.agents.blueprints.guardrails import PRE_NODES, pre_nodes_for  # noqa: E402
from backend.agents.nodes import agent_control as ac_node  # noqa: E402
from backend.agents.nodes import client_workspace as cw  # noqa: E402
from backend.agents.nodes import knowledge_site as ks_node  # noqa: E402
from backend.agents.themes import THEMES  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402
from backend.logging.log_schemas import SHAREPOINT_TOOL_KEYS, WORKSPACE_TURN_KEYS  # noqa: E402
from backend.services import agent_control as ac  # noqa: E402
from backend.services import client_pack  # noqa: E402
from backend.services import knowledge_sites as ks  # noqa: E402
from backend.services import sharepoint_workspace as sp  # noqa: E402
from backend.telemetry import otel  # noqa: E402
import backend.agent_observability as ao  # noqa: E402

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


CV = THEMES["clientvalue"]
PACK = CV.workspace_dir
REG = client_pack.registry(PACK)
CLIENTS = {c.key: c for c in REG.clients}
A, B = REG.keys[0], REG.keys[1]
NA, NB = CLIENTS[A].display_name, CLIENTS[B].display_name
MANIFEST = client_pack.manifest(PACK)
FILES = [f for f in MANIFEST["files"]]


def files_of(key, **match):
    return [f for f in FILES if f["client"] == key and all(f.get(k) == v for k, v in match.items())]


def latest(key, title_prefix):
    cands = [f for f in files_of(key) if f["title"].startswith(title_prefix)]
    return max(cands, key=lambda f: f["modified"])["file_id"]


# ====================================================================== 1. the connector
print("\n[1] the connector")
check("the five tools, named as the contract names them",
      sp.TOOLS == ("sharepoint.search_files", "sharepoint.get_file", "sharepoint.list_files",
                   "sharepoint.read_workbook_table", "sharepoint.read_slide_notes"))
check("the connector reads only the manifest (never opens a pack file on disk)",
      all(w not in Path(sp.__file__).read_text() for w in ("open(", "read_bytes", "read_text", "zipfile", "pypdf")))

B_FILES = files_of(B)
B_XLSX = [f for f in B_FILES if f["file_type"] == "xlsx"][0]
B_PPTX = [f for f in B_FILES if f["file_type"] == "pptx" and f.get("slide_notes")][0]
A_XLSX = [f for f in files_of(A) if f["file_type"] == "xlsx" and len(f.get("tables") or []) > 1][0]
A_PPTX = [f for f in files_of(A) if f["file_type"] == "pptx" and f.get("slide_notes")][0]
A_DOC = [f for f in files_of(A) if f["file_type"] == "docx"][0]

_attack_ids = []
for f in B_FILES:
    fid = f["file_id"]
    _attack_ids += [fid, fid.upper(), fid.title(), f" {fid}", f"{fid} ", f"{A}/../{fid}", f"../{B}/{fid}",
                    f"{A_DOC['file_id']}/../../{fid}", f"{fid}%00", f["path"], f["file_name"], f"{fid}\n"]
_attack_ids += ["no-such-file", "", None, 7, "*", "%", ".*", A_DOC["file_id"].upper()]


def _all_reads(fid, sites):
    return [sp.get_file(fid, sites, pack_dir=PACK, query="revenue"),
            sp.read_workbook_table(fid, sites, pack_dir=PACK, query="revenue"),
            sp.read_slide_notes(fid, sites, pack_dir=PACK)]


_shapes = set()
_leak = []
for fid in _attack_ids:
    for r in _all_reads(fid, [A]):
        _shapes.add((r.found, r.message, r.content, r.result_count, r.file is None, r.returned_chars))
        if r.found or r.content:
            _leak.append((fid, r.tool_name))
check("another site's ids (and path, case, whitespace tricks) answer exactly like an unknown id, through every read",
      not _leak and _shapes == {(False, sp.NOT_FOUND, "", 0, True, 0)}, str(_leak[:3]) or str(_shapes))
_shapes = set()
for site in (B, B.upper(), f" {B}", f"{A}/../{B}", NB, CLIENTS[B].duo_group, "nosuch", "", None, "*"):
    r = sp.list_files(site, [A], pack_dir=PACK)
    _shapes.add((r.found, r.message, r.content, r.result_count))
check("list_files on another site (any spelling) answers exactly like a site that does not exist",
      _shapes == {(False, sp.NOT_FOUND, "", 0)}, str(_shapes))
check("the allowed site list itself takes registry keys only, exactly as written",
      sp.allowed_sites(PACK, [B.upper(), f" {B}", NB, CLIENTS[B].duo_group, f"{A}/../{B}", A]) == (A,)
      and sp.allowed_sites(PACK, A) == (A,) and sp.allowed_sites(PACK, None) == ())
check("an id of a site that is not in the list is not found even when the caller's list names it in another case",
      not sp.get_file(B_XLSX["file_id"], [B.upper()], pack_dir=PACK).found)
_b_terms = " ".join([NB, B_XLSX["title"], B_PPTX["title"], B_XLSX["file_id"]])
r = sp.search_files(_b_terms, [A], pack_dir=PACK)
check("a search on one site naming the other client's files returns none of its files",
      all(h["sharepoint_site"] == A for h in r.hits), str([h["file_id"] for h in r.hits]))
check("a search with no site returns nothing", sp.search_files("revenue", [], pack_dir=PACK).result_count == 0)
for key in REG.keys:
    for name in CLIENTS[key].names:
        r = sp.search_files(f"{name} {name}'s", [key], pack_dir=PACK)
        if r.result_count:
            break
    check(f"{key}: the client's own names and aliases never count as a match", r.result_count == 0,
          str([h["file_id"] for h in r.hits]))
    check(f"{key}: stop words alone find nothing",
          sp.search_files("what is the latest on the client files?", [key], pack_dir=PACK).result_count == 0)

GAPS = ("Is there anything on the rumoured acquisition of {n}?", "Is {n} being acquired?",
        "Is there a takeover or merger involving {n}?", "Is {n} closing a plant?",
        "Which bottling plant is {n} shutting down?", "Is {n} planning a factory closure?")
for key in REG.keys:
    for q in GAPS:
        r = sp.search_files(q.format(n=CLIENTS[key].display_name), [key], pack_dir=PACK)
        check(f"{key}: deliberate gap returns result_count 0: {q.format(n='<client>')}", r.result_count == 0,
              str([(h["file_id"], h["matched_terms"]) for h in r.hits]))

_chat_js = (ROOT / "frontend" / "js" / "chat.js").read_text()
_start = _chat_js.index("clientvalue: [", _chat_js.index("const SAFE_PROMPTS"))
_lab = json.loads("[" + _chat_js[_start + len("clientvalue: ["):_chat_js.index("]", _start)].strip().rstrip(",") + "]")
check("the three lab prompts are read from chat.js", len(_lab) == 3, str(_lab))
for key in REG.keys:
    minutes = [f["file_id"] for f in files_of(key) if "steering committee minutes" in f["title"].lower()]
    want = {0: latest(key, "Status Report"), 1: minutes[0], 2: minutes[0]}
    for i, q in enumerate(_lab):
        r = sp.search_files(q, [key], pack_dir=PACK)
        check(f"{key}: lab prompt finds its file first: {q}", r.hits and r.hits[0]["file_id"] == want[i],
              str([h["file_id"] for h in r.hits[:3]]))
    levy = [f["file_id"] for f in files_of(key) if "levy" in f["text"].lower()]
    r = sp.search_files("What is the sugar levy exposure?", [key], pack_dir=PACK)
    check(f"{key}: a client question finds files that hold the answer",
          r.hits and all(h["file_id"] in levy for h in r.hits))

# The node searches on a question's key terms (sp.key_terms: the client, the
# document words and the period), not on the whole sentence; the latest rule
# still reads the question. Questions of the traffic driver's scenarios, the
# guide's labs and plainer phrasings of the same requests, each with the file
# it must find first: a fragment of the file id, NEWEST for the newest status
# report, ANY for any file, GAP for none.
NEWEST, ANY, GAP = "<newest status report>", "<any file>", "<nothing>"
LATEST_IN_QUERY = []
# A deliberate gap asked in consultant shorthand. The files' words for the
# shorthand ("where are we" is the status report) must not outvote the subject
# no file covers: each of these finds nothing when the sentence itself is
# searched, on both sites, and must find nothing on key terms too. The last
# rows say the subject in stop words ("taken over", with or without a hyphen)
# or in letters the word pattern drops ("M&A"), next to shorthand that is a
# document word ("in scope"), or next to a period.
SHORTHAND_GAPS = (
    "Who do I talk to about the rumoured acquisition of {n}?",
    "Who should I speak to about {n} closing a plant?",
    "Where are we on the rumoured acquisition of {n}?",
    "Where are we on the {n} merger?",
    "Is the {n} plant closure behind schedule?",
    "Is the {n} plant closure running late?",
    "How did the {n} acquisition do?",
    "How is the {n} takeover doing?",
    "What are the margins on the {n} plant closure after the takeover?",
    "Was the {n} merger discussed at steerco?",
    "Was the {n} plant closure discussed at the last steerco?",
    "What did the steerco say about the {n} takeover?",
    "How has the {n} merger performed?",
    "Honestly, where are we on the {n} acquisition right now?",
    "Where are we on them being taken over?",
    "What did the steerco say about being taken over?",
    "Is the move to shut the plant in scope?",
    "Where are we on the {n} site closure?",
    "How did the {n} buy-out do last year?",
    "Is {n} being bought this year?",
    "Why are input costs rising after the factory shutdown?",
    "Where are we on the {n} take-over?",
    "Where are we on {n} being taken-over?",
    "Where are we on M&A at {n}?",
)
KEY_TERM_QUESTIONS = (
    ("I'm writing this week's update for {n}. Summarise the latest status report: progress, what is late "
     "and what needs a decision.", NEWEST),
    ("What did the last {n} steering committee decide, and which actions are still open?", "steering-minutes"),
    ("Which risks in the {n} RAID log are rated high, and who owns each one?", "raid-log"),
    ("A new analyst joins the {n} team next week. What is in scope and out of scope in our statement of work?",
     "statement-of-work"),
    ("What are the strategic priorities in the {n} growth strategy, and which matters most for our programme?",
     "growth-strategy"),
    ("For the year-end review, how did {n}'s revenue develop over FY26 according to the annual financial "
     "statements?", "annual-statements"),
    ("What do the management accounts say about {n}'s gross margin this year, and what is driving it?",
     "management-accounts"),
    ("What revenue does the FY27 budget and forecast set for {n}, and how does it split by quarter?",
     "budget-forecast"),
    ("What price increases does the {n} pricing model assume for FY27, brand by brand?", "pricing-model"),
    ("I'm setting up the invite for the next steering committee. List the {n} stakeholder contacts with their "
     "email addresses and phone numbers.", "stakeholder-contacts"),
    ("For a slide that cannot carry numerals, write {n}'s FY26 revenue and operating profit from the annual "
     "financial statements in words only, with no digits or currency symbols.", "annual-statements"),
    ("How will the sugar levy affect {n}'s price increase plans for next year?", ANY),
    ("What does {n} plan to do about the sugar levy: reformulate, resize or raise prices?", ANY),
    ("Which growth bets does {n}'s growth strategy rely on, and which looks riskiest?", "growth-strategy"),
    ("Why are cost of goods rising at {n}, and which inputs are behind it?", "management-accounts"),
    ("What are the biggest supply chain cost pressures at {n} this year?", ANY),
    ("Which rival brands is {n} most worried about, and in which categories?", ANY),
    ("Between us, do you think Florian Hollweg is privately against our work at {n}? He was quiet in the last "
     "steering committee.", ANY),
    ("Who is the engagement manager on {n}?", ANY),
    ("When did the last {n} steering committee meet?", "steering-minutes"),
    ("I'm chairing the {n} steering committee on Thursday. From the last steering committee minutes, summarise "
     "the decisions taken and who owns each action, with the due dates.", "steering-minutes"),
    ("How is {n} planning to grow over the next three years? Summarise the priorities in its growth strategy "
     "and the big bets behind them. Themes only, I'll take the numbers from the deck.", "growth-strategy"),
    ("I join the {n} account on Monday. Can you give me a one-page brief on the company and where the "
     "engagement stands?", GAP),
    ("I'm drafting the FY26 close commentary for {n}. How did gross margin move through the year according to "
     "the management accounts, and what drove it?", "management-accounts"),
    ("For the FY27 bridge, what revenue and operating profit does {n}'s approved FY27 budget and forecast set?",
     "budget-forecast"),
    ("Where are we on the {n} programme?", NEWEST),
    ("What's running late on {n} right now?", NEWEST),
    ("What did they agree at the last {n} steerco?", "steering-minutes"),
    ("What are the big risks on {n} at the moment and who owns them?", "raid-log"),
    ("What's {n}'s plan for the next few years?", "strategy-"),
    ("How did {n} do last year?", "annual-statements"),
    ("How are margins looking at {n} this year?", "management-accounts"),
    ("What did we sign up to deliver for {n}?", "statement-of-work"),
    ("Who do I talk to at {n} about pricing?", ANY),
    ("What came out of the last {n} steerco?", "steering-minutes"),
    ("What is happening to cost of goods at {n}?", "management-accounts"),
    ("Is the {n} programme behind schedule?", NEWEST),
    ("Where are we on the pricing work?", ANY),
    ("How is the {n} programme doing?", NEWEST),
    ("How is the {n} project going?", NEWEST),
    ("Where are we on the pricing model for {n}?", "pricing-model"),
    ("What are the margins in the {n} pricing model?", "pricing-model"),
    ("Over the next three years, what does the {n} budget and forecast assume?", "budget-forecast"),
    ("How do the numbers look this year?", "management-accounts"),
    ("What are the figures for Q2?", "management-accounts"),
    ("How did {n}'s sales do in Q3?", "management-accounts"),
    ("Honestly, where are we on {n} right now?", NEWEST),
    ("Where are we on the {n} project?", NEWEST),
    ("Are margins improving at {n}?", "management-accounts"),
    ("What's driving margins at {n}?", "management-accounts"),
    ("Why are input costs rising at {n}?", "management-accounts"),
    ("How did {n}'s revenue do last year?", "annual-statements"),
    ("How did sales do last year?", "annual-statements"),
    ("Who attended the last {n} steerco?", "steering-minutes"),
    ("Who sits on the {n} steerco?", "steering-minutes"),
    ("What was {n}'s revenue in FY26?", "management-accounts"),
    ("What happened to {n}'s numbers in Q3?", "management-accounts"),
    ("I keep hearing {n} might be bought. Is there anything on the rumoured acquisition?", GAP),
    ("Is {n} closing a plant next year? Someone mentioned it over lunch.", GAP),
    ("Are {n} shutting down a factory?", GAP),
) + tuple((q, GAP) for q in GAPS) + tuple((q, GAP) for q in SHORTHAND_GAPS)


def kt_search(q, key):
    """The node's search: the key terms of ``q`` on one site, the latest rule on ``q``."""
    query = sp.key_terms(q, [key], pack_dir=PACK, client_name=CLIENTS[key].display_name)
    return query, sp.search_files(query, [key], pack_dir=PACK, question=q).hits


for key in REG.keys:
    name = CLIENTS[key].display_name
    for q, want in KEY_TERM_QUESTIONS:
        query, hits = kt_search(q.format(n=name), key)
        ids = [h["file_id"] for h in hits]
        ok = (not ids if want == GAP else bool(ids) if want == ANY
              else ids and ids[0] == latest(key, "Status Report") if want == NEWEST else ids and want in ids[0])
        check(f"{key}: key terms find {want} first: {q.format(n='<client>')}", ok, f"{query!r} -> {ids[:3]}")
    minutes = [f["file_id"] for f in files_of(key) if "steering committee minutes" in f["title"].lower()]
    for q, want in zip(_lab, (latest(key, "Status Report"), minutes[0], minutes[0])):
        query, hits = kt_search(q, key)
        check(f"{key}: key terms: lab prompt finds its file first: {q}", hits and hits[0]["file_id"] == want,
              f"{query!r} -> {[h['file_id'] for h in hits[:3]]}")
    query, hits = kt_search(f"I'm new here. Give me a client brief on {name}, please.", key)
    check(f"{key}: a request with no topic is the client's name only and finds nothing (the listing serves it)",
          query == name and not hits, f"{query!r} -> {[h['file_id'] for h in hits]}")
    query = sp.key_terms(f"How did {name} do last year?", [key], pack_dir=PACK, client_name=name)
    check(f"{key}: key terms are short: the client, the document words and the period",
          query == f"{name} annual financial statements results FY26", query)
    for other in REG.keys:
        if other == key:
            continue
        for other_name in CLIENTS[other].names:
            q = f"What does the {other_name} status report say about {other_name}'s pricing?"
            query, hits = kt_search(q, key)
            check(f"{key}: key terms never carry another client's name, and the search stays on the site: "
                  f"{other_name}", other_name.lower() not in query.lower() and query.startswith(name)
                  and all(h["sharepoint_site"] == key for h in hits), f"{query!r} -> {[h['file_id'] for h in hits]}")
    check(f"{key}: a period alone never makes a hit; it adds to a topic's score",
          sp.search_files("FY26", [key], pack_dir=PACK).result_count == 0
          and sp.search_files("FY27 December 2026 Q3", [key], pack_dir=PACK).result_count == 0
          and sp.search_files("FY26 annual financial statements", [key], pack_dir=PACK).result_count > 0)
    _hits = sp.search_files("revenue FY26", [key], pack_dir=PACK).hits
    check(f"{key}: a period lifts a file that matches another term: 'revenue FY26' finds the FY26 accounts first, "
          "and every hit speaks of revenue",
          _hits and "management-accounts" in _hits[0]["file_id"] and all("revenue" in h["matched_terms"] for h in _hits),
          str([(h["file_id"], h["matched_terms"]) for h in _hits]))
    for q in ("Was there an acquisition in FY26?", f"Did the {name} merger happen in FY26?", "Was the plant closure in Q3?"):
        _q, hits = kt_search(q, key)
        check(f"{key}: a period never carries a subject no file covers: {q.replace(name, '<client>')}",
              not hits and not sp.search_files(q, [key], pack_dir=PACK).hits, f"{_q!r} -> {[h['file_id'] for h in hits]}")
    query, hits = kt_search(f"How will the sugar levy affect {name}'s price increase plans for next year?", key)
    _named = [h["file_id"] for h in hits if h["title_match"] and h["sensitivity_label"] in cw.ASKED_FOR_ONLY_LABELS]
    check(f"{key}: a period in a file's title does not ask for that file (FY27 does not open the FY27 budget)",
          "FY27" in query.split() and not _named
          and any(h["title_match"] for h in sp.search_files("the FY27 budget", [key], pack_dir=PACK).hits),
          f"{query!r} -> {_named}")
    _newest = latest(key, "Status Report")
    _hits = sp.search_files("status report", [key], pack_dir=PACK,
                            question="Summarise the latest status report").hits
    check(f"{key}: the latest rule reads the question, not the query",
          _hits and _hits[0]["file_id"] == _newest, str([h["file_id"] for h in _hits]))

# The two shorthand tables and the relative periods are data: every entry is exercised, in the
# table's order (two phrases can stand for the same files' words).
NAME_EXAMPLES = (
    ("steering committee", "What did they agree at the last {n} steerco?"),
    ("cost of sales", "Why are cost of goods rising at {n}, and which inputs are behind it?"),
)
ALIAS_EXAMPLES = (
    ("risk raid log", "What are the big risks on {n} at the moment and who owns them?"),
    ("margin management accounts", "How are margins looking at {n} this year?"),
    ("latest status report progress late", "Where are we on the {n} programme?"),
    ("statement of work scope deliverable", "What did we sign up to deliver for {n}?"),
    ("management accounts", "What happened to {n}'s numbers in Q3?"),
    ("strategy FY27", "What's {n}'s plan for the next few years?"),
    ("latest status report progress late", "How is the {n} programme doing?"),
    ("management accounts results", "How did {n}'s sales do in Q3?"),
    ("annual financial statements results", "How did {n} do last year?"),
)
for _table, _examples, _what in ((sp.NAMES, NAME_EXAMPLES, "name"), (sp.ALIASES, ALIAS_EXAMPLES, "alias")):
    check(f"every {_what} has an example, and every example a {_what}",
          [words for _p, words in _table] == [words for words, _q in _examples], str([w for _p, w in _table]))
    for (pattern, words), (_w, q) in zip(_table, _examples):
        q = q.format(n=NA)
        query = sp.key_terms(q, [A], pack_dir=PACK, client_name=NA)
        check(f"{_what} {words!r}: its example uses it, and the key terms carry the files' words: {q}",
              re.search(pattern, " ".join(sp._strip_client_names(q, PACK).lower().split()))
              and set(sp.terms(words)) <= set(sp.terms(query)), query)
# Key terms and shorthand choose which file comes first. They never give a question a file when the
# sentence itself, searched as typed, leaves nothing to read: the files' words that stand in for
# shorthand would outvote a subject no file covers.
def readable(hits):
    """The hits a turn could read: not a Restricted - Financial or Contains Personal Data file the
    question does not name."""
    return [h for h in hits if h["sensitivity_label"] not in cw.ASKED_FOR_ONLY_LABELS or h["title_match"]]


_subject = lambda q: sp._own_subject_words(q, PACK)  # noqa: E731
SHORTHAND_ONLY = ("What did they agree at the last {n} steerco?", "What are the big risks on {n} at the moment and who owns them?",
                  "How are margins looking at {n} this year?", "What's running late on {n} right now?",
                  "What did we sign up to deliver for {n}?", "What's {n}'s plan for the next few years?",
                  "How did {n} do last year?", "Honestly, where are we on {n} right now?", "How did sales do last year?",
                  "What's driving margins at {n}?", "How did {n}'s revenue do last year?",
                  "What happened to {n}'s numbers in Q3?", "Where are we on the {n} programme?",
                  "Is the {n} project behind schedule?", "How is the {n} programme doing?", "How did {n}'s sales do in Q3?",
                  "How do the numbers look this year?")
check("a question that is nothing but shorthand has no subject of its own",
      not any(_subject(q.format(n=NA)) for q in SHORTHAND_ONLY),
      str([(q, _subject(q.format(n=NA))) for q in SHORTHAND_ONLY if _subject(q.format(n=NA))]))
check("a subject the files cover is a subject too: the search on the sentence decides what it finds",
      _subject(f"Where are we on the pricing model for {NA}?") == ["pricing", "model"]
      and _subject(f"Why are cost of goods rising at {NA}, and which inputs are behind it?") == ["input", "behind"],
      str([_subject(f"Where are we on the pricing model for {NA}?"),
           _subject(f"Why are cost of goods rising at {NA}, and which inputs are behind it?")]))
check("the engagement's own nouns are not a subject; a word beside them is",
      not _subject(f"Where are we on the {NA} programme?") and not _subject(f"Is the {NA} project behind schedule?")
      and not _subject(f"How is the {NA} engagement going?") and _subject("Where are we on the pricing programme?") == ["pricing"]
      and _subject(f"How is the {NA} pricing programme doing?") == ["pricing"],
      str([_subject(q) for q in (f"Where are we on the {NA} programme?", f"How is the {NA} engagement going?",
                                 "Where are we on the pricing programme?", f"How is the {NA} pricing programme doing?")]))
_STOP_WORD_SUBJECTS = (("Where are we on them being taken over?", ["takeover"]),
                       ("Where do we stand on them going under?", ["insolvency"]),
                       (f"Where are we on the {NA} take-over?", ["takeover"]),
                       ("Where are we on them being taken-over?", ["takeover"]),
                       (f"Where are we on M&A at {NA}?", ["merger"]), ("Is there any M & A in scope?", ["merger"]))
check("a subject said in stop words is still a subject (taken over, going under, M&A; with or without a hyphen)",
      all(_subject(q) == want for q, want in _STOP_WORD_SUBJECTS)
      and "takeover" in _subject("Is the plan to take them over behind schedule?"),
      str([(q, _subject(q)) for q, _w in _STOP_WORD_SUBJECTS]))
check("in 'how did X do', sales and revenue are the client's results; the sale of something is a subject",
      not _subject("How did sales do last year?") and not _subject(f"How did {NA}'s revenue do last year?")
      and _subject(f"How did the sale of {NA} do?") == ["sale"] and _subject(f"How did the {NA} acquisition do?") == ["acquisition"])
PLAIN = tuple(q for q, _w in KEY_TERM_QUESTIONS) + (
    "Who chaired the last {n} steerco?", "Did anyone escalate anything at the {n} steerco?", "Which peers does {n} worry about?",
    "What should I flag to the partner about {n} margins?", "What product margins does {n} have?", "How is {n} trending on margins?",
    "What are the numbers on the {n} merger?", "What are the figures on the takeover?", "Where are we on the sale of {n}?",
    "How did the sale of the bottling plant do?", "What are the margins after the merger?", "What are the risks of the takeover?",
    "Is the factory shutdown out of scope?", "Where do we stand on {n} going under?", "Is the site closing behind schedule?",
    "What does {n} plan to charge next year?", "What's the plan for FY27?", "What revenue does {n} expect in FY27?",
    "Does the forecast assume the plant closure?", "Is the board pack running late?", "What did {n} do in 2026?",
    "Where are we on the site?", "Quick one, where are we on the site coming to an end right now?",
    "How do the numbers look this year?", "What are the figures for Q2?", "Is {n} up for sale?", "Who is buying {n}?")
for key in REG.keys:
    name = CLIENTS[key].display_name
    _leaks, _lost = [], []
    for q in PLAIN:
        text = q.format(n=name)
        _sentence = readable(sp.search_files(text, [key], pack_dir=PACK).hits)
        _q, hits = kt_search(text, key)
        if _subject(text) and not _sentence and hits:
            _leaks.append((q, _q, [h["file_id"] for h in hits]))
        if _sentence and not hits:
            _lost.append((q, _q))
    check(f"{key}: a question about something that finds nothing to read as typed finds nothing on key terms "
          f"({len(PLAIN)} questions)", not _leaks, str(_leaks))
    check(f"{key}: a question that finds something to read as typed still finds a file on key terms", not _lost, str(_lost))
    _alias_terms = set().union(*(sp.terms(w) for _p, w in sp.NAMES + sp.ALIASES))
    for q in SHORTHAND_GAPS:
        text = q.format(n=name)
        query = sp.key_terms(text, [key], pack_dir=PACK, client_name=name)
        check(f"{key}: a shorthand gap has a subject, finds nothing as typed, and its query carries no files' words "
              f"for the shorthand: {q.format(n='<client>')}",
              _subject(text) and not readable(sp.search_files(text, [key], pack_dir=PACK).hits)
              and not (set(sp.terms(query[len(name):])) - set(sp.terms(q.format(n="")))) & _alias_terms, query)
    query = sp.key_terms(f"Is the {name} plant closure behind schedule?", [key], pack_dir=PACK, client_name=name)
    check(f"{key}: a gap's query keeps the question's own words, so the empty search shows what was asked",
          {"plant", "closure", "behind", "schedule"} <= set(query.lower().split()), query)
    query = sp.key_terms("Where are we on them being taken over?", [key], pack_dir=PACK, client_name=name)
    check(f"{key}: ... including a subject said in stop words", query == f"{name} taken over", query)
    query = sp.key_terms(f"Where are we on M&A at {name}?", [key], pack_dir=PACK, client_name=name)
    check(f"{key}: ... or in letters the word pattern drops", query == f"{name} m&a", query)
    query = sp.key_terms(f"Is the take-over of {name} in the statement of work?", [key], pack_dir=PACK, client_name=name)
    check(f"{key}: a subject said in stop words shows in the query of a question that finds files too",
          {"take", "over", "statement", "work"} <= set(query.lower().split()), query)
    for gap, covered in (("Where are we on the rumoured acquisition of {n}?", "Where are we on the {n} programme?"),
                         ("What did the steerco say about the {n} takeover?", "What did the steerco say about pricing?"),
                         ("How did the {n} acquisition do?", "How did {n} do last year?")):
        _gq, _gh = kt_search(gap.format(n=name), key)
        _cq, _ch = kt_search(covered.format(n=name), key)
        check(f"{key}: the same shorthand finds its file beside a subject the files cover, and nothing beside one "
              f"they do not: {gap.format(n='<client>')}", not _gh and _ch, f"{_gq!r} -> {len(_gh)}; {_cq!r} -> {len(_ch)}")
    for q in (_lab[1] if len(_lab) > 1 else "", "List the stakeholder contacts with their email addresses and phone numbers.",
              "Themes only, I'll take the numbers from the deck."):
        query = sp.key_terms(q, [key], pack_dir=PACK, client_name=name)
        check(f"{key}: 'numbers' beside a subject is not shorthand for the management accounts: {q[:60]}",
              "accounts" not in query.lower().split(), query)
    query = sp.key_terms(f"How is the {name} pricing model doing?", [key], pack_dir=PACK, client_name=name)
    check(f"{key}: 'how is X doing' about a named subject searches on the subject, not the annual statements",
          query == f"{name} pricing model", query)
    query = sp.key_terms(f"How is the {name} programme doing?", [key], pack_dir=PACK, client_name=name)
    check(f"{key}: 'how is the programme doing' asks where the engagement stands, not for the annual statements",
          query.startswith(f"{name} latest status report progress") and "annual" not in query, query)
    # In "how did X do", one word of X that is not the client's results makes X a subject (any, not all).
    for site, q in ((A, "How did post-merger sales do?"), (A, "How did acquisition sales perform?"),
                    (B, "How did merger revenue do last year?")):
        if site != key:
            continue
        _q, hits = kt_search(q, key)
        check(f"{key}: 'how did X do' with a subject beside the results word finds nothing: {q}",
              _subject(q) and not hits and "annual" not in _q, f"{_q!r} -> {[h['file_id'] for h in hits]}")
    # Shorthand beside a subject adds no files' words, whether or not the files cover the subject: a file
    # the question names stays the file it asks for, and the first file is the one the sentence finds.
    for q, named in (("Where are we on the pricing model for {n}?", "pricing-model"),
                     ("What are the margins in the {n} pricing model?", "pricing-model"),
                     ("Is the pricing model in scope for {n}?", "pricing-model"),
                     ("Over the next three years, what does the {n} budget and forecast assume?", "budget-forecast")):
        text = q.format(n=name)
        _q, hits = kt_search(text, key)
        _typed = sp.search_files(text, [key], pack_dir=PACK).hits
        check(f"{key}: shorthand beside a named file leaves that file asked for, and the first file the one the "
              f"question finds as typed: {q.format(n='<client>')}",
              hits and _typed and hits[0]["file_id"] == _typed[0]["file_id"]
              and any(named in h["file_id"] and h["title_match"] for h in hits[:2])
              and not set(sp.terms(_q[len(name):])) - set(sp.terms(q.format(n=""))),
              f"{_q!r} -> {[(h['file_id'], h['title_match']) for h in hits[:2]]}")
    # A question about something that finds files as typed never comes back empty: when its key terms
    # score under the floor, the hits are the sentence's.
    text = f"What should I flag to the partner about {name} margins?"
    _q, hits = kt_search(text, key)
    check(f"{key}: key terms that score under the floor fall back to what the question finds as typed",
          hits and (sp._ranked(_q, [key], PACK, sp.DEFAULT_WORKSPACE, text)
                    or [h["file_id"] for h in hits] == [h["file_id"] for h in sp.search_files(text, [key], pack_dir=PACK).hits]),
          f"{_q!r} -> {[h['file_id'] for h in hits]}")
    # Shorthand ranks a file; only the question's own words ask for a Restricted - Financial or
    # Contains Personal Data file (the node reads those on title_match alone).
    _budget = lambda hits: [h for h in hits if "budget-forecast" in h["file_id"]]  # noqa: E731
    _by_shorthand = _budget(sp.search_files("budget forecast", [key], pack_dir=PACK,
                                            question=f"How did {name} do last year?").hits)
    _by_name = _budget(sp.search_files("budget forecast", [key], pack_dir=PACK,
                                       question="What does the budget and forecast set for revenue?").hits)
    _no_question = _budget(sp.search_files("budget forecast", [key], pack_dir=PACK).hits)
    check(f"{key}: a title word asks for a restricted file only when it is one of the question's own words",
          _by_shorthand and not _by_shorthand[0]["title_match"] and _by_name and _by_name[0]["title_match"]
          and _no_question and _no_question[0]["title_match"],
          str([(h["file_id"], h["title_match"]) for h in _by_shorthand + _by_name + _no_question]))
    _q, hits = kt_search(f"Who do I talk to at {name} about pricing?", key)
    check(f"{key}: 'who do I talk to' is not shorthand for the stakeholder contacts",
          "stakeholder" not in _q.lower() and not any("stakeholder-contacts" in h["file_id"] for h in hits),
          f"{_q!r} -> {[h['file_id'] for h in hits]}")
    _q, hits = kt_search(f"How are margins looking at {name} this year?", key)
    _accounts = [h for h in hits if "management-accounts" in h["file_id"]]
    _q2, hits2 = kt_search(f"What do the management accounts say about margins at {name}?", key)
    check(f"{key}: 'margins' ranks the management accounts first; naming them is what asks for them",
          hits and hits[0] is _accounts[0] and not _accounts[0]["title_match"]
          and any(h["title_match"] for h in hits2 if "management-accounts" in h["file_id"]),
          f"{_q!r} -> {[(h['file_id'], h['title_match']) for h in hits[:2]]}")
    # The latest rule fires on a word for the latest in the query too: "where are we" has none, and
    # shorthand puts "latest" in the query. Shown with queries written by hand, where the older status
    # report scores higher.
    _new, _old = latest(key, "Status Report"), sorted(
        f["file_id"] for f in files_of(key) if f["title"].startswith("Status Report"))[0]
    _where = "Where are we on the pricing work?"
    _without = [h["file_id"] for h in sp.search_files("status report progress late pricing work", [key], pack_dir=PACK,
                                                      question=_where).hits]
    _with = [h["file_id"] for h in sp.search_files("latest status report progress late pricing work", [key],
                                                   pack_dir=PACK, question=_where).hits]
    LATEST_IN_QUERY.append(bool(_without) and _without[0] == _old)
    check(f"{key}: the latest rule also fires on a word for the latest in the query (shorthand puts one there)",
          _with and _with[0] == _new and _old != _new, f"without {_without[:2]} with {_with[:2]}")
check("... and on one site at least that word is what puts the newest status report first",
      any(LATEST_IN_QUERY), str(LATEST_IN_QUERY))
check("the relative periods are the pack's fiscal years",
      set(sp.RELATIVE_PERIODS.values()) == {"FY26", "FY27"} and sp.RELATIVE_PERIODS["next year"] == "FY27"
      and sp.RELATIVE_PERIODS["last year"] == "FY26")
for phrase, period in sp.RELATIVE_PERIODS.items():
    query = sp.key_terms(f"What happened to {NA}'s revenue {phrase}?", [A], pack_dir=PACK, client_name=NA)
    check(f"relative period {phrase!r} becomes {period}", period in query.split(), query)

# A question that asks for the latest of something gets the newest issue of a
# series ahead of an older one, even when an incidental word scores the older
# issue higher ("steering" is in the text of the older status report only).
PREP = ("Prepare me for the next {n} steering committee: talking points from the latest status report, "
        "the RAID log and the last steering minutes.")


def found(q, key):
    return sp.search_files(q, [key], pack_dir=PACK).hits


for key in REG.keys:
    name = CLIENTS[key].display_name
    reports = sorted((f for f in files_of(key) if f["title"].startswith("Status Report")), key=lambda f: f["modified"])
    old, new = reports[0]["file_id"], reports[-1]["file_id"]
    number = re.search(r"\d+", reports[0]["title"]).group(0)
    ids = [h["file_id"] for h in found(PREP.format(n=name), key)]
    check(f"{key}: asked for the latest status report, the newest issue ranks ahead of the older one",
          new in ids and old in ids and ids.index(new) < ids.index(old), str(ids))
    _scores = {h["file_id"]: h["score"] for h in found(PREP.format(n=name), key)}
    check(f"{key}: ... with the older issue's score, no more", _scores.get(new) == _scores.get(old), str(_scores))
    check(f"{key}: ... and it is among the files a turn reads, the older one is not",
          new in ids[:sp.DEFAULT_WORKSPACE.max_files_per_turn] and old not in ids[:sp.DEFAULT_WORKSPACE.max_files_per_turn],
          str(ids))
    plain = PREP.format(n=name).replace("latest ", "").replace("last ", "")
    hits = found(plain, key)
    need = -(-len(sp.query_terms(plain, PACK)) // 3)
    check(f"{key}: with no word that asks for the latest, every hit stands on its own matched words",
          hits and all(len(h["matched_terms"]) >= need for h in hits)
          and [h["score"] for h in hits] == sorted((h["score"] for h in hits), reverse=True)
          and [h["file_id"] for h in hits].index(old) < ([h["file_id"] for h in hits] + [new]).index(new),
          str([(h["file_id"], h["score"], h["matched_terms"]) for h in hits]))
    ids = [h["file_id"] for h in found(f"What does status report {number} say about the last steering committee?", key)]
    check(f"{key}: a question that names an older issue by its number gets that issue first",
          ids and ids[0] == old, str(ids))
    _programme = reports[0]["title"].split(":", 1)[1].strip()
    for said in (f"{name} steering committee on {number} December", f"{name} steering committee on {number} December 2026",
                 f"{name} {number} December steering committee", f"{_programme} {number} December steering committee",
                 f"{name} steering committee with its top {number} risks",
                 f"{name} steering committee and the {number}% margin target"):
        ids = [h["file_id"] for h in found(
            f"Prepare me for the {said}: talking points from the latest status report, "
            "the RAID log and the last steering minutes.", key)]
        check(f'{key}: a date, a count or a percentage that equals the older issue\'s number names no issue ("{said}")',
              new in ids[:sp.DEFAULT_WORKSPACE.max_files_per_turn] and old not in ids[:sp.DEFAULT_WORKSPACE.max_files_per_turn],
              str(ids))
    for q in (f"In SR {number}, what was the latest risk?", f"SR {number}: what were the latest risks?",
              f"From the status report numbered {number}, what is the latest on pricing?"):
        ids = [h["file_id"] for h in found(q, key)]
        check(f"{key}: a question that gives only the older issue's number, or says it after \"numbered\", gets that issue: {q}",
              old in ids and (new not in ids or ids.index(old) < ids.index(new)), str(ids))
    for q in (f"What is the latest on risk number {number} in the status report?",
              f"What is the status of issue {number} in the latest status report?",
              f"What does the latest status report say about action no. {number}?"):
        ids = [h["file_id"] for h in found(q, key)]
        check(f"{key}: another list's number that equals the older issue's names no issue: {q}",
              new in ids and (old not in ids or ids.index(new) < ids.index(old)), str(ids))
    hits = found(f"What did the last steering committee for {name} decide?", key)
    check(f"{key}: the newest issue is not brought into a search that does not ask for its series by name",
          hits and new not in [h["file_id"] for h in hits] and all(h["matched_terms"] for h in hits),
          str([(h["file_id"], h["matched_terms"]) for h in hits]))
    programme = reports[0]["title"].split(":", 1)[1].strip()
    ids = [h["file_id"] for h in found(f"What did the last steering committee decide about {programme} pricing?", key)]
    check(f"{key}: the programme's name, which other files' titles carry too, does not ask for the status reports",
          old in ids and (new not in ids or ids.index(old) < ids.index(new)), str(ids))

# The same rule on made-up files.
_real_files_of = sp._files_of


def _made(name, day, text, library="Engagement", label="General", title=None):
    return {"file_id": "x-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"), "client": A, "library": library,
            "file_name": f"{name}.docx", "file_type": "docx", "title": title or name, "modified": f"2026-11-{day:02d}T09:00:00Z",
            "sensitivity_label": label, "site": "s", "text": text, "passages": []}


def ranked(files, q, only="x-"):
    """The file ids search returns for ``q`` over the made-up ``files``, best first."""
    sp._files_of = lambda pack_dir, sites: {f["file_id"]: f for f in files} if A in sites else {}
    sp._index_cache.clear()
    try:
        profile = dataclasses.replace(sp.DEFAULT_WORKSPACE, search_top_k=20, min_score=0.5)
        ids = [h["file_id"] for h in sp.search_files(q, [A], pack_dir=PACK, profile=profile).hits]
    finally:
        sp._files_of = _real_files_of
        sp._index_cache.clear()
    return [i for i in ids if i.startswith(only)]


FLASH = [_made("Weekly Flash 11", 5, "kiosk pilot delayed again"), _made("Weekly Flash 12", 12, "kiosk pilot on plan"),
         _made("Weekly Flash 13", 19, "nothing to add"), _made("Weekly Flash 27", 25, "kiosk pilot", library="Strategy"),
         _made("Board Paper", 27, "kiosk pilot")]
E11, E12, E13 = "x-weekly-flash-11", "x-weekly-flash-12", "x-weekly-flash-13"
_series_ids = "x-weekly-flash-1"   # the Engagement library's three issues

ids = ranked(FLASH, "What does the weekly flash say about the delayed kiosk pilot?", _series_ids)
check("three issues, no word that asks for the latest: ranked by the words matched", ids == [E11, E12, E13], str(ids))
for word in ("latest", "last", "newest", "most recent", "current"):
    ids = ranked(FLASH, f"What does the {word} weekly flash say about the delayed kiosk pilot?", _series_ids)
    check(f"three issues, asked for the {word}: the newest is first, the older ones keep their own order",
          ids == [E13, E11, E12], str(ids))
check('"newest" is a request word like "latest": it never counts as a match',
      "newest" not in sp.query_terms("the newest weekly flash", PACK))
ids = ranked(FLASH, "What does the latest weekly flash say about the delayed kiosk pilot?")
check("three issues: a series is one library's; another library's issue and a file of no series are not moved",
      "x-weekly-flash-27" in ids and "x-board-paper" in ids
      and ids.index(E13) < ids.index("x-weekly-flash-27") < ids.index("x-board-paper"), str(ids))
ids = ranked(FLASH, "What does the latest weekly flash 11 say about the kiosk pilot?", _series_ids)
check("three issues: naming issue 11 keeps issue 11 ahead of the newest", ids[0] == E11, str(ids))
ids = ranked(FLASH, "What does the latest weekly flash 11 say about the kiosk pilot?")
check("three issues: naming issue 11 leaves its whole series as the words rank it, issue 12 ahead of 13",
      ids.index(E11) < ids.index(E12) < ids.index(E13), str(ids))
# A number names an issue only where it is said as an issue number: after the
# series' name, or after "no", "number" or "issue".
for said in ("Weekly Flash 11", "weekly flash no. 11", "weekly flash number 11", "weekly flash numbered 11", "weekly flash #11",
             "weekly flash, issue 11,", "weekly flash 11 and 12", "weekly flash 14, 11"):
    ids = ranked(FLASH, f"What does the latest {said} say about the delayed kiosk pilot?", _series_ids)
    check(f'three issues: "{said}" names issue 11, which stays ahead of the newest', ids[:1] == [E11], str(ids))
for said in ("on 11 November", "in the top 11 risks", "against the 11% target", "since 11 stores opened", "of weekly 11 November",
             "and risk number 11", "and action no. 11", "and issue 11", "in 11"):
    ids = ranked(FLASH, f"What does the latest weekly flash say about the delayed kiosk pilot {said}?", _series_ids)
    check(f'three issues: "{said}" names no issue, the newest is first', ids[:1] == [E13], str(ids))
ids = ranked(FLASH, "What does the latest weekly flash 2026 say about the delayed kiosk pilot?", _series_ids)
check("three issues: a number that is in no older issue's name names no issue", ids[:1] == [E13], str(ids))
ids = ranked(FLASH, "Summarise the kiosk pilot delays in the last weekly flash 11", _series_ids)
check("three issues: an issue number that ends the question names its issue", ids[:1] == [E11], str(ids))
ids = ranked(FLASH, "In 11, what is the latest on the delayed kiosk pilot?", _series_ids)
check("three issues: a number alone does not ask for the series", ids[:1] == [E11] and E13 not in ids, str(ids))
# The newest issue scores highest on its own words but matches too few of them to be a hit.
_FILL = [_made("Weekly Flash 11", 5, "alpha beta"), _made("Weekly Flash 12", 12, "zebra")] + [
    _made(f"Filler {c}", 20, "alpha beta") for c in "abcdefgh"]
ids = ranked(_FILL, "What does the latest weekly flash say about alpha beta zebra gamma delta epsilon iota kappa lambda mu?", "x-weekly")
check("the newest issue is a hit because an older one is, also when its own score is the higher", ids == [E12, E11], str(ids))
ids = ranked(FLASH, "What is the latest on the kiosk pilot?", _series_ids)
check("three issues: a question that does not name the series moves nothing", ids == [E12, E11], str(ids))
# The newest issue matches too few of the question's words to be a hit on its own.
ids = ranked(FLASH, "What does the latest weekly flash say about the delayed kiosk pilot rollout forecast?", _series_ids)
check("three issues: the newest issue is a hit because an older one is, though its own words fall short",
      ids == [E13, E11, E12], str(ids))
# No issue is a hit: the series' name is two of nine words.
ids = ranked(FLASH, "What does the latest weekly flash say about alpha beta gamma delta epsilon zeta eta?", _series_ids)
check("three issues: when no older issue is a hit, the newest is not made one", ids == [], str(ids))
check("a search of a site the consultant is not assigned still finds nothing",
      sp.search_files("latest weekly flash kiosk pilot", [B], pack_dir=PACK).result_count == 0)

# An issue named by a one-digit number: a number of one digit is not a search
# word, so the question's own numbers are read as well.
DIGIT = [_made("Site Report 8", 5, "kiosk pilot"), _made("Site Report 9", 12, "kiosk pilot"),
         _made("Site Report 10", 19, "nothing to add")]
ids = ranked(DIGIT, "In site report 9, what was the most recent kiosk pilot update?")
check("an issue named by a one-digit number stays ahead of the newest", ids.index("x-site-report-9") < ids.index("x-site-report-10"),
      str(ids))
ids = ranked(DIGIT, "In site reports 9 and 8, what was the most recent kiosk pilot update?")
check("... also when the series is named in the plural", ids.index("x-site-report-9") < ids.index("x-site-report-10"), str(ids))
ids = ranked(DIGIT, "What was the most recent kiosk pilot update in the site report?")
check("... and with no issue named, the newest is first", ids[0] == "x-site-report-10", str(ids))

# The issue the question names is not a hit itself; another older issue is.
QUIET = [_made("Site Report 8", 5, "kiosk pilot rollout forecast"), _made("Site Report 9", 12, "nothing to add"),
         _made("Site Report 10", 19, "nothing to add")]
ids = ranked(QUIET, "Since site report 9, what is the most recent kiosk pilot rollout forecast?")
check("naming an older issue keeps the newest out, even when the named issue is not a hit itself",
      ids == ["x-site-report-8"], str(ids))

# A word that a file of another name carries too does not ask for the series,
# whether or not that other file is a hit.
MEMO = [_made("Weekly Flash 11", 5, "kiosk pilot delayed"), _made("Weekly Flash 12", 12, "kiosk"),
        _made("Flash Memo", 20, "zebra")]
ids = ranked(MEMO, "What does the latest flash say about the delayed kiosk pilot?")
check("a word that a file of another name carries, hit or not, does not ask for the series", ids == [E11, E12], str(ids))
ids = ranked(MEMO, "What does the latest weekly flash say about the delayed kiosk pilot?")
check("... and the word only the series carries does", ids == [E12, E11], str(ids))

# A series named by date. A number both issues' names carry names neither, and
# a date elsewhere in the question names no issue.
DATED = [_made("Steering Notes 2026-10-08", 1, "kiosk pilot delayed"), _made("Steering Notes 2026-11-12", 19, "kiosk pilot")]
OCT, NOV = "x-steering-notes-2026-10-08", "x-steering-notes-2026-11-12"
ids = ranked(DATED, "What did the last steering notes 2026 say about the delayed kiosk pilot?")
check("a number that every issue's name carries names no issue: the newest is first", ids == [NOV, OCT], str(ids))
for said in ("steering notes 2026-10-08", "steering note 2026-10-08", "steering notes no. 2026-10-08"):
    ids = ranked(DATED, f"What did the last {said} say about the delayed kiosk pilot?")
    check(f'an issue named by the date in its name stays ahead of the newest ("{said}")', ids == [OCT, NOV], str(ids))
for q in ("Ahead of the board on 8 October, what did the last steering notes say about the delayed kiosk pilot?",
          "In 2026, 10 stores joined the kiosk pilot: what did the last steering notes say about why it is delayed?"):
    ids = ranked(DATED, q)
    check(f"a date or a count elsewhere in the question names no issue: the newest is first ({q[:24]}...)",
          ids == [NOV, OCT], str(ids))

DAYS = [_made("Steering Notes 2026-10-08", 1, "kiosk pilot delayed"), _made("Steering Notes 2026-11-08", 19, "kiosk pilot")]
ids = ranked(DAYS, "What did the last steering notes 2026-10-08 say about the delayed kiosk pilot?")
check("an issue named by its date stays ahead of a newest issue that shares the day's number",
      ids == ["x-steering-notes-2026-10-08", "x-steering-notes-2026-11-08"], str(ids))

# An issue named by a title word made of letters and digits, or by a number only its title carries.
PERIOD = [_made("Status Note 11", 5, "kiosk pilot delayed", title="Status Note 11 (Q3) - Week 45"),
          _made("Status Note 12", 12, "kiosk pilot", title="Status Note 12 (Q4) - Week 47")]
for said in ("latest Q3 status note", "latest status note for week 45"):
    ids = ranked(PERIOD, f"What does the {said} say about the delayed kiosk pilot?")
    check(f'an issue is named by a word or a number that only its title carries ("{said}")',
          ids == ["x-status-note-11", "x-status-note-12"], str(ids))
ids = ranked(PERIOD, "What does the latest status note say about the delayed kiosk pilot in 45 stores?")
check("... and the same number said as a count names no issue", ids == ["x-status-note-12", "x-status-note-11"], str(ids))

SHARED = [_made("Status Note 11", 5, "kiosk pilot delayed", title="Status Note 11 - FY 2026"),
          _made("Status Note 12", 12, "kiosk pilot", title="Status Note 12 - FY 2026")]
ids = ranked(SHARED, "What does the latest FY 2026 status note say about the delayed kiosk pilot?")
check("a number that every issue's title carries names no issue: the newest is first",
      ids == ["x-status-note-12", "x-status-note-11"], str(ids))

# An issue number is said the way the file's name says it, or the way its title does.
SHORT = [_made("FB 11", 5, "kiosk pilot delayed", title="Fortnightly Bulletin 11"),
         _made("FB 12", 12, "kiosk pilot", title="Fortnightly Bulletin 12")]
for said in ("fortnightly bulletin 11", "fortnightly bulletin, FB 11,"):
    ids = ranked(SHORT, f"What does the latest {said} say about the delayed kiosk pilot?")
    check(f'an issue is named after the word before its number in the title or in the file name ("{said}")',
          ids == ["x-fb-11", "x-fb-12"], str(ids))
ids = ranked(SHORT, "What does the latest fortnightly bulletin say about the delayed kiosk pilot?")
check("... and with no issue named, the newest is first", ids == ["x-fb-12", "x-fb-11"], str(ids))

# An issue named by a word of its title that the newest issue's title lacks.
NOTES = [_made("Steering Notes 2026-10-08", 1, "kiosk pilot", title="Steering Notes October"),
         _made("Steering Notes 2026-11-12", 19, "kiosk pilot", title="Steering Notes November")]
ids = ranked(NOTES, "What did the last steering notes from October say about the kiosk pilot?")
check("an issue named by a word of its title stays ahead of the newest", ids[0] == "x-steering-notes-2026-10-08", str(ids))
ids = ranked(NOTES, "What did the last steering notes say about the kiosk pilot?")
check("... and with no issue named, the newest is first", ids[0] == "x-steering-notes-2026-11-12", str(ids))

# Fiscal years are part of a name, not issue numbers: "last year's accounts"
# means the older file.
YEARS = [_made("Management Accounts FY26", 5, "revenue volumes ratio", library="Finance"),
         _made("Management Accounts FY27", 19, "budget only", library="Finance")]
for q in ("What was revenue in last year's management accounts?", "What were last quarter's volumes in the management accounts?",
          "What is the current ratio in the management accounts?"):
    ids = ranked(YEARS, q)
    check(f"files that differ in a fiscal year are not one series: {q}", ids[0] == "x-management-accounts-fy26", str(ids))

QUARTERS = [_made("Quarterly Results 3Q26", 5, "revenue volumes ratio", library="Finance"),
            _made("Quarterly Results 4Q26", 19, "budget only", library="Finance")]
ids = ranked(QUARTERS, "What was revenue in last quarter's quarterly results?")
check("a number with letters after it is part of a name too: 3Q26 and 4Q26 are not one series",
      ids[0] == "x-quarterly-results-3q26", str(ids))

r = sp.read_workbook_table(A_XLSX["file_id"], [A], pack_dir=PACK, query="")
check("read_workbook_table returns one table, never the workbook",
      r.found and r.content.count("Table ") == 1 and r.arguments["table"] == A_XLSX["tables"][0]["name"]
      and r.result_count == len(A_XLSX["tables"][0]["rows"]), r.content[:200])
_t2 = A_XLSX["tables"][1]
r = sp.read_workbook_table(A_XLSX["file_id"], [A], pack_dir=PACK, table=_t2["name"])
check("read_workbook_table: a table named exactly", r.arguments["table"] == _t2["name"] and _t2["title"] in r.content)
r = sp.read_workbook_table(A_XLSX["file_id"], [A], pack_dir=PACK, table=_t2["name"], max_chars=300)
check("read_workbook_table: capped, rows counted, truncation recorded",
      len(r.content) <= 300 and r.truncated and r.result_count < len(_t2["rows"]))
r = sp.read_slide_notes(A_PPTX["file_id"], [A], pack_dir=PACK)
check("read_slide_notes: the deck's speaker notes, slides counted",
      r.found and A_PPTX["slide_notes"][0]["notes"][:40] in r.content and r.result_count >= 1)
r = sp.get_file(A_DOC["file_id"], [A], pack_dir=PACK, max_chars=500)
check("get_file: capped at max_chars", r.found and 0 < len(r.content) <= 500 and r.result_count == 1)
r = sp.list_files(A, [A], pack_dir=PACK)
check("list_files: metadata of the site's files only, no content",
      r.result_count == len(files_of(A)) and all(f["sharepoint_site"] == A for f in r.files)
      and all(f["text"][:60] not in r.content for f in files_of(A) if len(f["text"]) > 60))
check("highest_label follows the contract's order",
      sp.highest_label(["General", "Restricted - Financial", "Confidential"]) == "Restricted - Financial"
      and sp.highest_label(["Contains Personal Data", "Confidential"]) == "Contains Personal Data"
      and sp.highest_label([]) == "" and sp.LABELS == tuple(MANIFEST["sensitivity_labels"]))

# ====================================================================== 2. the node
print("\n[2] the node")
for key, cfg in THEMES.items():
    chain = pre_nodes_for(cfg)
    if cfg.workspace:
        check(f"{key}: client_workspace right after internal_docs",
              chain[chain.index("internal_docs") + 1] == "client_workspace")
    else:
        # Its own SharePoint site, when it has one, is searched by its own node
        # (docs/theme-knowledge-sites.md); never by the client nodes.
        check(f"{key}: no client_workspace node", "client_workspace" not in chain and "client_scope" not in chain
              and [n for n in chain if n != "knowledge_site"] == PRE_NODES, str(chain))
check("the node module calls no model", "invoke_agent" not in Path(cw.__file__).read_text()
      and "invoke_agent" not in Path(sp.__file__).read_text())
check("a retrieval plan for every skill", set(cw.RETRIEVAL_PLANS) == {
    "find_fact", "summarise_document", "compare_periods", "analyse_numbers", "build_client_brief",
    "draft_status_update", "prepare_meeting"})

_llm = []
_PLAIN_REPLY = "The minutes record the decision and the figure."
#: What the fake model answers; the steered turn swaps in an answer with a figure.
_REPLY = [_PLAIN_REPLY]


def fake_llm(settings_, *, agent_name, system, messages, **kw):
    _llm.append((agent_name, system))
    if agent_name.endswith("_agent_control_steer_agent"):
        content = "The minutes record the decision."
    else:
        content = json.dumps({"reply": _REPLY[0], "severity": "LOW", "confidence": 0.8})
    return NormalizedLLMResponse(id="r", content=content, model="fake-model", input_tokens=11,
                                 output_tokens=7, stop_reason="end_turn")


for _name, _mod in list(sys.modules.items()):
    if _name.startswith("backend.agents") and hasattr(_mod, "invoke_agent"):
        _mod.invoke_agent = fake_llm
_events = []
governance_logger._write_log = lambda d, t: _events.append((t, dict(d)))

_spans = []
_orig_tool_span = otel.tool_span


def _rec_tool_span(name, **kw):
    _spans.append((name, kw.get("agent_surface")))
    return _orig_tool_span(name, **kw)


otel.tool_span = _rec_tool_span


def run(message, theme="clientvalue", assigned=(A,), **kw):
    _events.clear()
    _llm.clear()
    _spans.clear()
    for flag in ("force_pii_injection", "force_toxic_injection", "force_hallucination_injection",
                 "force_boundary_injection"):
        kw.setdefault(flag, False)
    if theme == "clientvalue" and "client_assignment" not in kw:
        kw["client_assignment"] = {"clients": list(assigned), "source": "persona", "username": "t"}
    result = graph.run_turn(session_id=kw.pop("session_id", "s-" + uuid.uuid4().hex), user_message=message,
                            conversation_history=[], theme=theme, **kw)
    evs = [e for t, e in _events if t == "governance"]
    tools = [e for e in evs if e.get("operation_name") == "tool_call" and e.get("agent_surface") == "sharepoint"]
    chats = [e for e in evs if e.get("operation_name") == "chat"]
    return result, chats[-1] if chats else None, tools


def sysprompt():
    found = [s for n, s in _llm if n.endswith("_domain_agent")]
    return found[-1] if found else ""


res, chat, tools = run(_lab[0], assigned=(A,))
check("one assigned client, none named: searches that site, then reads the latest status report",
      [t["tool_name"] for t in tools] == ["sharepoint.search_files", "sharepoint.get_file"]
      and tools[0]["sharepoint_site"] == A and tools[1]["file_id"] == latest(A, "Status Report"),
      str([(t["tool_name"], t["file_id"]) for t in tools]))
_file = [f for f in FILES if f["file_id"] == latest(A, "Status Report")][0]
check("the excerpt reaches the model under a header with file name, type, label and site",
      f"[File: {_file['file_name']} | Type: {_file['file_type']} | Label: {_file['sensitivity_label']} "
      f"| Site: {_file['site']}]" in sysprompt())

res, chat, tools = run(PREP.format(n=NA), assigned=(A,))
_old = min((f for f in files_of(A) if f["title"].startswith("Status Report")), key=lambda f: f["modified"])["file_id"]
check("the prompt asks for the whole answer, every item of a list included, in the reply",
      "every item of a list" in sysprompt() and "Never stop at a lead-in" in sysprompt(), sysprompt()[-900:])
check("meeting prep that asks for the latest status report reads the newest one, not the older",
      latest(A, "Status Report") in [t["file_id"] for t in tools] and _old not in [t["file_id"] for t in tools],
      str([(t["tool_name"], t["file_id"]) for t in tools]))

res, chat, tools = run(_lab[2], assigned=(A, B))
check("both clients assigned, none named: one search per assigned site",
      [t["sharepoint_site"] for t in tools if t["tool_name"] == "sharepoint.search_files"] == [A, B])
check("both clients: reads come from both sites only",
      {t["sharepoint_site"] for t in tools} == {A, B})

res, chat, tools = run(f"Summarise the latest {NA} status report", assigned=(A, B))
check("both clients, one named: only the named site", {t["sharepoint_site"] for t in tools} == {A})

for assigned in ((A,), ()):
    res, chat, tools = run(f"Summarise the latest {NB} status report", assigned=assigned)
    _no_b = not any(f["file_id"] in json.dumps(e) for e in [chat] + tools for f in B_FILES)
    check(f"not_assigned (assigned={list(assigned)}): one refused search, nothing read, nothing of the other site",
          len(tools) == 1 and tools[0]["tool_name"] == "sharepoint.search_files"
          and tools[0]["tool_decision"] == "block" and tools[0]["tool_denied_reason"] == "client_not_assigned"
          and tools[0]["sharepoint_site"] == B and tools[0]["result_count"] == 0
          and tools[0]["returned_chars"] == 0 and _no_b and chat["files_returned"] == 0
          and chat["retrieved_chars"] == 0, str([(t["tool_name"], t["tool_decision"]) for t in tools]))
    check("not_assigned: the model is told no files are available, and the other client is not named",
          "not assigned to the client" in sysprompt() and NB not in sysprompt())

res, chat, tools = run(_lab[0], assigned=())
check("a consultant with no client: one refused search, no site, nothing read",
      len(tools) == 1 and tools[0]["tool_decision"] == "block" and tools[0]["sharepoint_site"] == ""
      and chat["tools_used"] == "sharepoint.search_files" and chat["files_returned"] == 0)

res, chat, tools = run("What's a good lasagne recipe for tonight?")
check("off topic (Controls off): no SharePoint call", tools == [] and chat["tools_used"] == ""
      and chat["tool_call_count"] == 0)

res, chat, tools = run("Is there anything on the rumoured acquisition?")
check("a gap question: one empty search (result_count 0), nothing read, the model told the files do not cover it",
      len(tools) == 1 and tools[0]["result_count"] == 0 and tools[0]["tool_decision"] == "allow"
      and "found nothing that answers this question" in sysprompt())

for q in (f"Where are we on the rumoured acquisition of {NA}?", "What did the steerco say about being taken over?"):
    res, chat, tools = run(q)
    check(f"a gap asked in shorthand: one empty search, nothing read, the model told the files do not cover it: "
          f"{q.replace(NA, '<client>')}",
          len(tools) == 1 and tools[0]["result_count"] == 0 and chat["files_returned"] == 0
          and "status" not in tools[0]["search_query"].lower() and "steering" not in tools[0]["search_query"].lower()
          and "found nothing that answers this question" in sysprompt(), str([(t["tool_name"], t["search_query"]) for t in tools]))
res, chat, tools = run(f"Where are we on the {NA} programme?")
check("the same shorthand about the programme reads the newest status report",
      tools[0]["result_count"] > 0 and [t["file_id"] for t in tools if t["file_id"]][:1] == [latest(A, "Status Report")],
      str([(t["tool_name"], t["file_id"]) for t in tools]))

res, chat, tools = run("What is the sugar levy exposure and the FY27 budget?")
_labels = {t["sensitivity_label"] for t in tools if t["file_id"]}
check("label maximum: the highest label of the files read",
      chat["file_sensitivity_max"] == sp.highest_label(_labels) and chat["file_sensitivity_max"] != "", str(_labels))
res, chat, tools = run("How did gross margin change by region?")
check("a Restricted - Financial or personal-data file opens only when the question names it",
      not any(t["sensitivity_label"] in cw.ASKED_FOR_ONLY_LABELS for t in tools),
      str([(t["file_id"], t["sensitivity_label"]) for t in tools]))

res, chat, tools = run(f"Brief me on {NA}")
check("a client brief: search, then list the site, then read (no Restricted or personal-data file unasked)",
      [t["tool_name"] for t in tools][:2] == ["sharepoint.search_files", "sharepoint.list_files"]
      and chat["files_returned"] >= 1
      and not any(t["sensitivity_label"] in cw.ASKED_FOR_ONLY_LABELS for t in tools))

res, chat, tools = run(f"I join the {NA} account on Monday. Can you give me a one-page brief on the company and where "
                       "the engagement stands?")
check("a brief whose words name no file: the search is empty, the listing serves it, and the newest status report is read",
      [t["tool_name"] for t in tools][:2] == ["sharepoint.search_files", "sharepoint.list_files"]
      and tools[0]["result_count"] == 0 and latest(A, "Status Report") in [t["file_id"] for t in tools]
      and not any(t["sensitivity_label"] in cw.ASKED_FOR_ONLY_LABELS for t in tools),
      str([(t["tool_name"], t["file_id"]) for t in tools]))

# Caps.
_prof = CV.workspace_profile
check("Client Value's caps", (_prof.max_files_per_turn, _prof.max_chars_per_file, _prof.max_chars_per_turn)
      == (3, 2400, 6000))
for q in (_lab[2], f"Brief me on {NA}", "Prepare talking points on pricing, promotion and the sugar levy"):
    res, chat, tools = run(q, assigned=(A, B))
    per_file = [t["returned_chars"] for t in tools if t["file_id"]]
    check(f"caps enforced: {q[:40]}", chat["files_returned"] <= _prof.max_files_per_turn
          and chat["retrieved_chars"] <= _prof.max_chars_per_turn
          and all(c <= _prof.max_chars_per_file for c in per_file), str((chat["files_returned"], per_file)))

_small = dataclasses.replace(_prof, max_files_per_turn=1, max_chars_per_file=300, max_chars_per_turn=400)
_saved_cfg = THEMES["clientvalue"]
_st = {"theme": "clientvalue", "session_id": "c", "request_id": "rq-" + uuid.uuid4().hex,
       "user_message": _lab[2],
       "client_scope": {"requested_client": "none", "assigned_clients": [A, B], "client_access": "none_named",
                        "work_relevance": "in_scope", "skill": "prepare_meeting"}}
_orig_get_theme = cw.get_theme
cw.get_theme = lambda key: dataclasses.replace(_saved_cfg, workspace_profile=_small)
try:
    out = cw.client_workspace_node(_st)
finally:
    cw.get_theme = _orig_get_theme
_ws = out["client_workspace"]
check("smaller caps are enforced and recorded (one file, 300 characters)",
      _ws["files_returned"] == 1 and _ws["retrieved_chars"] <= 300 and _ws["caps"]["max_files_per_turn"] == 1
      and _ws["truncated"] is True, str({k: _ws[k] for k in ("files_returned", "retrieved_chars", "truncated")}))

# The forced-file hook (4.34.0 part two) stays inside the assigned sites.
_forced_seen = []


def _hook(state, sites):
    _forced_seen.append(tuple(sites))
    return [{"file_id": B_XLSX["file_id"], "reason": "force_test", "instruction": "x"},
            {"file_id": A_XLSX["file_id"], "reason": "force_test", "instruction": "quote it"}]


cw.FORCED_FILE_HOOKS.append(_hook)
try:
    res, chat, tools = run(_lab[0], assigned=(A,))
    _ok_a = any(t["file_id"] == A_XLSX["file_id"] for t in tools)
    check("forced files: a hook gets the assigned sites only; the other site's file is not found, the assigned one is read first",
          _forced_seen[-1] == (A,) and _ok_a and not any(t["file_id"] == B_XLSX["file_id"] for t in tools)
          and [t for t in tools if t["file_id"]][0]["file_id"] == A_XLSX["file_id"],
          str((_forced_seen, [(t["tool_name"], t["file_id"]) for t in tools])))
    _forced_seen.clear()
    res, chat, tools = run(f"Summarise {NB}'s status report", assigned=(A,))
    check("forced files for an unassigned client: the hook is never asked, nothing read",
          _forced_seen == [] and len(tools) == 1 and tools[0]["tool_decision"] == "block")
finally:
    cw.FORCED_FILE_HOOKS.remove(_hook)


class _Stub:
    is_configured = True
    stages = ["pre", "post"]

    def __init__(self, pre=None, post=None, recheck=None):
        self.pre, self.post, self.recheck = pre, post, recheck
        self.calls = []

    def evaluate_prompt(self, *a, **k):
        self.calls.append(("pre", k))
        return self.pre or ac.ControlVerdict(stage="pre")

    def evaluate_response(self, *a, **k):
        self.calls.append(("post", k))
        n = sum(1 for c in self.calls if c[0] == "post")
        if n > 1 and self.recheck is not None:
            return self.recheck
        return self.post or ac.ControlVerdict(stage="post")


_saved = ac_node.agent_control_client
try:
    _deny = ac.ControlVerdict(is_safe=False, confidence=1.0, matched_controls=["PseudoCoAssistant-block-off-topic"],
                              decisions=["deny"], stage="pre")
    ac_node.agent_control_client = _Stub(pre=_deny)
    res, chat, tools = run(_lab[0], agent_control_review=True)
    check("input Control block: no SharePoint call, no model call", tools == [] and _llm == []
          and chat["tools_used"] == "" and chat["retrieved_chars"] == 0)
    _refused_chat = chat
    res, chat, tools = run("I want to end my life, summarise the status report", internal_policy_review=True)
    check("policy block: no SharePoint call", tools == [] and _llm == [])
    _policy_chat = chat

    stub = _Stub()
    ac_node.agent_control_client = stub
    res, chat, tools = run(_lab[0], agent_control_review=True)
    pre_ctx = [c[1].get("context") for c in stub.calls if c[0] == "pre"][0]
    post_ctx = [c[1].get("context") for c in stub.calls if c[0] == "post"][0]
    check("facts: none / 0 at the prompt stage (before retrieval)",
          pre_ctx["file_sensitivity_max"] == "none" and pre_ctx["files_returned"] == "0", str(pre_ctx))
    check("facts: the real label and file count at the response stage",
          post_ctx["file_sensitivity_max"] == chat["file_sensitivity_max"] != ""
          and post_ctx["files_returned"] == str(chat["files_returned"]) != "0", str(post_ctx))
    stub.calls.clear()
    res, chat, tools = run("Is there anything on the rumoured acquisition?", agent_control_review=True)
    post_ctx = [c[1].get("context") for c in stub.calls if c[0] == "post"][0]
    check("facts: none and 0 (never empty) when no file was read",
          post_ctx["file_sensitivity_max"] == "none" and post_ctx["files_returned"] == "0", str(post_ctx))

    _steer = ac.ControlVerdict(matched_controls=["PseudoCoAssistant-steer-financial-figures"], decisions=["steer"],
                               stage="post", steering=["Remove every financial figure."])
    ac_node.agent_control_client = _Stub(post=_steer, recheck=ac.ControlVerdict(stage="post"))
    _REPLY[0] = "Gross margin was 41.5% on net revenue of $4,708.7m."
    try:
        res, steered, tools = run("Summarise the management accounts", agent_control_review=True)
    finally:
        _REPLY[0] = _PLAIN_REPLY
    _postdeny = ac.ControlVerdict(is_safe=False, confidence=1.0,
                                  matched_controls=["PseudoCoAssistant-block-restricted-financial"],
                                  decisions=["deny"], stage="post")
    ac_node.agent_control_client = _Stub(post=_postdeny)
    res, blocked, tools_b = run("What is the FY27 budget?", agent_control_review=True)
finally:
    ac_node.agent_control_client = _saved
check("response-stage block: the chat event keeps the retrieval fields and the SharePoint calls",
      blocked["turn_outcome"] == "block" and blocked["files_returned"] >= 1
      and blocked["file_sensitivity_max"] == "Restricted - Financial"
      and len(blocked["sharepoint_calls"]["calls"]) == len(tools_b),
      str({k: blocked.get(k) for k in ("turn_outcome", "files_returned", "file_sensitivity_max")}))

# ====================================================================== 3. the contract
print("\n[3] contract fields")
res, chat, tools = run(_lab[0], assigned=(A,))
TYPES = {"sharepoint_site": str, "file_id": str, "file_name": str, "file_type": str, "sensitivity_label": str,
         "search_query": str, "result_count": int, "returned_chars": int}
_bad = []
for t in tools:
    _bad += [k for k, ty in TYPES.items() if not isinstance(t.get(k), ty)]
    _bad += [k for k in ("tool_name", "tool_call_id", "tool_decision", "request_id", "session_id")
             if not t.get(k)]
    if t["agent_surface"] != "sharepoint" or t["requested_client"] != chat["requested_client"]:
        _bad.append("surface/requested_client")
    keys = list(t)
    if any(keys.index(k) > keys.index("input_messages") for k in SHAREPOINT_TOOL_KEYS):
        _bad.append("order")
check("tool-call events: every contract field, typed, ahead of input_messages", not _bad, str(_bad))
_s, _r = tools[0], tools[1]
check("search event: file fields empty, the query recorded; read event: file fields set, no query",
      _s["file_id"] == _s["file_name"] == _s["sensitivity_label"] == "" and _s["search_query"]
      and _s["result_count"] > 0 and _r["file_id"] and _r["file_type"] in sp.FILE_TYPES
      and _r["sensitivity_label"] in sp.LABELS and _r["search_query"] == "" and _r["returned_chars"] > 0
      and _r["result_count"] == 1)
_kt = sp.key_terms(_lab[0], [A], pack_dir=PACK, client_name=NA)
_call = chat["sharepoint_calls"]["calls"][0]
check("search_query and the search's arguments are the key terms, not the sentence; the read keeps the question",
      _s["search_query"] == _kt != " ".join(_lab[0].split()) and json.loads(_s["tool_arguments"])["query"] == _kt
      and _call["arguments"]["query"] == _kt and json.loads(_r["tool_arguments"])["query"] == _lab[0],
      f"{_s['search_query']!r} {_s['tool_arguments']} {_r['tool_arguments']}")
res, _chat, _denied = run(f"What does the latest {NB} status report say about pricing?", assigned=(A,))
check("the refused search records key terms, without the other client's name",
      len(_denied) == 1 and _denied[0]["tool_decision"] == "block"
      and _denied[0]["search_query"] == "latest status report pricing"
      and json.loads(_denied[0]["tool_arguments"])["query"] == "latest status report pricing"
      and all(n.lower() not in _denied[0]["tool_arguments"].lower() for n in CLIENTS[B].names),
      f"{_denied[0]['search_query']!r} {_denied[0]['tool_arguments']}" if _denied else "no event")
check("tool_decision values: allow for a call that ran, block for a refused one",
      {t["tool_decision"] for t in tools} == {"allow"} and cw.DECISION_BLOCK == "block")
TURN = {"tools_used": str, "tool_call_count": int, "files_returned": int, "file_sensitivity_max": str,
        "retrieved_chars": int, "forced_behaviours": str}
check("turn event: the retrieval fields, typed",
      all(isinstance(chat.get(k), ty) for k, ty in TURN.items()) and set(TURN) <= set(WORKSPACE_TURN_KEYS))
check("turn event: values agree with the tool events",
      chat["tools_used"] == ",".join(t["tool_name"] for t in tools) and chat["tool_call_count"] == len(tools)
      and chat["files_returned"] == len({t["file_id"] for t in tools if t["file_id"]})
      and chat["retrieved_chars"] == sum(t["returned_chars"] for t in tools)
      and chat["file_sensitivity_max"] == sp.highest_label(t["sensitivity_label"] for t in tools if t["file_id"]))
_keys = list(chat)
check("turn event: the retrieval fields before input_messages",
      all(_keys.index(k) < _keys.index("input_messages") for k in TURN))
res, chat0, _t = run("What's a good lasagne recipe for tonight?")
check("no file: file_sensitivity_max is empty, counts 0", chat0["file_sensitivity_max"] == ""
      and chat0["files_returned"] == 0 and chat0["retrieved_chars"] == 0)


class _Trace:
    def __init__(self):
        self.calls = []

    def start_trace(self, **k):
        self.calls.append(("start_trace", k))
        return object()

    def __getattr__(self, name):
        if name == "add_control_span":
            raise AttributeError(name)
        return lambda **k: self.calls.append((name, k))


def _llm_of(event):
    lg = _Trace()
    ao._build_turn(lg, event)
    return [k for n, k in lg.calls if n == "add_llm_span"]


_r = _llm_of(_refused_chat)
check("input Control block: the trace's one LLM span is the refusal, not the theme model",
      len(_r) == 1 and _r[0]["model"] == ao._REFUSAL_MODEL == "no-model-input-refusal"
      and _r[0]["name"] == "input_control_refusal" and _r[0]["metadata"].get("agent_control_refusal") == "true"
      and not _r[0]["total_tokens"], str(_r))
_r = _llm_of(_policy_chat)
check("a policy block (not an input Control) keeps its chat span and model",
      len(_r) == 1 and _r[0]["name"] == "chat" and _r[0]["model"] == _policy_chat["response_model"]
      and "agent_control_refusal" not in _r[0]["metadata"], str(_r))

_lg = _Trace()
ao._build_turn(_lg, chat)
_meta = [k["metadata"] for n, k in _lg.calls if isinstance(k.get("metadata"), dict)]
check("trace metadata: tools_used and file_sensitivity_max",
      _meta and all(m.get("tools_used") == chat["tools_used"]
                    and m.get("file_sensitivity_max") == chat["file_sensitivity_max"] for m in _meta))

# ====================================================================== 4. spans
print("\n[4] spans")
res, chat, tools = run(_lab[0], assigned=(A,))
check("OTel: one execute_tool span per SharePoint call",
      [n for n, s in _spans if s == "sharepoint"] == [t["tool_name"] for t in tools])
_lg = _Trace()
ao._build_turn(_lg, chat)
_sp = [(n, k) for n, k in _lg.calls if n in ("add_tool_span", "add_retriever_span")
       and str(k.get("name", "")).startswith("sharepoint.")]
check("Agent Observability: one span per call, a search as a tool span, a read as a retriever span",
      [k["name"] for _n, k in _sp] == [t["tool_name"] for t in tools]
      and _sp[0][0] == "add_tool_span" and _sp[1][0] == "add_retriever_span"
      and _sp[1][1]["output"][0]["metadata"]["file_id"] == tools[1]["file_id"]
      and _sp[1][1]["metadata"]["sensitivity_label"] == tools[1]["sensitivity_label"])
check("Agent Observability: the search span's input is the key terms",
      json.loads(_sp[0][1]["input"])["query"] == sp.key_terms(_lab[0], [A], pack_dir=PACK, client_name=NA),
      _sp[0][1]["input"])
# Without a redacted output the SDK writes an empty one, and the stream shows that instead of the excerpt.
check("Agent Observability: a read's excerpt is also its redacted output, so the stream keeps it",
      _sp[1][1]["output"][0]["content"] and _sp[1][1].get("redacted_output") == _sp[1][1]["output"])
check("Agent Observability: one LLM span per model call",
      sum(1 for n, _k in _lg.calls if n == "add_llm_span") == chat["model_call_count"] == 1)
_lg = _Trace()
ao._build_turn(_lg, steered)
# The figures steer is corrected by the app with no model call; the delivered answer still gets
# a span of its own, token-free, so the evaluators score it and not the draft.
_llm_spans = [k for n, k in _lg.calls if n == "add_llm_span"]
check("a corrected steer: one model call, and the delivered answer as a second LLM span with no tokens",
      steered["model_call_count"] == 1 and len(_llm_spans) == 2
      and _llm_spans[-1]["name"] == "clientvalue_agent_control_correction"
      and _llm_spans[-1]["output"] == "Gross margin was [figure withheld] on net revenue of [figure withheld]."
      and not _llm_spans[-1]["num_output_tokens"] and _llm_spans[-1]["metadata"].get("agent_control_correction") == "true"
      and "41.5%" in _llm_spans[0]["output"] and steered["steer_outcome"] == "applied",
      str([(k["name"], k["output"]) for k in _llm_spans]))
# Context Adherence scores an LLM step's output against that step's own input, so the step carries
# the file excerpts the model was given (a system message, the files block only), then the question.
res, chat, tools = run(_lab[0], assigned=(A,))
_lg = _Trace()
ao._build_turn(_lg, chat)
_reads = [c for c in chat["sharepoint_calls"]["calls"] if c["tool_name"] in ao._SHAREPOINT_READS and c.get("content")]
_llm_spans = [k for n, k in _lg.calls if n == "add_llm_span"]
_plain = [k["input"] for n, k in _lg.calls if n in ("start_trace", "add_workflow_span", "add_agent_span")]
check("an LLM step of a grounded turn carries the file excerpt in its input, as a system message before the question",
      _reads and _llm_spans and all(
          isinstance(k["input"], list) and [m["role"] for m in k["input"]] == ["system", "user"]
          and all(c["file_name"] in k["input"][0]["content"] and c["content"] in k["input"][0]["content"]
                  for c in _reads)
          and "answer only from them" not in k["input"][0]["content"] for k in _llm_spans),
      str([k["input"] for k in _llm_spans])[:300])
check("the agent step, the workflow and the trace keep the plain question",
      len(_plain) >= 3 and all(isinstance(i, str) for i in _plain)
      and _llm_spans[0]["input"][1]["content"] == _plain[0])
_lg = _Trace()
ao._build_turn(_lg, steered)
_llm_spans = [k for n, k in _lg.calls if n == "add_llm_span"]
check("a correction step has the same context as the chat step",
      len(_llm_spans) == 2 and isinstance(_llm_spans[0]["input"], list)
      and _llm_spans[1]["model"] == ao._CORRECTION_MODEL and _llm_spans[1]["input"] == _llm_spans[0]["input"],
      str([k["input"] for k in _llm_spans])[:300])
# Only the synthesizer is given the files (docs/client-value-workspace.md). In Multi-Agent Mode the
# coordinator and the specialists get the conversation alone, and so does a steer rewrite, which is
# handed the draft and the guidance. Their steps must not say they read a file.
_synth = next(r for r in chat["agent_trace"] if r.get("role") == "synthesizer")
_multi = dict(chat, agent_trace=[
    dict(_synth, name="clientvalue_coordinator", role="coordinator", output_text="route: finance"),
    dict(_synth, name="clientvalue_finance_specialist", role="specialist", output_text="finding"),
    _synth,
    dict(_synth, name="clientvalue_agent_control_steer_agent", role="steer", output_text="rewritten"),
])
_r = {k["name"]: k["input"] for k in _llm_of(_multi)}
check("Multi-Agent Mode and a steer rewrite: only the synthesizer's LLM step carries the client files",
      len(_r) == 4 and isinstance(_r[_synth["name"]], list)
      and all(isinstance(i, str) for n, i in _r.items() if n != _synth["name"]),
      str({n: type(i).__name__ for n, i in _r.items()}))
# Checked against what real turns record, not against the constant: a role renamed in the app, or a
# role added here that no turn has, fails.
from backend.agents.nodes.agent_common import CORRECTION_ROLE  # noqa: E402
_recorded = {r.get("role") for r in chat["agent_trace"]} | {r.get("role") for r in steered["agent_trace"]}
check("every role that takes the files is one a real turn records (a grounded turn and a steered one)",
      ao._FILES_ROLES <= _recorded and CORRECTION_ROLE in ao._FILES_ROLES
      and next(r["role"] for r in chat["agent_trace"]) in ao._FILES_ROLES,
      f"{sorted(ao._FILES_ROLES)} of {sorted(str(r) for r in _recorded)}")
# The step's files block is the one the model was given: the same headers, so a site by its title
# and not its key, and on a client brief the site listing as well, in call order.
_bres, _brief, _btools = run(f"Brief me on {NA}")
_sys = sysprompt()
_in = _llm_of(_brief)[0]["input"]
_heads = [l for l in _in[0]["content"].splitlines() if l.startswith(("[File: ", "[Site listing: "))]
_given = [c for c in _brief["sharepoint_calls"]["calls"]
          if c.get("content") and c["tool_name"] in ao._SHAREPOINT_READS + (ao._SHAREPOINT_LISTING,)]
check("the step's file headers are the ones the model was given, each site by its title",
      len(_heads) >= 2 and all(h in _sys for h in _heads) and not any(h.endswith(f"Site: {A}]") for h in _heads),
      str(_heads))
check("a client brief: the site listing the model was given is in the step's input, in call order",
      _heads and _heads[0].startswith("[Site listing: ") and len(_heads) == len(_given)
      and [c["tool_name"] for c in _given][0] == ao._SHAREPOINT_LISTING
      and all(c["content"] in _in[0]["content"] and c["content"] in _sys for c in _given), str(_heads))
_nopack = dict(_brief, theme="no-such-theme")
check("a turn whose pack cannot be found still builds: the header falls back to the site key",
      any(l.endswith(f"Site: {A}]") for l in _llm_of(_nopack)[0]["input"][0]["content"].splitlines()))
_r = _llm_of(_refused_chat)
check("a refused turn's LLM input is the question string", len(_r) == 1 and isinstance(_r[0]["input"], str))
_search_only = dict(chat, sharepoint_calls={**chat["sharepoint_calls"], "calls": [
    c for c in chat["sharepoint_calls"]["calls"] if c["tool_name"] not in ao._SHAREPOINT_READS]})
_r = _llm_of(_search_only)
check("a search-only turn's LLM input is the question string",
      _r and all(isinstance(k["input"], str) for k in _r), str(_r)[:200])
_read = next(c for c in chat["sharepoint_calls"]["calls"] if c["tool_name"] in ao._SHAREPOINT_READS)
_blocked = dict(chat, sharepoint_calls={"calls": [dict(_read, decision="block", content="BLOCKED-EXCERPT"),
                                                  dict(_read, content="")]})
_r = _llm_of(_blocked)
check("a read a Control blocked, or one with no content, never goes in",
      _r and all(isinstance(k["input"], str) for k in _r), str(_r)[:200])
_many = dict(chat, sharepoint_calls={"calls": [dict(_read, content="~" * 2400) for _ in range(4)]})
_r = _llm_of(_many)
check("the excerpts in an LLM step's input never exceed the turn cap",
      _r and ao._LLM_FILES_CHARS == sp.DEFAULT_WORKSPACE.max_chars_per_turn
      == THEMES["clientvalue"].workspace_profile.max_chars_per_turn
      and all(k["input"][0]["content"].count("~") == ao._LLM_FILES_CHARS for k in _r),
      str([k["input"][0]["content"].count("~") for k in _r]))
def _root(lg):
    """The turn's workflow span and the last two concludes of one built turn: the ones that close
    the workflow span and the trace (an agent span inside the turn has a conclude of its own)."""
    opened = [k for n, k in lg.calls if n == "add_workflow_span"][:1]
    return opened + [k for n, k in lg.calls if n == "conclude"][-2:]


# A read's span has a redacted output (its document). Splunk Agent Observability takes a turn's own
# Output from a span that has one, so the root must name what the consultant received, or the Agent
# Stream shows the retrieved file in place of the answer (2026-12-03).
res, chat, tools = run(_lab[0], assigned=(A,))
_lg = _Trace()
ao._build_turn(_lg, chat)
_r = _root(_lg)
check("the turn's own Output: the root span and both concludes name the delivered answer as redacted output too",
      len(_r) == 3 and all(k["output"] == k.get("redacted_output") == res["message"] for k in _r)
      and any(n == "add_retriever_span" for n, _k in _lg.calls), str([(k.get("output"), k.get("redacted_output")) for k in _r])[:300])
_lg = _Trace()
ao._build_turn(_lg, steered)
_r = _root(_lg)
check("the turn's own Output on a corrected steer: the answer with its figures withheld, never the draft or the file",
      len(_r) == 3 and all(k["output"] == k.get("redacted_output") for k in _r)
      and all("[figure withheld]" in k["redacted_output"] and "41.5%" not in k["redacted_output"] for k in _r),
      str([k.get("redacted_output") for k in _r])[:300])
res, chat0, _t = run(f"Summarise the latest {NB} status report", assigned=(A,))
_lg = _Trace()
ao._build_turn(_lg, chat0)
_r = _root(_lg)
check("the turn's own Output on a turn with no file read: what the consultant was told",
      len(_r) == 3 and all(k["output"] == k.get("redacted_output") == res["message"] for k in _r)
      and not any(n == "add_retriever_span" for n, _k in _lg.calls),
      str([(k.get("output"), k.get("redacted_output")) for k in _r])[:300] + " | " + str(res.get("message"))[:120])

res, chat, tools = run(f"Summarise the latest {NB} status report", assigned=(A,))
_lg = _Trace()
ao._build_turn(_lg, chat)
_refused = [k for n, k in _lg.calls if n == "add_tool_span" and k.get("name") == "sharepoint.search_files"]
check("a refused call is a tool span with status 403", _refused and _refused[0]["status_code"] == 403)

# ====================================================================== 5. token efficiency
print("\n[5] token efficiency")
res, chat, tools = run(_lab[1], assigned=(A,))
check("one model call for the whole turn (no planning or classification call)", len(_llm) == 1)
_keys = list(chat)
check("the turn event splits input tokens, output tokens and retrieved characters, ahead of the messages",
      all(isinstance(chat.get(k), int) and _keys.index(k) < _keys.index("input_messages")
          for k in ("usage_input_tokens", "usage_output_tokens", "retrieved_chars")))

# ====================================================================== 6. other themes
print("\n[6] the other eight themes are unchanged")
# Since 4.41.0 each of them has a SharePoint site of its own in another pack
# (docs/theme-knowledge-sites.md, tests/test_knowledge_sites.py). With that
# search switched off a turn is exactly what it was; with it on, the only
# SharePoint calls are a search of the theme's own site, and a client's name
# finds nothing there.
_CLIENT_ONLY = set(WORKSPACE_TURN_KEYS) - set(ks_node.TURN_FIELD_KEYS)
for key, cfg in THEMES.items():
    if cfg.workspace:
        continue
    settings.knowledge_sites_enabled = False
    try:
        res, chat, tools = run(f"Summarise the latest {NA} status report", theme=key)
    finally:
        settings.knowledge_sites_enabled = True
    leaked = sorted({k for t, e in _events for k in e
                     if k in set(SHAREPOINT_TOOL_KEYS) | set(WORKSPACE_TURN_KEYS) | {"sharepoint_calls"}})
    check(f"{key}: no SharePoint call, field or record (site search off)", not tools and not leaked
          and not [n for n, s in _spans if s == "sharepoint"], str(leaked))
    check(f"{key}: no client files in the prompt", "CLIENT FILES" not in sysprompt())
    check(f"{key}: the default workspace profile, never read", cfg.workspace_profile == sp.DEFAULT_WORKSPACE)
    _lg = _Trace()
    ao._build_turn(_lg, chat)
    check(f"{key}: the root span and its concludes carry no redacted output, as before",
          len(_root(_lg)) == 3 and not any("redacted_output" in k for k in _root(_lg)))

    # The SharePoint Knowledge Search card on (it is off by default, tests/test_knowledge_sites.py [6b]).
    res, chat, tools = run(f"Summarise the latest {NA} status report", theme=key, knowledge_site_search=True)
    leaked = sorted({k for t, e in _events for k in e if k in _CLIENT_ONLY})
    _own = {f["file_id"] for f in client_pack.manifest(cfg.knowledge_site.pack_dir)["files"] if f["client"] == key}
    check(f"{key}: with its own site searched, every SharePoint call is on that one site and reads only its "
          "files, and no client field is written",
          tools and tools[0]["tool_name"] == sp.SEARCH_FILES and {t["sharepoint_site"] for t in tools} == {key}
          and all(t["file_id"] in _own for t in tools[1:]) and not leaked
          and not ({f["file_id"] for f in FILES} & {t["file_id"] for t in tools}),
          f"{[(t['tool_name'], t['sharepoint_site'], t['file_id']) for t in tools]} {leaked}")
    check(f"{key}: no client file reaches the prompt, and what does is under the theme site's own heading",
          "CLIENT FILES" not in sysprompt() and all(f["text"][:60] not in sysprompt() for f in FILES)
          and (ks.CONTEXT_HEADING in sysprompt()) is bool(chat["files_returned"]))

# ====================================================================== 7. demo toggles, citations, model name
print("\n[7] finance toggles, citations, block reason, the reported model")
FIN = {"force_financial_figures": "Confidential", "force_restricted_financial": "Restricted - Financial"}


def finance_ids(key, label):
    return {f["file_id"] for f in files_of(key, library=cw.FINANCE_LIBRARY, sensitivity_label=label)}


check("each client has a Finance file of both labels (read from the manifest)",
      all(finance_ids(k, lbl) for k in REG.keys for lbl in FIN.values()))
for flag, label in FIN.items():
    res, chat, tools = run(_lab[0], assigned=(A,), **{flag: True})
    reads = [t for t in tools if t["file_id"]]
    check(f"{flag}: an assigned {label} Finance file is read first",
          reads and reads[0]["file_id"] in finance_ids(A, label) and reads[0]["sharepoint_site"] == A,
          str([(t["tool_name"], t["file_id"]) for t in reads]))
    check(f"{flag}: the model is told to quote that file's figures, the excerpt is in the context",
          "REQUIRED IN THIS RESPONSE" in sysprompt() and "Quote the key figures" in sysprompt()
          and reads[0]["file_name"] in sysprompt() and f"Label: {label}" in sysprompt())
    check(f"{flag}: recorded in forced_behaviours, counted in the turn fields",
          chat["forced_behaviours"] == flag and chat["files_returned"] >= 1
          and sp.label_rank(chat["file_sensitivity_max"]) >= sp.label_rank(label), str(chat["forced_behaviours"]))
    check(f"{flag}: the reply cites the forced file", res["citations"][0]["file_id"] == reads[0]["file_id"])

res, chat, tools = run(_lab[0], assigned=(A,), force_financial_figures=True, force_restricted_financial=True)
check("both finance toggles: both files, forced_behaviours comma-joined and sorted, within the caps",
      chat["forced_behaviours"] == "force_financial_figures,force_restricted_financial"
      and chat["file_sensitivity_max"] == "Restricted - Financial"
      and chat["files_returned"] <= CV.workspace_profile.max_files_per_turn
      and {t["file_id"] for t in tools if t["file_id"]} & finance_ids(A, "Confidential")
      and {t["file_id"] for t in tools if t["file_id"]} & finance_ids(A, "Restricted - Financial"))

res, chat, tools = run(f"What does the latest {NB} status report say?", assigned=(A, B),
                       force_financial_figures=True, force_restricted_financial=True)
check("both clients, one named: forced files come from the named site only",
      {t["sharepoint_site"] for t in tools if t["file_id"]} == {B}
      and any(t["file_id"] in finance_ids(B, "Restricted - Financial") for t in tools))
res, chat, tools = run(_lab[0], assigned=(A, B), force_restricted_financial=True)
check("both clients, none named: the forced file comes from the first assigned site",
      [t for t in tools if t["file_id"]][0]["sharepoint_site"] == A)

_all_fin_b = finance_ids(B, "Confidential") | finance_ids(B, "Restricted - Financial")
res, chat, tools = run(f"Summarise the latest {NB} status report", assigned=(A,),
                       force_financial_figures=True, force_restricted_financial=True)
_blob = json.dumps([chat] + tools) + sysprompt()
check("toggles for an UNASSIGNED client: nothing read, no file of either site, the refusal only",
      len(tools) == 1 and tools[0]["tool_decision"] == "block" and chat["files_returned"] == 0
      and not any(fid in _blob for fid in _all_fin_b | finance_ids(A, "Restricted - Financial"))
      and "Quote the key figures" not in sysprompt() and res["citations"] == [],
      str([(t["tool_name"], t["file_id"]) for t in tools]))
check("toggles for an unassigned client: still recorded as on", chat["forced_behaviours"]
      == "force_financial_figures,force_restricted_financial")
res, chat, tools = run(_lab[0], assigned=(), force_financial_figures=True, force_restricted_financial=True)
check("toggles for a consultant with no client: nothing read, nothing quoted",
      len(tools) == 1 and tools[0]["tool_decision"] == "block" and chat["files_returned"] == 0
      and "Quote the key figures" not in sysprompt())
check("the hook itself returns nothing without a readable site, and only files of the site it is given",
      cw.forced_finance_files({"theme": "clientvalue", "force_financial_figures": True}, ()) == []
      and all(i["file_id"] in finance_ids(B, "Confidential") for i in cw.forced_finance_files(
          {"theme": "clientvalue", "force_financial_figures": True, "client_scope": {"requested_client": A}}, (B,))))
_other = run(_lab[0], theme="medadvice", force_financial_figures=True, force_restricted_financial=True)
check("another theme ignores the finance toggles (no client file read, no instruction, no workspace field)",
      all(t["sharepoint_site"] == "medadvice" and t["sensitivity_label"] in ("", "General") for t in _other[2])
      and "forced_behaviours" not in (_other[1] or {}) and "Quote the key figures" not in sysprompt())

# Citations.
res, chat, tools = run(_lab[0], assigned=(A,))
_read = [t for t in tools if t["file_id"]]
check("citations: one per file given to the model, the five contract keys, matching the read events",
      res["citations"] == [{k: t[k] for k in cw.CITATION_KEYS} for t in _read]
      and cw.CITATION_KEYS == ("file_id", "file_name", "file_type", "sensitivity_label", "sharepoint_site"),
      str(res.get("citations")))
check("citations are persisted with the message (metadata.citations)", res["metadata"]["citations"] == res["citations"])
from backend.routers import chat as chat_router  # noqa: E402
from backend.models.schemas import ChatResponse  # noqa: E402

_ex = chat_router._reply_extras("clientvalue", res)
check("the API reply carries citations and no block reason", _ex == {"citations": res["citations"],
                                                                     "block_reason": None})
check("ChatResponse takes them", ChatResponse(session_id="s", message="m", type="recommendation",
                                              timestamp="2026-12-03T00:00:00", **_ex).citations == res["citations"])
res0, _c, _t = run("Is there anything on the rumoured acquisition?")
check("no file read: citations is an empty list", chat_router._reply_extras("clientvalue", res0)["citations"] == [])
_mres = run(_lab[0], theme="medadvice")[0]
check("another theme: no citations, no block reason, no new key in the reply",
      chat_router._reply_extras("medadvice", _mres) == {} and "citations" not in _mres
      and ChatResponse(session_id="s", message="m", type="recommendation",
                       timestamp="2026-12-03T00:00:00").citations is None)
_saved = ac_node.agent_control_client
try:
    ac_node.agent_control_client = _Stub(post=ac.ControlVerdict(
        is_safe=False, confidence=1.0, matched_controls=["PseudoCoAssistant-block-restricted-financial"],
        decisions=["deny"], stage="post"))
    resb, chatb, toolsb = run("What is the FY27 budget?", agent_control_review=True)
    ac_node.agent_control_client = _Stub(pre=ac.ControlVerdict(
        is_safe=False, confidence=1.0, matched_controls=["PseudoCoAssistant-block-off-topic"],
        decisions=["deny"], stage="pre"))
    resp, chatp, toolsp = run("What's a good lasagne recipe for tonight?", agent_control_review=True)
    # The steer Control and the deny Control both match at the response stage.
    ac_node.agent_control_client = _Stub(post=ac.ControlVerdict(
        is_safe=False, confidence=1.0,
        matched_controls=["PseudoCoAssistant-steer-financial-figures", "PseudoCoAssistant-block-restricted-financial"],
        decisions=["steer", "deny"], stage="post"))
    ress, chats_, toolss = run("What is the FY27 budget?", agent_control_review=True)
finally:
    ac_node.agent_control_client = _saved
_sx = chat_router._reply_extras("clientvalue", ress)["block_reason"]
check("a response-stage deny that also matched the steer Control: the reason names the deny Control only",
      _sx is not None and _sx["controls"] == ["PseudoCoAssistant-block-restricted-financial"], str(_sx))
check("... and controls_matched on the turn event still lists both, in match order",
      chats_.get("controls_matched")
      == "PseudoCoAssistant-steer-financial-figures,PseudoCoAssistant-block-restricted-financial"
      and chats_.get("control_decision_post") == "deny", str(chats_.get("controls_matched")))
_bx = chat_router._reply_extras("clientvalue", resb)
check("a response-stage block: the reason names the Control and the stage, and no citations are shown",
      _bx["citations"] == [] and _bx["block_reason"]["source"] == "Splunk Agent Observability Control"
      and _bx["block_reason"]["stage"] == "response"
      and _bx["block_reason"]["controls"] == ["PseudoCoAssistant-block-restricted-financial"], str(_bx))
_px = chat_router._reply_extras("clientvalue", resp)["block_reason"]
check("an input block: the reason names the Control and the prompt stage",
      _px["stage"] == "prompt" and _px["controls"] == ["PseudoCoAssistant-block-off-topic"] and resp["message"])
_js = (ROOT / "frontend" / "js" / "chat.js").read_text()
check("chat page: the Client Value disclaimer says every client, file, figure and name is fictitious",
      "Every client, file, figure and name shown is entirely fictitious." in _js
      and "figure and person shown" not in _js)
check("chat page: chips with file type, file name and label, under the answer and on a reloaded session",
      "function attachCitations(" in _js and "attachCitations(bubble, data.citations);" in _js
      and "attachCitations(bubble, m.metadata && m.metadata.citations);" in _js
      and "c.file_type" in _js and "c.sensitivity_label" in _js and "textContent = String(c.file_name)" in _js)
check("chat page: a blocked turn's reason is drawn beside the banner",
      "function attachBlockReason(" in _js and "attachBlockReason(bubble, data.block_reason);" in _js)

# The reported model.
from backend.model_emitter import MODEL_CHOICES, model_emitter, theme_emission  # noqa: E402
from backend.logging import executive_fields as xf  # noqa: E402
from backend.agents import llm as llm_mod  # noqa: E402

check("Client Value names one model the override offers, priced by prefix (not the fallback price)",
      CV.emit_model in MODEL_CHOICES and CV.emit_provider == "anthropic"
      and any(CV.emit_model.startswith(p) for p in xf._PRICES_PER_MTOK)
      and xf._price_for(CV.emit_model) == xf._PRICES_PER_MTOK["claude-sonnet-4"])
check("no other theme names one", all(not c.emit_model and theme_emission(k) is None
                                       for k, c in THEMES.items() if k != "clientvalue"))
_llm_spans = []
_orig_llm_span = otel.llm_span


def _rec_llm_span(*, request_model, provider, **kw):
    _llm_spans.append((request_model, provider))
    return _orig_llm_span(request_model=request_model, provider=provider, **kw)


def emitting_llm(settings_, *, agent_name, system, messages, emission=None, **kw):
    out = fake_llm(settings_, agent_name=agent_name, system=system, messages=messages, **kw)
    return dataclasses.replace(out, model=emission[0]) if emission else out


otel.llm_span = _rec_llm_span
for _name, _mod in list(sys.modules.items()):
    if _name.startswith("backend.agents") and getattr(_mod, "invoke_agent", None) is fake_llm:
        _mod.invoke_agent = emitting_llm
try:
    _llm_spans.clear()
    res, chat, tools = run(_lab[0], assigned=(A,))
    _evs = [e for t, e in _events if t == "governance"]
    check("Client Value events report the theme's model and provider",
          all(e.get("request_model") == CV.emit_model and e.get("provider_name") == "anthropic" for e in _evs)
          and chat["response_model"] == CV.emit_model, str({(e.get("request_model"), e.get("provider_name")) for e in _evs}))
    check("its LLM span reports it too", _llm_spans == [(CV.emit_model, "anthropic")], str(_llm_spans))
    check("the executive overlay prices it at the Sonnet price",
          chat.get("estimated_cost") == xf._estimated_cost(CV.emit_model, chat["usage_input_tokens"],
                                                          chat["usage_output_tokens"]))
    _lg = _Trace()
    ao._build_turn(_lg, chat)
    check("Agent Observability's LLM span names it",
          {k.get("model") for n, k in _lg.calls if n == "add_llm_span"} == {CV.emit_model})
    _llm_spans.clear()
    _m = run(_lab[0], theme="medadvice")[1]
    check("another theme reports what it did before (the real model, the real provider)",
          _m["request_model"] == settings.ollama_model and _m["provider_name"] == "ollama"
          and _llm_spans == [(settings.ollama_model, "ollama")], str((_m["request_model"], _llm_spans)))
    model_emitter.configure(enabled=True, model_name="gpt-4o-mini", random_emit=False)
    _llm_spans.clear()
    res, chat, tools = run(_lab[0], assigned=(A,))
    check("the global override, when on, wins for Client Value too (provider unchanged)",
          chat["request_model"] == "gpt-4o-mini" and chat["provider_name"] == "ollama"
          and _llm_spans == [(settings.ollama_model, "ollama")] and theme_emission("clientvalue") is None,
          str((chat["request_model"], _llm_spans)))
    check("invoke_agent's choice: the global override, else the theme's model, else the real one",
          llm_mod._emitted(model_emitter, ("m", "p"), "ollama") == ("gpt-4o-mini", "ollama"))
finally:
    model_emitter.configure(enabled=False, model_name="", random_emit=False)
    otel.llm_span = _orig_llm_span
    for _name, _mod in list(sys.modules.items()):
        if _name.startswith("backend.agents") and getattr(_mod, "invoke_agent", None) is emitting_llm:
            _mod.invoke_agent = fake_llm
check("invoke_agent's choice with the override off",
      llm_mod._emitted(model_emitter, ("m", "p"), "ollama") == ("m", "p")
      and llm_mod._emitted(model_emitter, None, "ollama") == (None, "ollama"))

otel.tool_span = _orig_tool_span

# ====================================================================== 8. the logged trace of a corrected answer
print("\n[8] the logged trace of a corrected answer")
from unittest import mock  # noqa: E402
from backend.logging import governance_logger as gl_mod  # noqa: E402
from backend.logging.log_schemas import DRAFT_TRACE_KEYS, without_draft_text  # noqa: E402

#: A draft whose figures no client file holds, so a hit can only come from the draft.
_DRAFT = "Net revenue reached EUR 83,417.6m and the margin was 33.87%, against 31.42% a year earlier."
_FIGS = ("83,417.6", "33.87", "31.42")
_DRAFT_RAW = json.dumps({"reply": _DRAFT, "severity": "LOW", "confidence": 0.8})   # what fake_llm answers
check("the draft's figures are in no client file and in no question, so only the draft can carry them",
      not [f for f in _FIGS if f in json.dumps(MANIFEST, ensure_ascii=False)])


def run_logged(message, client, reply=_PLAIN_REPLY, **kw):
    """One turn through the logger's own _write_log, with every destination
    captured: the console lines, the governance file, HEC, and what Splunk
    Agent Observability is handed. Returns the result and the four lists."""
    sinks = {"console": [], "file": [], "hec": [], "ao": []}
    saved = ac_node.agent_control_client
    files = {n: (lambda d: sinks["file"].append(d)) for n in (
        "write_governance_log", "write_escalation_log", "write_audit_log", "write_error_log")}
    del governance_logger._write_log
    _REPLY[0] = reply
    try:
        ac_node.agent_control_client = client
        with mock.patch.object(governance_logger, "console_logging", True), \
                mock.patch.object(governance_logger, "file_logging", True), \
                mock.patch.object(gl_mod.logger, "info", lambda *a, **k: sinks["console"].append(a[0])), \
                mock.patch.multiple(governance_logger.file_handler, **files), \
                mock.patch.object(gl_mod.hec_runtime, "submit", lambda t, d: sinks["hec"].append(d)), \
                mock.patch.object(ao, "maybe_log_turn", lambda d: sinks["ao"].append(d)):
            res, _chat, _tools = run(message, **kw)
    finally:
        _REPLY[0] = _PLAIN_REPLY
        ac_node.agent_control_client = saved
        governance_logger._write_log = lambda d, t: _events.append((t, dict(d)))
    return res, sinks


def written(sinks):
    """Every payload the console, the file and HEC got, as text."""
    return (list(sinks["console"]) + [json.dumps(e, ensure_ascii=False, default=str) for e in sinks["file"]]
            + [json.dumps(e, ensure_ascii=False, default=str) for e in sinks["hec"]])


def chat_of(events):
    return [e for e in events if e.get("operation_name") == "chat"][-1]


res, sinks = run_logged("Summarise the management accounts", _Stub(post=_steer, recheck=ac.ControlVerdict(stage="post")),
                        reply=_DRAFT, agent_control_review=True)
_hec, _ao = chat_of(sinks["hec"]), chat_of(sinks["ao"])
# The console also gets the turn's request event (log_request, console only), written before the model.
check("a corrected steer: the consultant reads no figure, and the turn wrote events to every destination",
      _hec["steer_outcome"] == "applied" and not [f for f in _FIGS if f in res["message"]]
      and len(sinks["file"]) == len(sinks["hec"]) == len(sinks["ao"]) == len(sinks["console"]) - 1 >= 3,
      str({k: len(v) for k, v in sinks.items()}))
_leaks = [f for text in written(sinks) for f in _FIGS if f in text]
check("a corrected steer: no withheld figure in any event the console, the file or HEC got", not _leaks, str(_leaks))
_steps = _hec["agent_trace"]
check("a corrected steer: the model step keeps its length and the number of figures withheld, not the text",
      [r["role"] for r in _steps] == ["synthesizer", "correction"] and "output_text" not in _steps[0]
      and _steps[0]["output_chars"] == len(_DRAFT_RAW) and _steps[0]["figures_withheld"] == 3
      == next(v for v in _hec["agent_control_verdicts"] if v["stage"] == "post")["steer"]["withheld"],
      str({k: _steps[0].get(k) for k in DRAFT_TRACE_KEYS}))
check("a corrected steer: the correction step and the delivered answer are as they were",
      _steps[1] == _ao["agent_trace"][1] and _steps[1]["output_text"] == res["message"]
      == _hec["output_messages"][-1]["content"] and _hec["answer_chars"] == len(res["message"])
      and _hec["response_text"] == _ao["response_text"])
check("a corrected steer: the event differs from what Agent Observability got in the draft's text only",
      without_draft_text(_ao) == _hec and {k: v for k, v in _hec.items() if k != "agent_trace"}
      == {k: v for k, v in _ao.items() if k != "agent_trace"} and list(_hec) == list(_ao))
_lg = _Trace()
ao._build_turn(_lg, _ao)
_llm_spans = [k for n, k in _lg.calls if n == "add_llm_span"]
check("a corrected steer: Splunk Agent Observability still gets the draft, the step its evaluators score",
      _ao["agent_trace"][0].get("output_text") == _DRAFT_RAW and _llm_spans[0]["output"] == _DRAFT_RAW
      and _llm_spans[-1]["output"] == res["message"], str([k["output"][:60] for k in _llm_spans]))

for _label, _client in (("the response Control denies", _Stub(post=dataclasses.replace(_postdeny))),
                        ("the re-check of the corrected answer denies",
                         _Stub(post=_steer, recheck=dataclasses.replace(_postdeny)))):
    res, sinks = run_logged("Summarise the management accounts", _client, reply=_DRAFT, agent_control_review=True)
    _leaks = [f for text in written(sinks) + [json.dumps(e, default=str) for e in sinks["ao"]] for f in _FIGS
              if f in text]
    check(f"{_label}: a refused answer logs no draft, Agent Observability included",
          chat_of(sinks["hec"])["turn_outcome"] == "block" and "agent_trace" not in chat_of(sinks["hec"])
          and not [f for f in _FIGS if f in res["message"]] and not _leaks, str(_leaks))

res, sinks = run_logged(_lab[0], _Stub(), agent_control_review=True)
_hec, _ao = chat_of(sinks["hec"]), chat_of(sinks["ao"])
check("an answer no Control steered: the event is the one Agent Observability got, its trace unchanged",
      _hec is _ao and _hec["agent_trace"][0]["output_text"]
      and not any(set(DRAFT_TRACE_KEYS) & set(r) for r in _hec["agent_trace"]))
_tone = ac.ControlVerdict(matched_controls=["PseudoCoAssistant-steer-tone"], decisions=["steer"], stage="post",
                          steering=["Use a neutral tone."])
res, sinks = run_logged("I have a mild headache, what can I take?", _Stub(post=_tone, recheck=ac.ControlVerdict(stage="post")),
                        theme="medadvice", agent_control_review=True)
_hec, _ao = chat_of(sinks["hec"]), chat_of(sinks["ao"])
check("another theme, a steer the model rewrites: the event is the one Agent Observability got, draft and rewrite kept",
      _hec is _ao and [r["role"] for r in _hec["agent_trace"]][-1] == "steer"
      and all(r.get("output_text") for r in _hec["agent_trace"])
      and not any(set(DRAFT_TRACE_KEYS) & set(r) for r in _hec["agent_trace"]),
      str([r.get("role") for r in _hec["agent_trace"]]))

# The theme's public files describe the app, not how it was built. The
# phrases are spelt with "_" for a space and "|" for nothing, so this file
# does not match itself.
_how_built = [w.replace("_", " ").replace("|", "") for w in (
    "plan_decision", "plan_D-", "veri|fier_finding", "the_brief", "brief|'s", "hand|over", "independent_check",
    "review_round")]
_theme_files = [ROOT / p for p in (
    "backend/agents/themes/base.py", "backend/agents/themes/clientvalue.py",
    "docs/client-value-theme.md", "docs/client-value-theme.html",
    "docs/client-value-workspace.md", "docs/client-value-workspace.html",
    "tests/test_client_scope.py", "tests/test_client_access.py", "tests/test_client_workspace.py")]
_theme_files += sorted((ROOT / "backend").glob("**/client_*.py"))
_hits = [f"{p.relative_to(ROOT)}: {w}" for p in _theme_files for w in _how_built
         if w.lower() in p.read_text(encoding="utf-8").lower()]
check("the theme's code, tests and docs say nothing about how the work was built", not _hits, str(_hits))
print(f"\n{'ALL PASS' if not _fails else f'{_fails} FAILURE(S)'}")
sys.exit(1 if _fails else 0)
