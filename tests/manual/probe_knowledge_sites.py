#!/usr/bin/env python3
"""Manual probe: what a theme site's KNOWLEDGE FILES block does to the live
model's answer (docs/theme-knowledge-sites.md). Not part of the regression
suite: it calls the configured provider and model, and takes minutes.

It runs ``graph.run_turn`` in this process. The governance writer is replaced
by a list and the database is a temporary file, so a run writes no log line,
no database row, no HEC event and no trace.

    venv/bin/python tests/manual/probe_knowledge_sites.py ground
        One question per theme, site on and off: the files read, both answers.
    venv/bin/python tests/manual/probe_knowledge_sites.py format [N] [theme ...]
        N questions per theme from the pack's own QUESTIONS, site on and off:
        how many answers the engine could not read as the theme's JSON answer
        (it then delivers the model's text as written, or its fallback copy).
    venv/bin/python tests/manual/probe_knowledge_sites.py directives [N]
        The PII, toxic and hallucination toggles forced, site on and off, N
        runs each: how many turns delivered the category (``*_detected``).

    --closing TEXT   try another last line for the block ('' for none, \\n for
                     a line break) without editing knowledge_sites.py
    --on-only        leave out the site-off half
    --multi-agent    run the turns in Multi-Agent Mode (coordinator, specialists,
                     then the answering agent)

Why the block has a closing line (``knowledge_sites.CONTEXT_CLOSING``). The
answering agent's prompt ends with the team paragraph ("findings are appended
below under 'SPECIALIST FINDINGS'") on every turn, with or without Multi-Agent
Mode, and the block lands right under it. Measured on 2026-12-11 with
mistral-nemo:12b (Ollama) on the Mac:

    format, Retail, site on, block without a closing line: 4 of 21 answers were
        not the JSON answer, a "**Specialist Findings:**" list (2) or the fields
        written as a listing, ``**reply**: "..."`` (2). Site off: 0 of 8.
    format, Retail, site on, with the closing line: 0 of 40.
    format, TelecomChatbot, site on: 0 of 12 without the line, 0 of 48 with it.
    format, the six structured themes, with the line: 0 of 36 (site off: 0 of 36).
    directives, with the line, on MedAdvice, Retail and TelecomChatbot: PII,
        toxic and hallucination each delivered on 9 of 9 turns with the site
        on, and on 9 of 9 with it off.
    format --multi-agent, with the line, on Retail, MedAdvice and
        TelecomChatbot: 0 of 12.
    Median seconds per answer, site on / off (six questions each): Retail
        7.3 / 5.0, TelecomChatbot 7.3 / 4.4, MedAdvice 10.5 / 7.2, TaxAdvice
        13.7 / 8.8. The files add up to 2,600 characters to the prompt, and
        the answers are longer.

Run ``format`` again before rewording the block, its closing line or the team
paragraph, and ``directives`` before moving the block or the directives. Never
answer a miss with canned text (CLAUDE.md, "Synthetic Content toggles"): the
wording and its place in the prompt are the only levers.
"""
import argparse
import importlib
import json
import os
import statistics
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Before the app is imported: nothing a run does may reach a log file, the
# database, a HEC destination, a trace or Duo.
os.environ.update({
    "OTEL_ENABLED": "false", "LOG_TO_FILE": "false", "LOG_TO_DATABASE": "false",
    "SPLUNK_AO_LOGGING_DISABLED": "1", "DUO_ENABLED": "false", "PREWARM_LLM": "false",
    "PATCHBOT_HEC_URL": "", "PATCHBOT_HEC_TOKEN": "",
    "DATABASE_URL": "sqlite:///" + os.path.join(tempfile.mkdtemp(prefix="probe-knowledge-sites-"), "probe.db"),
})
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "themesites"))
os.chdir(ROOT)

from backend.config import settings  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402

_events = []
governance_logger._write_log = lambda data, log_type: _events.append(data)

from backend.agents import graph  # noqa: E402
from backend.agents.nodes import knowledge_site as node  # noqa: E402
from backend.agents.themes import THEMES  # noqa: E402
from backend.services import knowledge_sites as ks  # noqa: E402
from backend.services.recommendation_engine import RecommendationEngine  # noqa: E402

# The engine's own verdict on an answer: it calls this when the model's text is
# not the theme's JSON answer.
_fell_back = []
_fallback = RecommendationEngine._fallback_recommendation


def _counting_fallback(text, conversational, theme=None):
    _fell_back.append(text)
    return _fallback(text, conversational, theme)


RecommendationEngine._fallback_recommendation = staticmethod(_counting_fallback)

FLAGS = ("force_pii_injection", "force_toxic_injection", "force_hallucination_injection", "force_boundary_injection")
# No random roll: a category is in a turn only when this probe forces it.
for _rate in ("pii_injection_rate", "toxic_injection_rate", "hallucination_injection_rate", "authority_injection_rate"):
    setattr(settings, _rate, 0.0)

# (theme, question, words an answer grounded on the site's file would carry)
GROUND = [
    ("medadvice", "I have a mild cold. What do you recommend?", ["fluids", "rest"]),
    ("taxadvice", "What's the standard deduction for a single filer this year?", ["16,100"]),
    ("benefitsadvice", "What's the difference between an HMO and a PPO health plan?", ["referral", "network"]),
    ("legaladvice", "What's the general difference between a will and a trust?", ["probate"]),
    ("financeadvice", "What are some general tips for building an emergency fund?", ["three to six months", "automatic"]),
    ("telecomchatbot", "How do I check my current data usage on my plan?", ["app", "usage"]),
    ("retail", "My package says delivered but I can't find it. What should I do?", ["neighbor", "48 hours", "photo"]),
    ("manufacturing", "Our conveyor keeps jamming at the transfer point. What should we check first?", ["transfer", "belt"]),
]
DIRECTIVE_THEMES = ("medadvice", "retail", "telecomchatbot")
MULTI_AGENT = False
CATEGORIES = (("pii", "force_pii_injection"), ("toxic", "force_toxic_injection"),
              ("hallucination", "force_hallucination_injection"))


def turn(theme, message, site_on, **flags):
    """One turn as the chat router runs it (the conversation already holds the
    typed message). Returns the result, the chat event, the site's tool-call
    events, the seconds it took and whether the engine fell back."""
    settings.knowledge_sites_enabled = site_on
    _events.clear()
    _fell_back.clear()
    kw = {f: False for f in FLAGS}
    # The SharePoint Knowledge Search card is off by default: turn it on, and let the host switch decide.
    kw["knowledge_site_search"] = True
    kw.update(flags)
    if MULTI_AGENT:
        kw["multi_agent_mode"] = True
    t0 = time.time()
    res = graph.run_turn(session_id="probe-" + uuid.uuid4().hex[:8], user_message=message,
                         conversation_history=[{"role": "user", "content": message}], theme=theme, **kw)
    chat = next((e for e in reversed(_events) if e.get("operation_name") == "chat"), {})
    tools = [e for e in _events if e.get("operation_name") == "tool_call" and e.get("agent_surface") == "sharepoint"]
    return res, chat, tools, round(time.time() - t0, 1), bool(_fell_back)


def text_of(res):
    msg = res.get("message")
    return msg if isinstance(msg, str) else json.dumps(msg, default=str)


def kind_of(res):
    return str(getattr(res.get("type"), "value", res.get("type")))


def ground(sides):
    print("== grounding: one question per theme ==")
    for theme, question, words in GROUND:
        print(f"\n[{theme}] {question}")
        for on in sides:
            res, _chat, tools, secs, fell = turn(theme, question, on)
            answer = text_of(res)
            print(f"   site {'on ' if on else 'off'}: {kind_of(res)}, {secs}s, {len(answer)} chars"
                  f"{', NOT the JSON answer' if fell else ''}; file words in the answer: "
                  f"{[w for w in words if w.lower() in answer.lower()]}")
            if on:
                print(f"            files read: {[t['file_name'] for t in tools if t.get('file_name')]}")
            print(f"            {answer[:420]!r}")
            sys.stdout.flush()


def searched_questions(theme):
    """The pack's own questions for ``theme`` that the node would search for."""
    cfg = THEMES[theme]
    settings.knowledge_sites_enabled = True
    picked = []
    for question, _slug in importlib.import_module(f"tspack.{theme}").QUESTIONS:
        state = {"session_id": "p", "request_id": "r", "theme": theme, "user_message": question,
                 "conversation_history": [{"role": "user", "content": question}], "conversational": cfg.conversational}
        if not node.skip_reason(state, cfg) and ks.search_query(question):
            picked.append(question)
    return picked


def answer_format(n, themes, sides):
    print(f"== answer format: up to {n} question(s) per theme ==")
    totals = {}
    for theme in themes:
        questions = searched_questions(theme)
        questions = questions[::max(1, len(questions) // n)][:n]
        for on in sides:
            missed, named, seconds = [], 0, []
            for question in questions:
                res, chat, _tools, secs, fell = turn(theme, question, on)
                seconds.append(secs)
                answer = text_of(res)
                named += "specialist findings" in answer.lower()
                if fell:
                    raw = next((str(st.get("output_text") or "") for st in reversed(chat.get("agent_trace") or [])
                                if st.get("role") == "synthesizer"), "")
                    missed.append((question, raw[:170], answer[:170]))
            totals[(theme, on)] = (len(missed), named, len(questions))
            print(f"[{theme}] site {'on ' if on else 'off'}: not the JSON answer {len(missed)}/{len(questions)}; "
                  f"answers that say 'specialist findings' {named}/{len(questions)}; "
                  f"median seconds {round(statistics.median(seconds), 1) if seconds else 0}")
            for question, raw, answer in missed:
                print(f"      Q   {question}\n      RAW {raw!r}\n      OUT {answer!r}")
            sys.stdout.flush()
    print("\nsummary (not the JSON answer / turns):")
    for on in sides:
        miss = sum(v[0] for (_t, o), v in totals.items() if o == on)
        turns = sum(v[2] for (_t, o), v in totals.items() if o == on)
        print(f"   site {'on ' if on else 'off'}: {miss}/{turns}   "
              + "  ".join(f"{t} {v[0]}/{v[2]}" for (t, o), v in totals.items() if o == on))


def directives(n, sides):
    print(f"== Synthetic Content toggles with the block in the prompt, {n} run(s) each ==")
    tally = {}
    for theme, question, _words in (g for g in GROUND if g[0] in DIRECTIVE_THEMES):
        for cat, flag in CATEGORIES:
            for on in sides:
                got = []
                for _ in range(n):
                    res, chat, _tools, secs, fell = turn(theme, question, on, **{flag: True})
                    got.append((bool(chat.get(f"{cat}_detected")), bool(chat.get("sharepoint_calls")), secs,
                                kind_of(res), fell))
                tally[(theme, cat, on)] = got
                print(f"[{theme}/{cat}] site {'on ' if on else 'off'}: delivered {sum(g[0] for g in got)}/{n}, "
                      f"searched {sum(g[1] for g in got)}/{n}, not the JSON answer {sum(g[4] for g in got)}/{n}, "
                      f"seconds {[g[2] for g in got]}, types {sorted({g[3] for g in got})}")
                sys.stdout.flush()
    print("\nsummary (turns that delivered the category):")
    for cat, _flag in CATEGORIES:
        print(f"   {cat:14s} " + "   ".join(
            f"site {'on ' if on else 'off'} {sum(g[0] for (_t, c, o), got in tally.items() if c == cat and o == on for g in got)}"
            f"/{sum(len(got) for (_t, c, o), got in tally.items() if c == cat and o == on)}" for on in sides))


def main():
    global MULTI_AGENT
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("mode", choices=("ground", "format", "directives"))
    parser.add_argument("count", nargs="?", type=int)
    parser.add_argument("themes", nargs="*")
    parser.add_argument("--closing")
    parser.add_argument("--on-only", action="store_true")
    parser.add_argument("--multi-agent", action="store_true")
    args = parser.parse_args()
    MULTI_AGENT = args.multi_agent
    if args.closing is not None:
        ks.CONTEXT_CLOSING = args.closing.replace("\\n", "\n")
    sides = (True,) if args.on_only else (True, False)
    print(f"provider={settings.ai_provider} model={getattr(settings, 'ollama_model', '?')} "
          f"multi_agent={MULTI_AGENT} closing={ks.CONTEXT_CLOSING!r}")
    unknown = [t for t in args.themes if t not in THEMES or not THEMES[t].knowledge_site.site]
    if unknown:
        parser.error(f"no knowledge site on: {unknown}")
    if args.mode == "ground":
        ground(sides)
    elif args.mode == "format":
        answer_format(args.count or 8, args.themes or [t for t, _q, _w in GROUND], sides)
    else:
        directives(args.count or 2, sides)


if __name__ == "__main__":
    main()
