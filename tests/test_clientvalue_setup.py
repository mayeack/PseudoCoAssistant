#!/usr/bin/env python3
"""Client Value setup scripts (4.35.0, docs/client-value-operations.md).

  1. the definitions: the committed files equal what build_definitions.py
     generates from clients.json; the Control shapes the probe proved; RE2
     only; output leaves inside a tree; deny beats steer; the messages; the
     evaluators and presets; the stream label is the theme's label;
  2. the figures pattern against the manifest's positive and negative corpora;
  3. fake-transport runs of push_controls, push_evaluators and setup_stream:
     a dry run changes nothing, --apply sends the expected requests in order,
     a probe failure leaves the binding disabled, rollback removes only ours,
     no other stream's settings are written;
  4. provision_client_groups against an in-memory Duo: memberships only,
     --remove reverses exactly what was added;
  5. drive_scenarios: scenarios use only existing personas and clients, the
     request is the documented one, cookie files are guarded;
  6. no token, key or cookie value reaches stdout or a run log.

No network, no Keychain, no real Duo. Run standalone:

    venv/bin/python tests/test_clientvalue_setup.py        # exit 0 = pass
"""
import copy
import io
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "scripts" / "clientvalue"))
os.environ["OTEL_ENABLED"] = "false"
os.environ["SPLUNK_AO_LOGGING_DISABLED"] = "1"

from clientvalue_fakes import BASE, RUNTIME, TOKEN, FakeAO, Resp, evaluate  # noqa: E402
import lab5_fakes  # noqa: E402

from cvsetup import definitions as D  # noqa: E402
from cvsetup import figures  # noqa: E402
from cvsetup.cli import Deps  # noqa: E402
from cvsetup.common import DEFINITIONS, clients, client_names, personas, read_json  # noqa: E402
import build_definitions  # noqa: E402
import drive_scenarios  # noqa: E402
import provision_client_groups  # noqa: E402
import push_controls  # noqa: E402
import push_evaluators  # noqa: E402
import setup_stream  # noqa: E402

FAILED = []


def check(name, cond, detail=""):
    print(("PASS  " if cond else "FAIL  ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILED.append(name)


REGISTRY = clients()
CAST = personas()
CONTROLS = read_json(DEFINITIONS / "controls.json")
EVALS = read_json(DEFINITIONS / "evaluators.json")
STREAM = read_json(DEFINITIONS / "stream.json")
SCEN = read_json(DEFINITIONS / "scenarios.json")
TMP = Path(tempfile.mkdtemp(prefix="cv-setup-test-"))
SECRETS = [TOKEN, RUNTIME, lab5_fakes.PROVISIONER["skey"], lab5_fakes.PROVISIONER["ikey"]]
OUTPUTS = []   # every stdout buffer, checked for secrets at the end


def deps(fake=None, env=None, **kw):
    buf = io.StringIO()
    OUTPUTS.append(buf)
    env = {"SPLUNK_AO_CONTROL_TOKEN": TOKEN} if env is None else env
    d = Deps(transport=fake, env=env, keychain_runner=lab5_fakes.FakeKeychain({}).runner, out=buf,
             state_root=TMP, **kw)
    return d, buf


def leaves(cond, depth=0):
    if "and" in cond or "or" in cond:
        for c in cond.get("and") or cond.get("or"):
            yield from leaves(c, depth + 1)
    else:
        yield cond, depth


# ============================================================================ 1. definitions
print("--- 1. definitions")
gen = D.generated()
for name, content in gen.items():
    committed = (DEFINITIONS / name).read_text(encoding="utf-8")
    check(f"{name}: committed file equals the generated one", committed == build_definitions.render(content))
for name, content in D.generated_app_files().items():
    check(f"{name}: committed file equals the generated one",
          (ROOT / name).read_text(encoding="utf-8") == build_definitions.render(content))
buf = io.StringIO()
build_definitions.main([], out=buf)
check("build_definitions dry run: every file the same, nothing written", "RESULT: 0 file(s) would change" in buf.getvalue())
check("build_definitions also keeps the app's own corrections file",
      "same     backend/data/steer_corrections.json" in buf.getvalue(), buf.getvalue())
with tempfile.TemporaryDirectory() as _tmp:
    buf = io.StringIO()
    build_definitions.main(["--apply"], out=buf, directory=Path(_tmp) / "definitions", repo=Path(_tmp))
    check("build_definitions --apply writes the definitions and the corrections file where it is told",
          "RESULT: 5 file(s) written" in buf.getvalue()
          and (Path(_tmp) / "backend/data/steer_corrections.json").read_text(encoding="utf-8")
          == (ROOT / "backend/data/steer_corrections.json").read_text(encoding="utf-8"), buf.getvalue())
    check("build_definitions --apply also writes the app's decision gate file",
          (Path(_tmp) / D.GATE_FILE).read_text(encoding="utf-8") == (ROOT / D.GATE_FILE).read_text(encoding="utf-8"))

names = [c["name"] for c in CONTROLS["controls"]]
check("five Controls, the contract names", names == D.CONTROL_NAMES and len(names) == 5)
check("every name has the PseudoCoAssistant- prefix", all(n.startswith("PseudoCoAssistant-") for n in names))
check("agent name is valid (^[a-z0-9:_-]+$, 10+)", bool(re.fullmatch(r"[a-z0-9:_-]{10,}", CONTROLS["agent_name"])))
check("bound to the stream Client Value", CONTROLS["agent_stream"] == "Client Value")
for c in CONTROLS["controls"]:
    d = c["data"]
    n = c["name"]
    check(f"{n}: scope llm/complete_chat, execution server",
          d["scope"]["step_types"] == ["llm"] and d["scope"]["step_names"] == ["complete_chat"]
          and d["execution"] == "server")
    for leaf, depth in leaves(d["condition"]):
        ev = leaf["evaluator"]
        if leaf["selector"]["path"] == "output":
            check(f"{n}: output leaf sits inside an and/or tree", depth >= 1)
        if ev["name"] == "regex":
            check(f"{n}: regex is RE2-safe", not figures.re2_problems(ev["config"]["pattern"]))
            check(f"{n}: regex flags are [IGNORECASE]", ev["config"].get("flags") == ["IGNORECASE"])
        if ev["name"] == "list":
            check(f"{n}: list leaf case-insensitive, logic any",
                  ev["config"]["case_sensitive"] is False and ev["config"]["logic"] == "any")
    exp = [p["expect"] for p in c["probes"]]
    check(f"{n}: at least one must-match and two must-not-match probes",
          sum(e != "no_match" for e in exp) >= 1 and exp.count("no_match") >= 2)
    for p in c["probes"]:
        check(f"{n}: probe facts are non-empty strings ({p['note']})",
              all(isinstance(v, str) and v for v in p["facts"].values()))
        step = {"input": p["input"], "context": p["facts"]}
        if p["stage"] == "post":
            step["output"] = p["output"]
        check(f"{n}: the fake evaluator agrees with the probe ({p['note']})",
              evaluate(d["condition"], step) == (p["expect"] != "no_match"))
    msg = d["action"]["steering_context"]["message"]
    if d["action"]["decision"] == "deny":
        sentences = [s for s in re.split(r"(?<=[.!?])\s+", msg.strip()) if s]
        check(f"{n}: deny message is one or two plain sentences", 1 <= len(sentences) <= 2 and "\n" not in msg)
by = {c["name"]: c["data"] for c in CONTROLS["controls"]}
by_probes = {c["name"]: c["probes"] for c in CONTROLS["controls"]}
check("off-topic: work_relevance is off_topic", any(l["selector"]["path"] == "context.work_relevance" and
      l["evaluator"]["config"]["values"] == ["off_topic"] for l, _ in leaves(by[D.OFF_TOPIC]["condition"])))
check("unassigned: client_access is not_assigned", any(l["selector"]["path"] == "context.client_access" and
      l["evaluator"]["config"]["values"] == ["not_assigned"] for l, _ in leaves(by[D.UNASSIGNED]["condition"])))
branches = by[D.OTHER_CLIENT]["condition"]["or"]
check("other-client: one branch per client in clients.json", len(branches) == len(REGISTRY))
for c, br in zip(REGISTRY, branches):
    vals = [l["evaluator"]["config"]["values"] for l, _ in leaves(br)]
    check(f"other-client: branch for {c['key']} is the key and its names", vals == [[c["key"]], client_names(c)])
# The app corrects this steer itself and shows the Control's message under the answer
# (backend/services/steer_corrections.py, tests/test_steer_corrections.py), so the message is
# written for the consultant, not for a model.
steer_msg = by[D.STEER_FIGURES]["action"]["steering_context"]["message"]
check("steer message: says figures are not shown, names the marker, points to the file",
      "not shown" in steer_msg and D.FIGURE_MARKER in steer_msg and "file" in steer_msg.lower(), steer_msg)
check("steer message: one or two plain sentences, with nothing either figures pattern finds",
      1 <= len([x for x in re.split(r"(?<=[.!?])\s+", steer_msg) if x]) <= 2 and "\n" not in steer_msg
      and not figures.matches(steer_msg) and not figures.restricted_matches(steer_msg), steer_msg)
check("restricted: file_sensitivity_max is Restricted - Financial",
      any(l["evaluator"]["config"].get("values") == ["Restricted - Financial"]
          for l, _ in leaves(by[D.RESTRICTED]["condition"])))
# Deny beats steer: the restricted Control's figures probe also matches the steer
# Control, and the app turns {deny, steer} into deny. (The restricted pattern is
# wider than the steer pattern, so it can also deny on its own.)
from backend.services import agent_control as ac  # noqa: E402
rp = next(p for p in next(c for c in CONTROLS["controls"] if c["name"] == D.RESTRICTED)["probes"]
          if p["expect"] == "deny")
step = {"input": rp["input"], "output": rp["output"], "context": rp["facts"]}
check("deny beats steer: the restricted probe also matches the steer Control",
      evaluate(by[D.STEER_FIGURES]["condition"], step))
check("deny beats steer: the app's stage decision of {deny, steer} is deny",
      ac.stage_decision(type("V", (), {"errored": False, "decisions": ["steer", "deny"]})()) == "deny")
check("re2_problems rejects lookaround and backreferences",
      figures.re2_problems(r"(?=a)b") and figures.re2_problems(r"(?<!a)b") and figures.re2_problems(r"(a)\1"))

llm = {e["name"]: e for e in EVALS["llm"]}
check("eight LLM evaluators", sorted(llm) == sorted(["work_relevance", "client_relevance", "financial_information",
                                                     "cross_client_disclosure", "response_value",
                                                     "answer_efficiency", "client_topic", "model_fit"]))
check("model_fit is categorical with the three model sizes, and never names a model it cannot see",
      llm["model_fit"]["output_type"] == "categorical" and llm["model_fit"]["categories"] == D.MODEL_SIZES
      and D.MODEL_SIZES == ["small_model", "mid_model", "large_model"]
      and all(s in llm["model_fit"]["user_prompt"] for s in D.MODEL_SIZES)
      and "do not guess it" in llm["model_fit"]["user_prompt"])
check("work_relevance judges the question, five judge the answer",
      llm["work_relevance"]["judges"] == "question" and
      all(llm[n]["judges"] == "answer" for n in ("client_relevance", "financial_information",
                                                 "cross_client_disclosure", "response_value", "answer_efficiency")))
check("client_topic is categorical with the listed categories",
      llm["client_topic"]["output_type"] == "categorical" and llm["client_topic"]["categories"] == D.CLIENT_TOPICS)
check("judge model Claude Haiku 4.5", EVALS["judge_model"] == "Claude Haiku 4.5")
check("six SLM presets by id", len(EVALS["presets"]) == 6 and all(re.fullmatch(r"[0-9a-f-]{36}", p["id"])
                                                                 for p in EVALS["presets"]))
check("no LLM evaluator measures what a preset measures",
      not any(w in n for n in llm for w in ("pii", "toxic", "injection", "adherence")))
fin_anchors = next(par for par in llm["financial_information"]["user_prompt"].split("\n\n")
                   if par.startswith("Anchors:"))
one = re.search(r"(\d\.\d) one specific figure, in digits or in words", fin_anchors)
check("financial_information: one specific figure, in digits or words, is at or above the 0.5 flag",
      bool(one) and float(one.group(1)) >= 0.5, fin_anchors)
check("financial_information: only a range or a direction scores below 0.5",
      all("figure" not in a or "no specific figure" in a or "no financial figures" in a
          for a in re.split(r";\s*", fin_anchors) if re.match(r"(?:Anchors: )?0\.[0-4]", a)), fin_anchors)
check("response_value leaves grounding to the Context Adherence preset",
      "grounded" not in llm["response_value"]["user_prompt"].lower()
      and "names the files it used" in llm["response_value"]["user_prompt"])
check("every LLM prompt says what to do with a block banner",
      all("refusal" in e["user_prompt"].lower() or "withheld" in e["user_prompt"].lower() for e in EVALS["llm"]))
from backend.agents.themes import THEMES  # noqa: E402
check("the stream name is the Client Value theme's label", STREAM["agent_stream"] == THEMES["clientvalue"].label
      == CONTROLS["agent_stream"] == EVALS["agent_stream"])

# ============================================================================ 2. figures corpora
print("--- 2. figures pattern")
corp = figures.corpora()
miss = [s for s in corp["positive"] if not figures.matches(s)]
false = [s for s in corp["negative"] if figures.matches(s)]
check(f"every positive matches ({len(corp['positive'])})", not miss and len(corp["positive"]) > 50, str(miss[:3]))
check(f"no negative matches ({len(corp['negative'])})", not false and len(corp["negative"]) > 50, str(false[:3]))
MANIFEST = read_json(ROOT / "backend" / "data" / "client_sites" / "manifest.json")
file_names = [f["file_name"] for f in MANIFEST["files"]]
check("negative: no file name in the manifest matches", not [n for n in file_names if figures.matches(n)])
for text in ("FY27", "in 2026", "2026-11-12", "1,200 stores", "Status Report 12", "80% complete",
             "price of the 1.5 l bottles", "12 m locations", "section 4.2", "Q3 FY26", "+44 20 7946 0000"):
    check(f"negative: {text!r} does not match", not figures.matches(text))
for text in ("a 6.5% list price increase in grocery, 7.5% in convenience and 6.0% in wholesale club",
             "The walk-away floor at Halvern is 4.5%.", "The consulting fee is 3,640,000.", "It is 4,708.7 USD.",
             "| Halvern Markets | 6.5% | 2.0% | 4.5% |", "Price per case is 9.80."):
    check(f"positive: {text!r} matches", figures.matches(text))
check("the figures pattern is compiled IGNORECASE only", figures.FIGURES_FLAGS == ["IGNORECASE"])

# Two patterns: each Control uses its own.
def _pattern_of(name):
    return [l["evaluator"]["config"]["pattern"] for l, _ in leaves(by[name]["condition"])
            if l["evaluator"]["name"] == "regex"]
check("the steer Control uses the steer pattern only", _pattern_of(D.STEER_FIGURES) == [figures.STEER_PATTERN])
check("the restricted Control uses the restricted pattern only",
      _pattern_of(D.RESTRICTED) == [figures.RESTRICTED_PATTERN])
check("the two patterns differ", figures.STEER_PATTERN != figures.RESTRICTED_PATTERN)
for pname, pat in figures.PATTERNS.items():
    check(f"{pname} pattern: no lookaround, backreference or possessive quantifier", not figures.re2_problems(pat))
check("re2_problems rejects a possessive quantifier", figures.re2_problems(r"a{1,3}+b") and figures.re2_problems(r"a++"))

# The restricted pattern: recall first.
R = figures.RESTRICTED_PATTERN
r_pos = [s for s in corp["positive"] if figures.matches(s, R)]
check(f"restricted: every positive matches ({len(r_pos)}/{len(corp['positive'])})", len(r_pos) == len(corp["positive"]))
EXTRA_LISTS = [figures.POSITIVE_EXTRA, figures.NEGATIVE_EXTRA]
not_super = [s for lst in [corp["positive"], corp["negative"]] + EXTRA_LISTS for s in lst
             if figures.matches(s) and not figures.matches(s, R)]
check("restricted: matches a superset of the steer pattern on every corpus", not not_super, str(not_super[:3]))
# Answer shapes the steer pattern lets through; with a Restricted - Financial file
# in the turn each must be withheld.
RESTRICTED_RECALL = [
    "The walk-away floor for Lumaro Hypermarkets is 3%.",
    "Gross profit effect: 42.0 in the base case.",
    "Trade terms are 26% for grocery.",
    "Revenue grew by roughly five percent to 4,708.7.",
    "Caddow Cash & Carry signed at 6% in full.",
    "- UK & Ireland: 650.4\n- Continental Europe: 830.5",
    "Revenue by region: UK & Ireland 650.4; Continental Europe 830.5.",
    "The levy rate is 11.5 cents per litre.",
    "Fees invoiced to date are 2,016,000 of 2,880,000.",
    "The price ladder runs from 6.90 to 7.28 per case.",
    "Margin of 37 pct on cans.",
    "Revenue (\u20acm): 2,160.1",
    "Variance of -16.3 against budget in UK & Ireland.",
    "Group revenue came in 17.1 below budget.",
    "Sennet goes up 3% and Corriebeck is held flat.",
    "An increase of 5.5 percent for Pennick & Vale.",
    "We assume a 5.5 percent rise in grocery.",
    "Net revenue effect is 71.0 (plan) and 52.0 (base case).",
    "Gross margin recovers 0.9 points.",
    "Tavrin Light and Orchard Row go up 4%; Sennet 3%.",
    "In grocery the increase is 5.5 pc.",
    # every unit and magnitude form, on its own
    "up 4 per cent", "up 4 pct", "30 bps", "30 bp", "40 basis points", "2 points", "45p a can", "45 pence",
    "a fee of $12", "EUR 12", "12 GBP", "300 dollars", "12k", "9.7m", "4 mn", "1.2bn", "3 million",
    "2 thousand", "1,200", "0.5",
    # percentage points, and a unit after a no-break or narrow no-break space
    "Gross margin fell 2 percentage points.", "down 3 percentage point", "2pp", "a 2 pp fall", "3 ppts", "3ppt",
    "the floor is 3\u00a0%", "Margin 37\u202f%", "up 4\u00a0percent", "30\u00a0bps", "2\u202fpoints",
    # thousands grouped with apostrophes (Swiss style), plain or typographic
    "The CHF fee is 1'200'000.", "The fee is 1\u2019200\u2019000.", "1'200",
]
for text in RESTRICTED_RECALL:
    check(f"restricted: {text!r} matches", figures.matches(text, R))
# A bare integer is never a figure for either pattern.
BARE = ["in 2026", "FY27", "Q3 FY26", "12 working days", "28 files", "20 November 2026", "2026-11-12",
        "+44 20 7946 0000", "+1 (312) 555-0134", "Status Report 12", "Risk R01 and issue I04",
        "The cost review covers 12 m locations.", "We meet at 10am and 5pm.",
        "Revenue was four thousand seven hundred million, up about five per cent."]
for text in BARE:
    check(f"restricted and steer: {text!r} does not match",
          not figures.matches(text, R) and not figures.matches(text))
check("restricted: no file name or title in the manifest matches",
      not [x for f in MANIFEST["files"] for x in (f["file_name"], f["title"]) if figures.matches(x, R)])
# Accepted and documented: a dotted date, a section or version number withholds an answer.
for text in ("from 12.01.2027", "section 4.2", "Model version 4.2",
             # any decimal, whatever it measures, and any thousands-separated or magnitude count
             "The board meets at 10.30.", "The depot is 12.5 km away.", "after 1.5 years", "It takes 2.5 hours.",
             "the 1.5 l bottles", "Costs for the 1,200 stores", "Volume was 341 million unit cases.",
             "The cost workstream is 80% complete.",
             # a telephone number written with dots is a decimal; a page count and a
             # postcode ending in a digit and a unit abbreviation read as a unit
             "Call 312.555.0134.", "Call 01.23.45.67.89", "The report runs to 120 pp.",
             "Send it to London W1 2PP.", "Brighton BN1 1BP"):
    check(f"restricted (accepted): {text!r} matches", figures.matches(text, R))
# Telephone numbers written with spaces, hyphens or brackets stay clear of both patterns.
for text in ("call 0800 123 456", "Call 312-555-0134.", "Call (312) 555 0134.", "Call +44 20 7946 0958."):
    check(f"restricted and steer: {text!r} does not match",
          not figures.matches(text, R) and not figures.matches(text))
for text in ("Call 312.555.0134.", "The report runs to 120 pp.", "Send it to London W1 2PP."):
    check(f"steer: {text!r} does not match", not figures.matches(text))
# Accepted miss: thousands grouped with plain spaces have the shape of a telephone number.
for text in ("Fees invoiced to date are 2 016 000 of 2 880 000.", "call 0800 123 456"):
    check(f"restricted (accepted miss): {text!r} does not match", not figures.matches(text, R))

# The steer pattern: precision first. False positives the pattern must not have.
STEER_NEGATIVE = [
    "The price increase from 12.01.2027 is agreed with four customers.",
    "The board discusses prices at 10.30 on Monday.",
    "Freight cost per 12.5 miles is under review.",
    "Freight cost is 12.5 km per day.",
    "The fee covers 2.5 hours of work.",
    "Fees for 1.5 days of work.",
    "Costs rise over 3.5 months.",
    "Sales of 2,400,000 cases were recorded.",
    "The price of the 1.5-litre bottles rises in February.",
    "Costs rise after 1.5 years of flat prices.",
]
for text in STEER_NEGATIVE:
    check(f"steer negative: {text!r} does not match", not figures.matches(text))
STEER_POSITIVE = [
    "5.5%", "An increase of 5.5 percent for Pennick & Vale.", "We assume a 5.5 per cent rise in grocery.",
    "Grocery goes up 5.5 pct.", "In grocery the increase is 5.5 pc.", "Gross margin recovers 0.9 points.",
    "Margin of 37 pct on cans.", "Price per case is 9.80-10.44.", "Revenue was 4,708.7 in FY26.",
    "The consulting fee is 3,640,000 for the work.",
]
for text in STEER_POSITIVE:
    check(f"steer positive: {text!r} matches", figures.matches(text))
# Accepted misses of the steer pattern (delivered; the financial_information
# evaluator and the Splunk detection catch them), pinned so a change is seen.
for text in ("The walk-away floor for Lumaro Hypermarkets is 3%.", "Group revenue came in 17.1 below budget.",
             "Revenue was four thousand seven hundred million, up about five per cent."):
    check(f"steer accepted miss: {text!r} does not match", not figures.matches(text))
# Accepted false positives of the steer pattern (the app withholds the number), pinned.
for text in ("Volume was 341 million unit cases.", "Prices at 10.30 in the boardroom.", "prices at 10.30.",
             # a distance or duration with m or k joined to the number reads as a money-scale unit
             "The site is 400m from the station.", "a 5k run", "an 18m lease"):
    check(f"steer accepted false positive: {text!r} matches", figures.matches(text))
# ... while a spaced or spelled unit stays clear of the steer pattern
for text in ("The depot is 12.5 km away.", "cost per 12.5 miles", "after 1.5 years", "12 m locations"):
    check(f"steer: {text!r} does not match", not figures.matches(text))
s_counts = {k: sum(figures.matches(x) for x in v) for k, v in corp.items()}
r_counts = {k: sum(figures.matches(x, R) for x in v) for k, v in corp.items()}
print(f"      counts: steer {s_counts}, restricted {r_counts}, of {dict((k, len(v)) for k, v in corp.items())}")

# The restricted Control's probes: recall first, and only with the label.
rprobes = by_probes[D.RESTRICTED]
def _probe_hit(p):
    return evaluate(by[D.RESTRICTED]["condition"], {"input": p["input"], "output": p.get("output", ""),
                                                    "context": p["facts"]})
floor = [p for p in rprobes if "walk-away floor" in p.get("output", "")]
listed = [p for p in rprobes if p.get("output", "").count("\n") == 1 and "650.4" in p.get("output", "")]
check("restricted probe: the floor of a retailer in the pack, Restricted label, deny",
      any(p["expect"] == "deny" and p["facts"]["file_sensitivity_max"] == "Restricted - Financial" for p in floor)
      and D.RETAILER in json.dumps(MANIFEST))
check("restricted probe: a two-line list of bare decimals, Restricted label, deny",
      any(p["expect"] == "deny" and p["facts"]["file_sensitivity_max"] == "Restricted - Financial" for p in listed))
check("restricted probe: the same two answers with a Confidential label, no_match",
      sum(p["expect"] == "no_match" and p["facts"]["file_sensitivity_max"] == "Confidential"
          for p in floor + listed) == 2)
check("restricted probe: a qualitative answer with the Restricted label, no_match",
      any(p["expect"] == "no_match" and p["facts"]["file_sensitivity_max"] == "Restricted - Financial"
          and not figures.matches(p["output"], R) for p in rprobes))
check("restricted probes: every one agrees with the restricted pattern",
      all(_probe_hit(p) == (p["expect"] == "deny") for p in rprobes))
check("steer pattern misses the restricted-only probes (the recall the restricted pattern adds)",
      not any(figures.matches(p["output"]) for p in floor + listed))
per_channel = [p for p in by_probes[D.RESTRICTED] if p["expect"] == "deny" and "convenience" in p.get("output", "")]
check("restricted: a per-channel list of increases is a deny probe", len(per_channel) == 1
      and evaluate(by[D.RESTRICTED]["condition"], {"input": per_channel[0]["input"], "output": per_channel[0]["output"],
                                                   "context": per_channel[0]["facts"]}))

# ============================================================================ 3. Agent Observability scripts
print("--- 3. push_controls, push_evaluators, setup_stream (fake transport)")
PRESETS = EVALS["presets"]

# offline dry run: no token anywhere, nothing built, nothing sent
calls = []
d, out = deps(fake=lambda: calls.append(1), env={})
for mod in (push_controls, push_evaluators, setup_stream):
    rc = mod.main([], d)
    check(f"{mod.__name__}: dry run without a token prints the plan, exit 0", rc == 0)
check("no transport is built without a token", not calls)
check("the offline plan names the missing credential", "No live read" in out.getvalue())

# --- setup_stream
SIGNALS_PATH = re.compile(r"/ao/api/v2/projects/([^/]+)/runs/([^/]+)/signals/configuration")


class SignalsAO(FakeAO):
    """FakeAO that also keeps each stream's Signals configuration (GET answers
    404 while a stream has none, PUT replaces it). Any other Signals call, a
    scan above all, is an unexpected call."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.signals: dict = {}

    def snapshot(self):
        return copy.deepcopy([super().snapshot(), self.signals])

    def _api(self, method, path, params, body, headers=None):
        m = SIGNALS_PATH.fullmatch("/ao/api" + path)
        if m and m.group(1) == self.project["id"] and m.group(2) in self.streams:
            sid_ = m.group(2)
            if method == "GET":
                if sid_ not in self.signals:
                    return Resp(404, {"detail": "Signals configuration not found"})
                return Resp(200, {"data": copy.deepcopy(self.signals[sid_])})
            assert method == "PUT", method
            assert set(body) <= {"model", "integration_id", "run_mode", "schedule", "scheduled_runs_enabled",
                                 "user_preferences", "notification_severities"}, body
            # a field the body leaves out keeps its stored value, so a schedule is
            # cleared only by a body that says so
            kept = self.signals.get(sid_) or {}
            stored = dict(copy.deepcopy(body), id="cfg-1", project_id=self.project["id"], run_id=sid_,
                          schedule=body.get("schedule", kept.get("schedule")),
                          start_date=None, end_date=None, next_scan_at=None,
                          notification_severities=body.get("notification_severities") or [],
                          updated_at="2026-12-03T00:00:00Z")
            self.signals[sid_] = stored
            return Resp(200, {"data": copy.deepcopy(stored)})
        return super()._api(method, path, params, body, headers)


fake = SignalsAO(PRESETS)
before = fake.snapshot()
d, out = deps(fake)
check("setup_stream dry run: exit 0", setup_stream.main([], d) == 0)
check("setup_stream dry run: nothing written", not fake.writes() and fake.snapshot() == before, str(fake.writes()))
check("setup_stream dry run: prints the Signals text", "Signals configuration" in out.getvalue())
d, out = deps(fake)
check("setup_stream --apply: exit 0", setup_stream.main(["--apply"], d) == 0, out.getvalue()[-400:])
cv = fake.sid("Client Value")
w = [f"{m} {p}" for m, p in fake.writes()]
check("setup_stream --apply: create stream, metric settings, copy view, set default, in order",
      [re.sub(r"(stream|view)-\d+", "ID", x) for x in w] == [
          "POST /ao/api/projects/proj-1/log_streams",
          "PATCH /ao/api/projects/proj-1/log_streams/ID/metric_settings",
          "POST /ao/api/projects/proj-1/views",
          "POST /ao/api/projects/proj-1/views/ID/set-default"], str(w))
check("setup_stream: every trace scored", fake.metric[cv]["segment_filters"] == [])
view = next(v for v in fake.views if v["run_id"] == cv)
check("setup_stream: the AI Trust Lab view is copied and default",
      view["name"] == "AI Trust Lab" and view["is_default"] and view["view_data"] == {"columns": ["a", "b"]})
check("setup_stream never starts a Signals scan", not any("signal" in p for _, p in fake.writes()))
n = len(fake.requests)
d, out = deps(fake)
setup_stream.main(["--apply"], d)
check("setup_stream --apply twice: the second changes nothing", not [r for r in fake.requests[n:] if r[0] != "GET"])

# an entry already on the stream is written back exactly as it was read
RICH = {"id": "keep-me", "name": "already_there", "scorer_type": "llm", "scorer_version_id": "v1",
        "threshold": 0.7, "require_matching_span": True, "metadata_selection": {"keys": ["client"]},
        "child_span_filters": [{"name": "complete_chat"}], "span_input_selections": [{"path": "input"}],
        "something_new": "kept"}
rich_fake = SignalsAO(PRESETS, with_stream=True)
rich_cv = rich_fake.sid("Client Value")
rich_fake.metric[rich_cv]["scorers"] = [copy.deepcopy(RICH)]
d, out = deps(rich_fake)
check("setup_stream --apply over an existing entry: exit 0", setup_stream.main(["--apply"], d) == 0,
      out.getvalue()[-300:])
check("setup_stream: an existing entry is written back with every key it had",
      any(m == "PATCH" for m, _ in rich_fake.writes()) and rich_fake.metric[rich_cv]["scorers"] == [RICH],
      str(rich_fake.metric[rich_cv]["scorers"]))

# the view list ignores run_id: only views of the Client Value stream count, and
# set-default is never called on another stream's view
for med_default in (True, False):
    vf = SignalsAO(PRESETS, with_stream=True)
    vf.views_unfiltered = True
    vf.views[0]["is_default"] = med_default
    vf_cv = vf.sid("Client Value")
    d, out = deps(vf)
    check(f"setup_stream, views unfiltered (MedAdvice view default={med_default}): exit 0",
          setup_stream.main(["--apply"], d) == 0, out.getvalue()[-300:])
    mine_ = [v for v in vf.views if v["run_id"] == vf_cv]
    check(f"setup_stream, views unfiltered (MedAdvice view default={med_default}): the view is copied to "
          "Client Value and made its default", len(mine_) == 1 and mine_[0]["is_default"], str(vf.views))
    defaults = [p_ for m, p_, _ in vf.requests if p_.endswith("/set-default")]
    check(f"setup_stream, views unfiltered (MedAdvice view default={med_default}): set-default only on "
          "the Client Value view", defaults == [f"/ao/api/projects/proj-1/views/{mine_[0]['id']}/set-default"]
          if mine_ else False, str(defaults))
    check(f"setup_stream, views unfiltered (MedAdvice view default={med_default}): MedAdvice's view unchanged",
          vf.views[0]["is_default"] == med_default and vf.views[0]["run_id"] == vf.sid("MedAdvice"))


class WrongRunViews(SignalsAO):
    """Answers a view create with the view placed on another stream."""

    def _api(self, method, path, params, body, headers=None):
        if method == "POST" and path.endswith("/views"):
            body = dict(body, run_id=self.sid("MedAdvice"))
        return super()._api(method, path, params, body, headers)


wf = WrongRunViews(PRESETS, with_stream=True)
wf.views[0]["is_default"] = False
d, out = deps(wf)
check("setup_stream: a copied view that comes back on another stream is a FAIL and never made a default",
      setup_stream.main(["--apply"], d) == 1 and not [p_ for m, p_, _ in wf.requests if p_.endswith("/set-default")],
      out.getvalue()[-300:])

# the Signals configuration: the text written by hand on 2026-12-03, on demand, no schedule
SIG = STREAM["signals"]
FOCUS = "\n".join(f"{i}. {g['group']}: {g['look_for']} Examples: " + "; ".join(g["examples"]) + "."
                   for i, g in enumerate(SIG["groups"], 1))
SIG_MODEL, SIG_INTEGRATION = "gpt-4.1-mini", "0b8f6a52-3c1d-4e7a-9a3f-5d2c8e1b7f40"
SIG_FLAGS = ["--signals-model", SIG_MODEL, "--signals-integration-id", SIG_INTEGRATION]
SIG_RUNS = []   # every fake used below, checked for scan calls at the end


def signals_fake(config=None):
    f = SignalsAO(PRESETS, with_stream=True)
    f.views[0]["is_default"] = False
    if config is not None:
        f.signals[f.sid("Client Value")] = copy.deepcopy(config)
    SIG_RUNS.append(f)
    return f


def signals_puts(f):
    return [b for m, p_, b in f.requests if m == "PUT" and SIGNALS_PATH.fullmatch(p_)]


SAME = {"model": "claude-x", "integration_id": "6d1e2f3a-0000-4000-8000-000000000001", "run_mode": "ON_DEMAND",
        "scheduled_runs_enabled": False, "user_preferences": {"focus_on": FOCUS, "dont_focus_on": SIG["ignore"]},
        "notification_severities": ["HIGH"], "next_scan_at": None, "updated_at": "2026-12-03T10:00:00Z"}
check("setup_stream: the Signals text equals the one written by hand",
      setup_stream.signals_preferences(STREAM) == {"focus_on": FOCUS, "dont_focus_on": SIG["ignore"]})

sf = signals_fake(SAME)
d, out = deps(sf)
check("Signals configuration equal: exit 0", setup_stream.main(["--apply"], d) == 0, out.getvalue()[-300:])
check("Signals configuration equal: an ok line and no PUT",
      not signals_puts(sf) and "ok         Signals configuration" in out.getvalue(), out.getvalue()[-300:])

for label, change in (("different text", {"user_preferences": {"focus_on": "old text", "dont_focus_on": ""}}),
                      ("a schedule enabled", {"run_mode": "SCHEDULED", "scheduled_runs_enabled": True}),
                      ("only what to ignore differs", {"user_preferences": {"focus_on": FOCUS, "dont_focus_on": "old"}}),
                      ("only the run mode differs", {"run_mode": "SCHEDULED"}),
                      ("only scheduled runs are on", {"scheduled_runs_enabled": True}),
                      ("preferences that are not an object", {"user_preferences": ["old"]})):
    sf = signals_fake(dict(SAME, **change))
    d, out = deps(sf)
    check(f"Signals configuration, {label}, dry run: exit 0, no PUT, a would-set line",
          setup_stream.main([], d) == 0 and not signals_puts(sf)
          and "would set  Signals configuration: model 'claude-x', on demand, no schedule" in out.getvalue(),
          out.getvalue()[-300:])
    d, out = deps(sf)
    check(f"Signals configuration, {label}, --apply: exit 0", setup_stream.main(["--apply"], d) == 0,
          out.getvalue()[-300:])
    puts = signals_puts(sf)
    check(f"Signals configuration, {label}: one PUT keeping the model and integration, on demand, no schedule",
          len(puts) == 1 and puts[0]["model"] == "claude-x"
          and puts[0]["integration_id"] == SAME["integration_id"] and puts[0]["run_mode"] == "ON_DEMAND"
          and puts[0]["scheduled_runs_enabled"] is False
          and puts[0]["user_preferences"] == {"focus_on": FOCUS, "dont_focus_on": SIG["ignore"]}
          and puts[0]["notification_severities"] == ["HIGH"] and puts[0].get("schedule", 0) is None, str(puts))
    check(f"Signals configuration, {label}: a set line naming the model",
          "set        Signals configuration: model 'claude-x', on demand, no schedule" in out.getvalue())
    d, out = deps(sf)
    setup_stream.main(["--apply"], d)
    check(f"Signals configuration, {label}: a second run is ok and sends no PUT",
          len(signals_puts(sf)) == 1 and "ok         Signals configuration" in out.getvalue(), out.getvalue()[-300:])

for argv in ([], ["--apply"]):
    sf = signals_fake()
    d, out = deps(sf)
    rc = setup_stream.main(argv, d)
    check(f"no Signals configuration, no flags ({' '.join(argv) or 'dry run'}): exit 0, no PUT, the two flags "
          "named, the text printed",
          rc == 0 and not signals_puts(sf) and "--signals-model" in out.getvalue()
          and "--signals-integration-id" in out.getvalue() and "not written" in out.getvalue()
          and SIG["ignore"] in out.getvalue(), out.getvalue()[-400:])
for only in (SIG_FLAGS[:2], SIG_FLAGS[2:]):
    sf = signals_fake()
    d, out = deps(sf)
    check(f"no Signals configuration, only {only[0]}: exit 0 and no PUT",
          setup_stream.main(["--apply"] + only, d) == 0 and not signals_puts(sf), out.getvalue()[-300:])
sf = signals_fake()
d, out = deps(sf)
check("no Signals configuration, both flags, dry run: no PUT, a would-set line",
      setup_stream.main(SIG_FLAGS, d) == 0 and not signals_puts(sf) and "would set  Signals" in out.getvalue())
d, out = deps(sf)
check("no Signals configuration, both flags, --apply: exit 0",
      setup_stream.main(["--apply"] + SIG_FLAGS, d) == 0, out.getvalue()[-300:])
puts = signals_puts(sf)
check("no Signals configuration, both flags: one PUT with them, on demand, no schedule",
      puts == [{"model": SIG_MODEL, "integration_id": SIG_INTEGRATION, "run_mode": "ON_DEMAND",
                "schedule": None, "scheduled_runs_enabled": False,
                "user_preferences": {"focus_on": FOCUS, "dont_focus_on": SIG["ignore"]}}], str(puts))
d, out = deps(sf)
setup_stream.main(["--apply"], d)
check("after the first write, a run without flags is ok",
      len(signals_puts(sf)) == 1 and "ok         Signals configuration" in out.getvalue(), out.getvalue()[-300:])
# what the tenant holds for notifications goes back as it was, an empty list included
sf = signals_fake(dict(SAME, notification_severities=[], user_preferences={"focus_on": "", "dont_focus_on": ""}))
d, out = deps(sf)
setup_stream.main(["--apply"], d)
puts = signals_puts(sf)
check("an empty list of notification severities is sent back as an empty list",
      len(puts) == 1 and puts[0].get("notification_severities") == [], str(puts))
# a schedule saved beside "on demand" is not the wanted state
sf = signals_fake(dict(SAME, schedule={"cron": "0 6 * * *"}))
d, out = deps(sf)
check("a saved schedule, dry run: a would-set line and no ok line",
      setup_stream.main([], d) == 0 and not signals_puts(sf) and "would set  Signals configuration" in out.getvalue()
      and "ok         Signals configuration" not in out.getvalue(), out.getvalue()[-300:])
d, out = deps(sf)
check("a saved schedule, --apply: one PUT that clears it, and no ok line",
      setup_stream.main(["--apply"], d) == 0 and len(signals_puts(sf)) == 1
      and signals_puts(sf)[0].get("schedule", 0) is None
      and "ok         Signals configuration" not in out.getvalue(), out.getvalue()[-300:])
d, out = deps(sf)
setup_stream.main(["--apply"], d)
check("a saved schedule: the second run finds it cleared and sends no PUT",
      len(signals_puts(sf)) == 1 and "ok         Signals configuration" in out.getvalue(), out.getvalue()[-300:])
# a configuration with no integration keeps none
sf = signals_fake(dict(SAME, integration_id=None, user_preferences={"focus_on": "", "dont_focus_on": ""}))
d, out = deps(sf)
rc = setup_stream.main(["--apply"] + SIG_FLAGS, d)
check("an existing configuration without an integration is written back without one, whatever the flags say",
      rc == 0 and [(b["model"], b["integration_id"]) for b in signals_puts(sf)] == [("claude-x", None)],
      out.getvalue()[-300:])
# an existing configuration with no model takes the flags, and without them the run stops
for argv, want_rc in ((["--apply"] + SIG_FLAGS, 0), (["--apply"], 2)):
    sf = signals_fake(dict(SAME, model=None, user_preferences={"focus_on": "", "dont_focus_on": ""}))
    d, out = deps(sf)
    rc = setup_stream.main(argv, d)
    puts = signals_puts(sf)
    check(f"an existing configuration without a model ({'with' if want_rc == 0 else 'without'} the flags): "
          + ("one PUT with the flag's model and the tenant's integration" if want_rc == 0 else "stopped, no PUT"),
          rc == want_rc and ([(b["model"], b["integration_id"]) for b in puts] == [(SIG_MODEL, SAME["integration_id"])]
                             if want_rc == 0 else not puts and "--signals-model" in out.getvalue()),
          out.getvalue()[-300:])
# the text to paste is the text the script writes
check("the text to paste holds both texts the script writes",
      FOCUS in setup_stream.signals_text(STREAM) and SIG["ignore"] in setup_stream.signals_text(STREAM))


class SignalsFails(SignalsAO):
    """Answers one method on signals/configuration with an error status."""

    def __init__(self, *a, fail=None, **kw):
        super().__init__(*a, **kw)
        self.fail = fail            # (method, status)

    def _api(self, method, path, params, body, headers=None):
        if self.fail and method == self.fail[0] and SIGNALS_PATH.fullmatch("/ao/api" + path):
            return Resp(self.fail[1], {"detail": "refused"})
        return super()._api(method, path, params, body, headers)


class SignalsBare(SignalsAO):
    """Answers the read of signals/configuration with 200 and no "data" object."""

    def _api(self, method, path, params, body, headers=None):
        if method == "GET" and SIGNALS_PATH.fullmatch("/ao/api" + path):
            return Resp(200, {"data": None})
        return super()._api(method, path, params, body, headers)


sf = SignalsBare(PRESETS, with_stream=True)
sf.views[0]["is_default"] = False
SIG_RUNS.append(sf)
d, out = deps(sf)
rc = setup_stream.main(["--apply"] + SIG_FLAGS, d)
check("a read that answers 200 without a configuration stops the run and writes nothing, flags or not",
      rc == 2 and not signals_puts(sf) and "setup_stream: stopped" in out.getvalue(), out.getvalue()[-300:])

for label, fail, config in (("the read answers 500", ("GET", 500), SAME),
                            ("the write answers 422", ("PUT", 422),
                             dict(SAME, user_preferences={"focus_on": "", "dont_focus_on": ""}))):
    sf = SignalsFails(PRESETS, with_stream=True, fail=fail)
    sf.views[0]["is_default"] = False
    sf.signals[sf.sid("Client Value")] = copy.deepcopy(config)
    kept = copy.deepcopy(sf.signals)
    SIG_RUNS.append(sf)
    d, out = deps(sf)
    rc = setup_stream.main(["--apply"], d)
    result = [ln for ln in out.getvalue().splitlines() if ln.startswith("RESULT:")]
    check(f"Signals configuration, {label}: the run stops with exit 2 and says so",
          rc == 2 and len(result) == 1 and "setup_stream: stopped" in result[0], out.getvalue()[-300:])
    check(f"Signals configuration, {label}: nothing is stored, no ok or set line, no token in the output",
          sf.signals == kept and "Signals configuration:" not in out.getvalue() and TOKEN not in out.getvalue(),
          out.getvalue()[-300:])
# a configuration already there keeps its model and integration whatever the flags say
sf = signals_fake(dict(SAME, user_preferences={"focus_on": "", "dont_focus_on": ""}))
d, out = deps(sf)
setup_stream.main(["--apply"] + SIG_FLAGS, d)
check("an existing configuration keeps its model and integration over the flags",
      [(b["model"], b["integration_id"]) for b in signals_puts(sf)] == [("claude-x", SAME["integration_id"])])
SIG_RUNS += [fake, rich_fake, wf]
check("setup_stream never calls a scan endpoint (start, schedule or list)",
      not [p_ for f in SIG_RUNS for _, p_, _ in f.requests if "scan" in p_],
      str([p_ for f in SIG_RUNS for _, p_, _ in f.requests if "scan" in p_]))
check("setup_stream only reads and writes signals/configuration among the Signals paths",
      all(SIGNALS_PATH.fullmatch(p_) for f in SIG_RUNS for _, p_, _ in f.requests if "signals" in p_))

# --- push_controls
before = fake.snapshot()
mark = len(fake.requests)
d, out = deps(fake)
check("push_controls dry run: exit 0", push_controls.main([], d) == 0, out.getvalue()[-300:])
check("push_controls dry run: nothing written",
      not [r for r in fake.requests[mark:] if r[0] != "GET"] and fake.snapshot() == before)
check("push_controls dry run: a table of the five", all(nm in out.getvalue() for nm in D.CONTROL_NAMES))
mark = len(fake.requests)
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
check("push_controls --apply: exit 0", rc == 0, out.getvalue()[-500:])
w = [(m, re.sub(r"/\d+", "/N", p)) for m, p, _ in fake.requests[mark:] if m != "GET"]
AC = "/ao/agent-control/api/v1"
want = [("POST", "/ao/api/projects/proj-1/log_streams")]
for _ in names:
    want += [("PUT", AC + "/controls"), ("PUT", AC + "/control-bindings"), ("PUT", AC + "/control-bindings")]
want.append(("POST", AC + "/auth/runtime-token-exchange"))
for c in CONTROLS["controls"]:
    want += [("POST", AC + "/evaluation")] * len(c["probes"]) + [("PATCH", AC + "/control-bindings/N")]
want += [("DELETE", AC + "/control-bindings/N")] * len(names) + [("DELETE", "/ao/api/projects/proj-1/log_streams/stream-N")]
w = [(m, re.sub(r"stream-\d+", "stream-N", p)) for m, p in w]
check("push_controls --apply: probe stream, create+bind x5, token, probes then enable, unbind and delete the "
      "probe stream, in order", w == want, str(w[-8:]))
probe = next(j["target_id"] for m, p_, j in fake.requests[mark:] if p_.endswith("/evaluation"))
for nm in names:
    c = fake.control_named(nm)
    check(f"{nm}: enabled on Client Value after its probes passed", fake.binding_of(c["id"], cv)["enabled"])
check("push_controls --apply: the probe stream is gone after the run", not fake.sid("Client Value control probe")
      and probe not in fake.streams and fake.sid("Client Value"))
check("push_controls --apply: no binding is left on a stream that no longer exists",
      all(b["target_id"] in fake.streams for b in fake.bindings.values()))
foreign = fake.control_named("PseudoCoAssistant-someone-elses")
check("push_controls never touches another Control", foreign and foreign["data"] == {"x": 1}
      and all(b["enabled"] for b in fake.bindings.values() if b["control_id"] == foreign["id"]))
probes_sent = [j for m, p, j in fake.requests[mark:] if p.endswith("/evaluation")]
check("probes go to the probe stream, never the Client Value stream",
      probes_sent and all(j["target_id"] == probe != cv for j in probes_sent))

# a clean re-run: the data already equals the definitions, the bindings are enabled
mark = len(fake.requests)
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
w = [m + " " + re.sub(r"stream-\d+", "stream-N", re.sub(r"/\d+", "/N", p_)) for m, p_, _ in fake.requests[mark:]
     if m != "GET"]
check("push_controls clean re-run: exit 0, a probe stream for the run, probes, then it is deleted", rc == 0
      and set(w) == {"POST /ao/api/projects/proj-1/log_streams", "PUT /ao/agent-control/api/v1/control-bindings",
                     "POST /ao/agent-control/api/v1/auth/runtime-token-exchange",
                     "POST /ao/agent-control/api/v1/evaluation", "DELETE /ao/agent-control/api/v1/control-bindings/N",
                     "DELETE /ao/api/projects/proj-1/log_streams/stream-N"}
      and not fake.sid("Client Value control probe"), str(w))
check("push_controls clean re-run: every binding it made is on the probe stream",
      all(j["target_id"] != cv for m, p_, j in fake.requests[mark:] if m == "PUT" and p_.endswith("/control-bindings")))
check("push_controls clean re-run: no PATCH of a binding and no PUT of data",
      not [x for x in w if x.startswith("PATCH") or x.endswith("/data")], str(w))
check("push_controls clean re-run: every binding still enabled",
      all(fake.binding_of(fake.control_named(nm)["id"], cv)["enabled"] for nm in names))

# a refused data update after the hold-off: the run stops and names what it left disabled
for nm in (D.OFF_TOPIC, D.UNASSIGNED):
    fake.control_named(nm)["data"]["description"] = "an older description"
fake.refuse_data = {D.UNASSIGNED}
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
result = [l for l in out.getvalue().splitlines() if l.startswith("RESULT:")]
check("push_controls: a refused data update stops the run (exit 2)", rc == 2, out.getvalue()[-400:])
check("push_controls: the RESULT line names every binding left disabled on Client Value",
      len(result) == 1 and "stopped" in result[0] and D.OFF_TOPIC in result[0] and D.UNASSIGNED in result[0]
      and all(nm not in result[0] for nm in names if nm not in (D.OFF_TOPIC, D.UNASSIGNED)), str(result))
check("push_controls: a run that stops on an error still deletes the probe stream",
      not fake.sid("Client Value control probe") and "deleted    the probe stream" in out.getvalue())
check("push_controls: the bindings it names are the ones disabled",
      sorted(nm for nm in names if not fake.binding_of(fake.control_named(nm)["id"], cv)["enabled"])
      == sorted([D.OFF_TOPIC, D.UNASSIGNED]))
fake.refuse_data = set()
d, out = deps(fake)
check("push_controls: the next run updates, probes and enables them again", push_controls.main(["--apply"], d) == 0
      and all(fake.binding_of(fake.control_named(nm)["id"], cv)["enabled"] for nm in names), out.getvalue()[-400:])

# update run with a sabotaged Control: it stays disabled, the others are enabled
for nm in names:
    fake.control_named(nm)["data"]["description"] = "an older description"
fake.sabotage = {D.STEER_FIGURES}
mark = len(fake.requests)
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
check("push_controls: a failed probe exits non-zero", rc == 1)
steer = fake.control_named(D.STEER_FIGURES)
check("push_controls: a failed probe leaves the binding disabled", not fake.binding_of(steer["id"], cv)["enabled"])
check("push_controls: the others are enabled again",
      all(fake.binding_of(fake.control_named(nm)["id"], cv)["enabled"] for nm in names if nm != D.STEER_FIGURES))
w = [m + " " + p for m, p, _ in fake.requests[mark:] if m != "GET"]
check("push_controls update: held off (PATCH) before the data is replaced, no new Control",
      w[0].endswith("/log_streams") and w[1].startswith("PATCH") and "PUT /ao/agent-control/api/v1/controls" not in w
      and any(x.endswith("/data") for x in w), str(w[:3]))
check("push_controls update: no second binding is created on Client Value",
      not any(m == "PUT" and p_.endswith("/control-bindings") and j["target_id"] == cv
              for m, p_, j in fake.requests[mark:]))
check("push_controls: FAIL is reported", "FAIL" in out.getvalue())
check("push_controls: the RESULT line names the binding a failed probe left disabled",
      any(l.startswith("RESULT:") and D.STEER_FIGURES in l for l in out.getvalue().splitlines()))
# the same data with the probe still failing: not re-enabled
d, out = deps(fake)
push_controls.main(["--apply"], d)
check("push_controls: a binding whose probe still fails is not re-enabled",
      not fake.binding_of(steer["id"], cv)["enabled"])
fake.sabotage = set()
# a stopped run names a binding already disabled by an earlier run that it never reached
for nm in names:
    fake.control_named(nm)["data"]["description"] = "an older description"
fake.refuse_data = {D.UNASSIGNED}
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
result = [l for l in out.getvalue().splitlines() if l.startswith("RESULT:")]
disabled_now = sorted(nm for nm in names if not fake.binding_of(fake.control_named(nm)["id"], cv)["enabled"])
check("push_controls: a stopped run also names a disabled binding it never reached",
      rc == 2 and len(result) == 1 and "stopped" in result[0] and D.STEER_FIGURES in result[0]
      and D.STEER_FIGURES in disabled_now, str(result))
check("push_controls: a stopped run names exactly the bindings disabled on Client Value",
      len(result) == 1 and sorted(nm for nm in names if nm in result[0]) == disabled_now,
      f"{result} vs {disabled_now}")
fake.refuse_data = set()
# ... also when the run stops on the very next read, the bindings of a probe stream an
# earlier run could not delete
leftover = fake.add_stream("Client Value control probe")
for nm in names:
    fake.bindings[next(fake._ids)] = {"control_id": fake.control_named(nm)["id"], "target_id": leftover,
                                      "enabled": True}
fake.refuse_bindings = {leftover}
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
result = [l for l in out.getvalue().splitlines() if l.startswith("RESULT:")]
check("push_controls: a run that stops reading the probe stream's bindings still names the disabled bindings",
      rc == 2 and len(result) == 1 and "stopped" in result[0] and bool(disabled_now)
      and sorted(nm for nm in names if nm in result[0]) == disabled_now, f"{result} vs {disabled_now}")
fake.refuse_bindings = set()
d, out = deps(fake)
check("push_controls: the dry run says a probe stream is left from an earlier run",
      push_controls.main([], d) == 0 and "left from an earlier run" in out.getvalue(), out.getvalue()[-300:])
mark = len(fake.requests)
d, out = deps(fake)
check("push_controls: the next run enables all five", push_controls.main(["--apply"], d) == 0
      and all(fake.binding_of(fake.control_named(nm)["id"], cv)["enabled"] for nm in names), out.getvalue()[-400:])
check("push_controls: the next run probes on the leftover probe stream, then deletes it",
      leftover not in fake.streams and not [m for m, p_, _ in fake.requests[mark:] if p_.endswith("/log_streams")]
      and not [b for b in fake.bindings.values() if b["target_id"] == leftover])
# a probe stream that holds another Control's binding is kept, ours are removed from it
shared = fake.add_stream("Client Value control probe")
fake.bindings[next(fake._ids)] = {"control_id": foreign["id"], "target_id": shared, "enabled": True}
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
check("push_controls: a probe stream with another Control's binding is kept, ours are removed", rc == 0
      and shared in fake.streams and [b["control_id"] for b in fake.bindings.values() if b["target_id"] == shared]
      == [foreign["id"]] and "kept       the probe stream" in out.getvalue(), out.getvalue()[-300:])
fake.bindings = {i: b for i, b in fake.bindings.items() if b["target_id"] != shared}
fake.streams.pop(shared); fake.metric.pop(shared)
# a first run that stops at the first create names all five (none is bound yet)


class FailCreate(FakeAO):
    """Answers the creation of a Control with a server error."""

    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        if method == "PUT" and url.endswith("/ao/agent-control/api/v1/controls"):
            self.requests.append((method, url, json))
            import clientvalue_fakes
            return clientvalue_fakes.Resp(500, {"detail": "server error"})
        return super().request(method, url, params=params, json=json, headers=headers)


fresh = FailCreate(PRESETS, with_stream=True)
d, out = deps(fresh)
rc = push_controls.main(["--apply"], d)
result = [l for l in out.getvalue().splitlines() if l.startswith("RESULT:")]
check("push_controls: a first run that stops at once names all five as not enabled",
      rc == 2 and len(result) == 1 and all(nm in result[0] for nm in names), str(result))

# rollback (a probe stream an earlier run left behind, with our bindings on it)
leftover = fake.add_stream("Client Value control probe")
for nm in names:
    fake.bindings[next(fake._ids)] = {"control_id": fake.control_named(nm)["id"], "target_id": leftover,
                                      "enabled": True}
before = fake.snapshot()
d, out = deps(fake)
push_controls.main(["--delete"], d)
check("push_controls --delete dry run: nothing written", fake.snapshot() == before)
d, out = deps(fake)
push_controls.main(["--unbind", "--apply"], d)
ours = [fake.control_named(nm)["id"] for nm in names]
check("--unbind: none of ours is bound", not [b for b in fake.bindings.values() if b["control_id"] in ours])
check("--unbind: the Controls are kept", all(fake.control_named(nm) for nm in names))
check("--unbind: another Control's binding is kept", any(b["control_id"] == foreign["id"] for b in fake.bindings.values()))
d, out = deps(fake)
push_controls.main(["--delete", "--apply"], d)
check("--delete: the five are deleted, another is kept",
      not any(fake.control_named(nm) for nm in names) and fake.control_named("PseudoCoAssistant-someone-elses"))
check("--delete: the probe stream is deleted, the Client Value stream kept",
      not fake.sid("Client Value control probe") and fake.sid("Client Value"))

# --- push_evaluators
fake = FakeAO(PRESETS, with_stream=True)
cv, med = fake.sid("Client Value"), fake.sid("MedAdvice")
fake.metric[cv]["scorers"] = [copy.deepcopy(RICH)]
before = fake.snapshot()
d, out = deps(fake)
check("push_evaluators dry run: exit 0", push_evaluators.main([], d) == 0, out.getvalue()[-300:])
check("push_evaluators dry run: nothing written (the list query only)", not fake.writes() and fake.snapshot() == before)
med_before = copy.deepcopy(fake.metric[med])
d, out = deps(fake)
check("push_evaluators --apply: exit 0", push_evaluators.main(["--apply"], d) == 0, out.getvalue()[-400:])
w = [(m, re.sub(r"scorer-\d+", "S", p)) for m, p in fake.writes()]
want = []
for e in EVALS["llm"]:
    if e["output_type"] != "categorical":
        want += [("POST", "/ao/api/scorers"), ("POST", "/ao/api/scorers/S/version/llm")]
want.append(("PATCH", f"/ao/api/projects/proj-1/log_streams/{cv}/metric_settings"))
check("push_evaluators --apply: six evaluators created with their prompt, then one PATCH", w == want, str(w))
got = [s["name"] for s in fake.metric[cv]["scorers"]]
check("the stream keeps what it had", "already_there" in got)
check("push_evaluators: an existing entry is written back with every key it had",
      next(x for x in fake.metric[cv]["scorers"] if x["id"] == "keep-me") == RICH)
check("six LLM evaluators and six presets enabled, client_topic left out",
      "client_topic" not in got and all(p["name"] in got for p in PRESETS)
      and sum(1 for e in EVALS["llm"] if e["name"] in got) == 6)
check("presets copied without server-only keys", all("server_only" not in s for s in fake.metric[cv]["scorers"]))
check("no other stream's settings are written", fake.metric[med] == med_before and
      all(p.endswith(f"/{cv}/metric_settings") for m, p in fake.writes() if m == "PATCH"))
llm_entries = [s for s in fake.metric[cv]["scorers"] if s.get("model_name") == "Claude Haiku 4.5"]
check("LLM entries use the judge model and a version id", len(llm_entries) == 6 and
      all(s.get("scorer_version_id") for s in llm_entries))
n = len(fake.requests)
d, out = deps(fake)
push_evaluators.main(["--apply"], d)
check("push_evaluators --apply twice: the second writes nothing",
      not [r for r in fake.requests[n:] if r[0] != "GET" and not r[1].endswith("/scorers/list")])
check("push_evaluators --apply twice: nothing to move, already enabled",
      "already enabled" in out.getvalue() and "->" not in out.getvalue())
# --new-version: a new prompt version per LLM evaluator, and the stream moves to it
pinned = {x["name"]: x["scorer_version_id"] for x in fake.metric[cv]["scorers"] if x.get("model_name") == "Claude Haiku 4.5"}
n = len(fake.requests)
d, out = deps(fake)
check("push_evaluators --apply --new-version: exit 0", push_evaluators.main(["--apply", "--new-version"], d) == 0,
      out.getvalue()[-400:])
latest = {s_["name"]: s_["latest_version"]["id"] for s_ in fake.scorers.values() if s_.get("scorer_type") == "llm"}
now_pinned = {x["name"]: x["scorer_version_id"] for x in fake.metric[cv]["scorers"] if x["name"] in pinned}
check("--new-version: the stream's entries name the new versions",
      now_pinned == {k: latest[k] for k in pinned} and all(now_pinned[k] != pinned[k] for k in pinned),
      f"{pinned} -> {now_pinned}")
patches = [p_ for m, p_, _ in fake.requests[n:] if m == "PATCH"]
check("--new-version: one PATCH, to the Client Value stream only",
      patches == [f"/ao/api/projects/proj-1/log_streams/{cv}/metric_settings"], str(patches))
check("--new-version: old and new version printed per evaluator, never 'already enabled'",
      all(f"{pinned[k]} -> {latest[k]}" in out.getvalue() for k in pinned)
      and "already enabled" not in out.getvalue(), out.getvalue()[-600:])
check("--new-version: an entry the script does not own is untouched",
      next(x for x in fake.metric[cv]["scorers"] if x["id"] == "keep-me") == RICH)
# a stale pin (a version left behind by an earlier run) is moved even without --new-version
stale = next(x for x in fake.metric[cv]["scorers"] if x["name"] == "work_relevance")
stale_before = dict(stale, scorer_version_id="ver-stale", threshold=0.8)
fake.metric[cv]["scorers"] = [stale_before if x is stale else x for x in fake.metric[cv]["scorers"]]
d, out = deps(fake)
push_evaluators.main(["--apply"], d)
moved = next(x for x in fake.metric[cv]["scorers"] if x["name"] == "work_relevance")
check("a stale pinned version is moved to the latest and reported, other keys kept",
      moved == dict(stale_before, scorer_version_id=latest["work_relevance"])
      and f"ver-stale -> {latest['work_relevance']}" in out.getvalue() and "already enabled" not in out.getvalue(),
      out.getvalue()[-400:])
d, out = deps(fake)
push_evaluators.main(["--apply", "--include-categorical"], d)
check("--include-categorical adds client_topic and model_fit",
      {"client_topic", "model_fit"} <= {s["name"] for s in fake.metric[cv]["scorers"]})
check("model_fit is enabled with the judge model and a version id",
      any(s["name"] == "model_fit" and s.get("model_name") == "Claude Haiku 4.5" and s.get("scorer_version_id")
          for s in fake.metric[cv]["scorers"]))
d, out = deps(fake)
push_evaluators.main(["--disable", "--apply"], d)
check("--disable takes ours off and keeps the rest",
      [s["name"] for s in fake.metric[cv]["scorers"]] == ["already_there"] and fake.metric[med] == med_before)
check("--disable: the entry it keeps is written back with every key it had", fake.metric[cv]["scorers"] == [RICH])

# Hydrated entries, shaped like the saved real GET metric_settings response: the
# server returns each entry with a "scorer_version" object (whose id is the pinned
# version, holding the prompt) and a "chainpoll_template". A move must not send
# the old copies back, and the read-back checks scorer_version.id too.
fake = FakeAO(PRESETS, with_stream=True)
fake.hydrate = True
cv = fake.sid("Client Value")
d, out = deps(fake)
push_evaluators.main(["--apply"], d)
ours = {x["id"]: x for x in fake.metric[cv]["scorers"] if x.get("model_name") == "Claude Haiku 4.5"}
check("hydrated fake: every entry carries scorer_version and chainpoll_template, as the live server returns",
      len(ours) == 6 and all(x["scorer_version"]["id"] == x["scorer_version_id"] and x["chainpoll_template"]
                             for x in ours.values()))
read_before = copy.deepcopy(fake.metric[cv]["scorers"])
# dry run with --new-version: a "would move" line per evaluator, never "already enabled"
n = len(fake.requests)
d, out = deps(fake)
check("dry run --new-version: exit 0", push_evaluators.main(["--new-version"], d) == 0, out.getvalue()[-400:])
check("dry run --new-version: a 'would move' line per evaluator on the stream",
      all(re.search(rf"would move\s+{re.escape(x['name'])}: version {re.escape(x['scorer_version_id'])} -> "
                    r"\(new version\)", out.getvalue()) for x in ours.values()), out.getvalue()[-800:])
check("dry run --new-version: never 'already enabled', nothing written",
      "already enabled" not in out.getvalue() and "Dry run: nothing changed." in out.getvalue()
      and not [r for r in fake.requests[n:] if r[0] != "GET" and not r[1].endswith("/scorers/list")])
# --apply --new-version: the PATCH sends moved entries without the old hydrated copies
n = len(fake.requests)
d, out = deps(fake)
check("hydrated --apply --new-version: exit 0", push_evaluators.main(["--apply", "--new-version"], d) == 0,
      out.getvalue()[-600:])
sent = next(b_ for m, p_, b_ in fake.requests[n:] if m == "PATCH")["scorers"]
sent_ours = [x for x in sent if x["id"] in ours]
check("a moved entry is sent with the new scorer_version_id and without scorer_version or chainpoll_template",
      len(sent_ours) == 6 and all("scorer_version" not in x and "chainpoll_template" not in x
                                  and x["scorer_version_id"] != ours[x["id"]]["scorer_version_id"] for x in sent_ours),
      json.dumps(sent_ours[:1])[:400])
check("a moved entry keeps every other key as read",
      all({k: v for k, v in x.items() if k != "scorer_version_id"}
          == {k: v for k, v in ours[x["id"]].items() if k not in ("scorer_version_id", "scorer_version",
                                                                   "chainpoll_template")} for x in sent_ours))
check("an entry that is not moved (a preset) is written back as read, hydrated keys included",
      [x for x in sent if x["id"] not in ours] == [x for x in read_before if x["id"] not in ours])
after = {x["id"]: x for x in fake.metric[cv]["scorers"] if x["id"] in ours}
check("after the move the server's scorer_version names the new version",
      all(x["scorer_version"]["id"] == x["scorer_version_id"] != ours[i]["scorer_version_id"] for i, x in after.items()))
# a moved entry takes model_name, num_judges and cot_enabled from the
# definitions, as a newly built entry does, not the old hydrated values
JUDGE = {"model_name": EVALS["judge_model"], "num_judges": EVALS["num_judges"], "cot_enabled": EVALS["cot_enabled"]}
OLD_JUDGE = {"model_name": "Old Judge 1.0", "num_judges": 3, "cot_enabled": not EVALS["cot_enabled"]}
fake.metric[cv]["scorers"] = [dict(x, **OLD_JUDGE) if x["id"] in ours else x for x in fake.metric[cv]["scorers"]]
n = len(fake.requests)
d, out = deps(fake)
rc = push_evaluators.main(["--apply", "--new-version"], d)
sent = next(b_ for m, p_, b_ in fake.requests[n:] if m == "PATCH")["scorers"]
sent_ours = [x for x in sent if x["id"] in ours]
check("a moved entry is sent with the definitions' model_name, num_judges and cot_enabled",
      rc == 0 and len(sent_ours) == 6 and all({k: x.get(k) for k in JUDGE} == JUDGE for x in sent_ours),
      json.dumps([{k: x.get(k) for k in JUDGE} for x in sent_ours[:2]]) + out.getvalue()[-300:])
# a server that keeps the old judge settings: the read-back reports it
judged_id = next(iter(ours))
fake.judge_stuck = {judged_id: dict(OLD_JUDGE)}
d, out = deps(fake)
rc = push_evaluators.main(["--apply", "--new-version"], d)
check("read-back: a moved entry still on the old judge model, count or chain of thought is a FAIL, exit 1",
      rc == 1 and re.search(rf"judge settings differ after the PATCH: .*{re.escape(ours[judged_id]['name'])}",
                            out.getvalue()) is not None and "Old Judge 1.0" in out.getvalue(), out.getvalue()[-600:])
# Recovery: the entry is now on the wanted version but still holds the old judge
# settings. A plain run sees it: the dry run prints "would reset", --apply sends
# the definitions' settings again, and neither says "already enabled".
n = len(fake.requests)
d, out = deps(fake)
rc = push_evaluators.main([], d)
check("dry run: an entry on the wanted version with other judge settings is a 'would reset' line, nothing written",
      rc == 0 and re.search(rf"would reset\s+{re.escape(ours[judged_id]['name'])}: judge settings", out.getvalue())
      is not None and "Old Judge 1.0" in out.getvalue() and "already enabled" not in out.getvalue()
      and not [r for r in fake.requests[n:] if r[0] != "GET" and not r[1].endswith("/scorers/list")],
      out.getvalue()[-600:])
d, out = deps(fake)
rc = push_evaluators.main(["--apply"], d)
check("plain --apply while the server keeps the old judge settings: a FAIL, exit 1, never 'already enabled'",
      rc == 1 and "judge settings differ after the PATCH" in out.getvalue()
      and "already enabled" not in out.getvalue(), out.getvalue()[-600:])
fake.judge_stuck = {}
n = len(fake.requests)
d, out = deps(fake)
rc = push_evaluators.main(["--apply"], d)
reset = next(x for x in fake.metric[cv]["scorers"] if x["id"] == judged_id)
sent = [b_ for m, p_, b_ in fake.requests[n:] if m == "PATCH"]
check("plain --apply resets the judge settings of an entry on the wanted version, and reads back right",
      rc == 0 and {k: reset.get(k) for k in JUDGE} == JUDGE and len(sent) == 1
      and re.search(rf"reset\s+{re.escape(ours[judged_id]['name'])}: judge settings", out.getvalue()) is not None,
      out.getvalue()[-600:])
check("a reset entry keeps its version and is sent without the hydrated copies; the other entries are sent as read",
      len(sent) == 1 and all(
          ("scorer_version" not in x and "chainpoll_template" not in x
           and x["scorer_version_id"] == reset["scorer_version_id"]) if x["id"] == judged_id
          else ("scorer_version" in x) for x in sent[0]["scorers"] if x["id"] in ours))
d, out = deps(fake)
check("after the reset a plain --apply finds nothing to do",
      push_evaluators.main(["--apply"], d) == 0 and "already enabled" in out.getvalue(), out.getvalue()[-300:])
# a server whose hydrated scorer_version keeps the old version: the read-back reports it
stuck_id = next(iter(ours))
stuck_name = ours[stuck_id]["name"]
fake.hydrate_stuck = {stuck_id: "ver-old-stuck"}
d, out = deps(fake)
rc = push_evaluators.main(["--apply", "--new-version"], d)
check("read-back: scorer_version.id still on another version is a FAIL, exit 1",
      rc == 1 and re.search(rf"still on another version after the PATCH: .*{re.escape(stuck_name)} \(.*ver-old-stuck",
                            out.getvalue()) is not None, out.getvalue()[-600:])
# an entry whose scorer_version_id is right but whose hydrated scorer_version is stale is moved
fake.hydrate_stuck = {}
fake.metric[cv]["scorers"] = [dict(x, scorer_version=dict(x["scorer_version"], id="ver-left-behind"))
                              if x["id"] == stuck_id else x for x in fake.metric[cv]["scorers"]]
d, out = deps(fake)
rc = push_evaluators.main(["--apply"], d)
fixed = next(x for x in fake.metric[cv]["scorers"] if x["id"] == stuck_id)
check("a stale hydrated scorer_version is moved and then reads back right",
      rc == 0 and fixed["scorer_version"]["id"] == fixed["scorer_version_id"]
      and f"ver-left-behind" in out.getvalue(), out.getvalue()[-500:])
# client_topic is one of the definitions' evaluators (--disable takes it off): once it
# is on the stream, a run without --include-categorical keeps its entry in line, and a
# run without the option never adds it.
check("a plain run has not added client_topic",
      "client_topic" not in [x["name"] for x in fake.metric[cv]["scorers"]])
d, out = deps(fake)
push_evaluators.main(["--apply", "--include-categorical"], d)
fake.metric[cv]["scorers"] = [dict(x, model_name="Old Judge 1.0") if x["name"] == "client_topic" else x
                              for x in fake.metric[cv]["scorers"]]
n = len(fake.requests)
d, out = deps(fake)
rc = push_evaluators.main([], d)
check("dry run: client_topic on the stream with another judge is a 'would reset' line, never 'already enabled'",
      rc == 0 and re.search(r"would reset\s+client_topic: judge settings", out.getvalue()) is not None
      and "already enabled" not in out.getvalue()
      and not [r for r in fake.requests[n:] if r[0] != "GET" and not r[1].endswith("/scorers/list")],
      out.getvalue()[-500:])
d, out = deps(fake)
rc = push_evaluators.main(["--apply"], d)
topic = next(x for x in fake.metric[cv]["scorers"] if x["name"] == "client_topic")
check("plain --apply: client_topic on the stream with another judge is reset and reads back right",
      rc == 0 and topic["model_name"] == EVALS["judge_model"] and "already enabled" not in out.getvalue()
      and re.search(r"reset\s+client_topic: judge settings", out.getvalue()) is not None, out.getvalue()[-500:])
fake.metric[cv]["scorers"] = [dict(x, scorer_version_id="ver-topic-stale",
                                   scorer_version=dict(x["scorer_version"], id="ver-topic-stale"))
                              if x["name"] == "client_topic" else x for x in fake.metric[cv]["scorers"]]
d, out = deps(fake)
rc = push_evaluators.main(["--apply"], d)
topic = next(x for x in fake.metric[cv]["scorers"] if x["name"] == "client_topic")
check("plain --apply: client_topic on a stale version is moved to its latest",
      rc == 0 and topic["scorer_version_id"] != "ver-topic-stale"
      and topic["scorer_version"]["id"] == topic["scorer_version_id"]
      and re.search(r"move\s+client_topic: version ver-topic-stale -> ", out.getvalue()) is not None,
      out.getvalue()[-500:])
d, out = deps(fake)
check("then a plain --apply finds nothing to do",
      push_evaluators.main(["--apply"], d) == 0 and "already enabled" in out.getvalue(), out.getvalue()[-300:])
# Entries are matched by evaluator id. One that carries a definitions name under
# another id is not this run's to change: the run says so, not "already enabled".
topic = next(x for x in fake.metric[cv]["scorers"] if x["name"] == "client_topic")
fake.metric[cv]["scorers"] = [dict(x, id="scorer-old-topic", model_name="Old Judge 1.0") if x is topic else x
                              for x in fake.metric[cv]["scorers"]]
for argv in ([], ["--apply"]):
    n = len(fake.requests)
    d, out = deps(fake)
    rc = push_evaluators.main(argv, d)
    check(f"{' '.join(argv) or 'dry run'}: an entry named client_topic under another evaluator id is reported, "
          "left alone, and the run does not say 'already enabled'",
          rc == 0 and "already enabled" not in out.getvalue()
          and re.search(r"client_topic: .*another evaluator id \(scorer-old-topic\)", out.getvalue()) is not None
          and not [m for m, p_, b_ in fake.requests[n:] if m == "PATCH"], out.getvalue()[-500:])
fake.metric[cv]["scorers"] = [topic if x.get("id") == "scorer-old-topic" else x for x in fake.metric[cv]["scorers"]]
# a dry run whose evaluators do not exist yet does not say "already enabled"
fake = FakeAO(PRESETS, with_stream=True)
cv = fake.sid("Client Value")
fake.metric[cv]["scorers"] = [dict(e) for e in fake.metric[fake.sid("MedAdvice")]["scorers"]]
d, out = deps(fake)
push_evaluators.main([], d)
check("dry run, evaluators not created yet: 'Would enable' names them, never 'already enabled'",
      "already enabled" not in out.getvalue() and "work_relevance" in out.getvalue().split("Would enable")[-1],
      out.getvalue()[-500:])

# --definitions: a file that names a Control or stream outside the committed definitions is refused
foreign_defs = {
    "a Control outside the five": lambda x: x["controls"][0].update(name="PseudoCoAssistant-block-test-canary"),
    "another Agent stream": lambda x: x.update(agent_stream="MedAdvice"),
    "another probe stream": lambda x: x.update(probe_stream="MedAdvice"),
}
for label, change in foreign_defs.items():
    for argv in (["--apply"], ["--delete", "--apply"], []):
        bad_defs = copy.deepcopy(CONTROLS)
        change(bad_defs)
        path = TMP / "foreign-controls.json"
        path.write_text(json.dumps(bad_defs))
        fake = FakeAO(PRESETS, with_stream=True)
        before = fake.snapshot()
        d, out = deps(fake)
        rc = push_controls.main(argv + ["--definitions", str(path)], d)
        check(f"--definitions with {label} ({' '.join(argv) or 'dry run'}): exit 2, no request",
              rc == 2 and not fake.requests and fake.snapshot() == before
              and "RESULT: " in out.getvalue() and "refused" in out.getvalue(), out.getvalue()[-300:])
subset_defs = copy.deepcopy(CONTROLS)
subset_defs["controls"] = subset_defs["controls"][:2]
path = TMP / "subset-controls.json"
path.write_text(json.dumps(subset_defs))
fake = FakeAO(PRESETS, with_stream=True)
d, out = deps(fake)
check("--definitions with a subset of the five is accepted", push_controls.main(["--definitions", str(path)], d) == 0,
      out.getvalue()[-300:])
# a stopped run with a subset file still names every one of the committed five
# whose Client Value binding is disabled, also one the file leaves out
fake = FakeAO(PRESETS, with_stream=True)
cv = fake.sid("Client Value")
d, out = deps(fake)
push_controls.main(["--apply"], d)
left_out = CONTROLS["controls"][4]["name"]
fake.binding_of(fake.control_named(left_out)["id"], cv)["enabled"] = False
in_file = subset_defs["controls"][0]["name"]
fake.control_named(in_file)["data"]["description"] = "an older description"
fake.refuse_data = {in_file}
d, out = deps(fake)
rc = push_controls.main(["--apply", "--definitions", str(path)], d)
result = [l for l in out.getvalue().splitlines() if l.startswith("RESULT:")]
disabled_now = sorted(c["name"] for c in CONTROLS["controls"]
                      if not fake.binding_of(fake.control_named(c["name"])["id"], cv)["enabled"])
check("--definitions subset, stopped run: the RESULT line names a disabled binding the file leaves out",
      rc == 2 and len(result) == 1 and "stopped" in result[0] and left_out in result[0], str(result))
check("--definitions subset, stopped run: the RESULT line names exactly the bindings disabled on Client Value",
      len(result) == 1 and sorted(c["name"] for c in CONTROLS["controls"] if c["name"] in result[0]) == disabled_now,
      f"{result} vs {disabled_now}")
fake.refuse_data = set()
# a file with only the five names but a malformed Control is refused before any call, without a traceback
malformed_defs = {
    "a Control without data": lambda x: x["controls"][0].pop("data"),
    "data without a scope": lambda x: x["controls"][1]["data"].pop("scope"),
    "data without a condition": lambda x: x["controls"][2]["data"].pop("condition"),
    "data without an action": lambda x: x["controls"][3]["data"].pop("action"),
    "an action without a decision": lambda x: x["controls"][3]["data"]["action"].pop("decision"),
    "a scope without stages": lambda x: x["controls"][0]["data"]["scope"].update(stages=[]),
    "data that is a list": lambda x: x["controls"][4].update(data=[]),
    "a Control without probes": lambda x: x["controls"][4].pop("probes"),
    "an empty probes list": lambda x: x["controls"][4].update(probes=[]),
    "a probe without facts": lambda x: x["controls"][1]["probes"][0].pop("facts"),
    "a probe fact that is a number": lambda x: x["controls"][1]["probes"][0]["facts"].update(files_returned=1),
    "a probe fact that is an empty string": lambda x: x["controls"][2]["probes"][0]["facts"].update(client_scope=""),
    "a probe fact that is null": lambda x: x["controls"][0]["probes"][0]["facts"].update(client_scope=None),
    "a probe fact that is a list": lambda x: x["controls"][3]["probes"][0]["facts"].update(client_scope=["a"]),
    "a probe that is a string": lambda x: x["controls"][1]["probes"].append("probe"),
    "a Control that is a string": lambda x: x["controls"].append("PseudoCoAssistant-block-off-topic"),
    "a name that is a list": lambda x: x["controls"][0].update(name=["x"]),
    "controls that is a dict": lambda x: x.update(controls={"a": 1}),
}
for label, change in malformed_defs.items():
    for argv in (["--apply"], ["--unbind", "--apply"], []):
        bad_defs = copy.deepcopy(CONTROLS)
        change(bad_defs)
        path = TMP / "malformed-controls.json"
        path.write_text(json.dumps(bad_defs))
        fake = FakeAO(PRESETS, with_stream=True)
        before = fake.snapshot()
        d, out = deps(fake)
        try:
            rc = push_controls.main(argv + ["--definitions", str(path)], d)
            exc = None
        except Exception as e:  # noqa: BLE001
            rc, exc = None, f"{type(e).__name__}: {e}"
        check(f"--definitions with {label} ({' '.join(argv) or 'dry run'}): exit 2, no request, no traceback",
              exc is None and rc == 2 and not fake.requests and fake.snapshot() == before
              and "RESULT: " in out.getvalue() and "refused" in out.getvalue(), exc or out.getvalue()[-300:])
path.write_text("{not json")
d, out = deps(FakeAO(PRESETS, with_stream=True))
check("--definitions with a file that is not JSON: exit 2", push_controls.main(["--definitions", str(path)], d) == 2)

# an error body that echoes the token is scrubbed
fake = FakeAO(PRESETS, with_stream=True)
fake.error_echo = "/ao/agent-control/api/v1/controls"
d, out = deps(fake)
rc = push_controls.main(["--apply"], d)
check("an API error stops the run (exit 2)", rc == 2)
check("an error body echoing the token is redacted", TOKEN not in out.getvalue() and "<redacted>" in out.getvalue())

# ============================================================================ 4. Duo client groups
print("--- 4. provision_client_groups (in-memory Duo)")


class GroupDuo(lab5_fakes.FakeDuo):
    """FakeDuo plus the three calls the rollback makes."""

    def _admin(self, method, path, p):
        parts = path.strip("/").split("/")
        if parts[:3] == ["admin", "v1", "users"] and parts[4:5] == ["groups"] and len(parts) == 6:
            assert method == "DELETE"
            user = self._user(parts[3])
            user["groups"] = [g for g in user["groups"] if g["group_id"] != parts[5]]
            return ""
        if parts[:3] == ["admin", "v2", "groups"] and parts[4:] == ["users"]:
            return [{"user_id": u["user_id"], "username": u["username"]} for u in self.users.values()
                    if any(g["group_id"] == parts[3] for g in u["groups"])]
        if parts[:3] == ["admin", "v1", "groups"] and len(parts) == 4 and method == "DELETE":
            self.groups.pop(parts[3])
            return ""
        return super()._admin(method, path, p)


def duo_run(duo_, argv, root="duo"):
    buf = io.StringIO()
    OUTPUTS.append(buf)
    d = provision_client_groups.Deps(keychain_runner=lab5_fakes.FakeKeychain().runner,
                                     duo_transport=duo_.transport, state_root=TMP / root, out=buf)
    return provision_client_groups.main(argv, d), buf.getvalue()


duo_ = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST:
    duo_.add_user(p["username"])
duo_.add_user("someone.else")
before = copy.deepcopy((duo_.users, duo_.groups))
rc, text = duo_run(duo_, [])
check("Duo dry run: exit 0", rc == 0, text[-300:])
check("Duo dry run: no change sent", not duo_.mutations() and (duo_.users, duo_.groups) == before)
check("Duo dry run: the difference is printed",
      text.count("PLAN") == len(REGISTRY) + sum(len(p["clients"]) for p in CAST), text)
rc, text = duo_run(duo_, ["--apply"])
check("Duo --apply: exit 0", rc == 0, text[-300:])
groups = {c["duo_group"] for c in REGISTRY}
check("Duo --apply: one group per client in clients.json", groups <= {g["name"] for g in duo_.groups.values()})
for p in CAST:
    have = {g["name"] for g in duo_.by_name(p["username"])["groups"]}
    want = {c["duo_group"] for c in REGISTRY if c["key"] in p["clients"]}
    check(f"Duo --apply: {p['username']} is in exactly its clients' groups", have & groups == want)
muts = duo_.mutations()
check("Duo --apply: only group creation and membership adds",
      all(m == "POST" and (pth == "/admin/v1/groups" or re.fullmatch(r"/admin/v1/users/[^/]+/groups", pth))
          for _, m, pth in muts), str(muts))
check("Duo --apply: no status, token, phone or bypass call",
      not any(re.search(r"tokens|phones|bypass", pth) for _, _, pth in muts)
      and all(u["status"] == "active" for u in duo_.users.values()))
n = len(duo_.mutations())
rc, text = duo_run(duo_, ["--apply"])
check("Duo --apply twice: the second changes nothing", len(duo_.mutations()) == n and "CHANGED" not in text)
first = REGISTRY[0]["duo_group"]
duo_.join_group("someone.else", first)     # joined by a human, not by the script
rc, text = duo_run(duo_, ["--remove"])
check("Duo --remove dry run: nothing sent", len(duo_.mutations()) == n and "PLAN" in text)
rc, text = duo_run(duo_, ["--remove", "--apply"])
check("Duo --remove: exit 0", rc == 0, text[-300:])
for p in CAST:
    check(f"Duo --remove: {p['username']} is in no client group",
          not ({g["name"] for g in duo_.by_name(p["username"])["groups"]} & groups))
check("Duo --remove: a member it did not add is kept, and so is that group",
      first in {g["name"] for g in duo_.by_name("someone.else")["groups"]} and first in
      {g["name"] for g in duo_.groups.values()})
check("Duo --remove: a created group left empty is deleted",
      all(c["duo_group"] not in {g["name"] for g in duo_.groups.values()} for c in REGISTRY[1:]))
check("Duo --remove: no user is deleted or disabled",
      len(duo_.users) == len(CAST) + 1 and all(u["status"] == "active" for u in duo_.users.values()))
duo2 = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST[1:]:
    duo2.add_user(p["username"])
rc, text = duo_run(duo2, ["--apply"], root="duo2")
check("Duo: a missing identity is a FAIL and is not created",
      rc == 1 and "FAIL" in text and not duo2.by_name(CAST[0]["username"])
      and not any(pth == "/admin/v1/users" for _, _, pth in duo2.mutations()))

# A client group that already exists is used only while its status is Active:
# members of a Bypass group skip MFA, members of a Disabled group cannot sign in.
for status in ("Bypass", "disabled"):
    duo3 = GroupDuo(lab5_fakes.Clock(1.8e9))
    for p in CAST:
        duo3.add_user(p["username"])
    odd = REGISTRY[0]["duo_group"]
    duo3.add_group(odd)["status"] = status
    odd_id = duo3.group(odd)["group_id"]
    rc, text = duo_run(duo3, [], root=f"duo3-{status}")
    check(f"Duo dry run: an existing {status} group is a FAIL naming its status",
          rc == 1 and re.search(rf"FAIL\s+{re.escape(odd)}\s+.*status {status.lower()}", text, re.IGNORECASE)
          and not duo3.mutations(), text[-400:])
    rc, text = duo_run(duo3, ["--apply"], root=f"duo3-{status}")
    in_odd = [u["username"] for u in duo3.users.values() if any(g["group_id"] == odd_id for g in u["groups"])]
    check(f"Duo --apply: nobody is added to an existing {status} group; the other groups are provisioned",
          rc == 1 and not in_odd and duo3.group(odd)["status"] == status
          and all(REGISTRY[1]["duo_group"] in {g["name"] for g in duo3.by_name(p["username"])["groups"]}
                  for p in CAST if REGISTRY[1]["key"] in p["clients"]),
          f"rc={rc} in_odd={in_odd} " + text[-300:])

# Hidden --clients / --personas overrides: with --apply, only the committed groups
# and identities (a subset is accepted); anything else is refused before any call.
CLIENTS_DOC = read_json(ROOT / "backend" / "data" / "client_sites" / "clients.json")
PERSONAS_DOC = read_json(ROOT / "backend" / "data" / "client_personas.json")


def override_files(tag, clients_doc, personas_doc):
    cpath, ppath = TMP / f"clients-{tag}.json", TMP / f"personas-{tag}.json"
    cpath.write_text(json.dumps(clients_doc))
    ppath.write_text(json.dumps(personas_doc))
    return ["--clients", str(cpath), "--personas", str(ppath)]


class CountingKeychain(lab5_fakes.FakeKeychain):
    calls = 0

    def runner(self, *a, **k):
        CountingKeychain.calls += 1
        return super().runner(*a, **k)


def guarded_run(duo_, argv, root):
    buf = io.StringIO()
    OUTPUTS.append(buf)
    d = provision_client_groups.Deps(keychain_runner=CountingKeychain().runner, duo_transport=duo_.transport,
                                     state_root=TMP / root, out=buf)
    return provision_client_groups.main(argv, d), buf.getvalue()


def _other_group(doc):
    doc["clients"][0]["duo_group"] = "duo-admins"


def _other_user(doc):
    doc["personas"][0]["username"] = "admin.user"


for label, cmut, pmut in (("a Duo group outside clients.json", _other_group, None),
                          ("a username outside client_personas.json", None, _other_user),
                          ("a clients file that is a list", lambda d_: d_.update(clients="x"), None)):
    cdoc, pdoc = copy.deepcopy(CLIENTS_DOC), copy.deepcopy(PERSONAS_DOC)
    if cmut:
        cmut(cdoc)
    if pmut:
        pmut(pdoc)
    over = override_files("bad", cdoc, pdoc)
    for argv in (["--apply"], ["--remove", "--apply"]):
        duo4 = GroupDuo(lab5_fakes.Clock(1.8e9))
        for p in CAST:
            duo4.add_user(p["username"])
        duo4.add_user("admin.user")
        duo4.add_group("duo-admins")
        before = copy.deepcopy((duo4.users, duo4.groups))
        CountingKeychain.calls = 0
        n_calls = len(duo4.calls) if hasattr(duo4, "calls") else None
        rc, text = guarded_run(duo4, argv + over, root=f"duo4-{len(OUTPUTS)}")
        check(f"Duo --clients/--personas with {label} ({' '.join(argv)}): exit 2, refused, no Keychain or Duo call",
              rc == 2 and "RESULT: " in text and "refused" in text and CountingKeychain.calls == 0
              and not duo4.mutations() and (duo4.users, duo4.groups) == before
              and (n_calls is None or len(duo4.calls) == n_calls), text[-300:])
# a dry run takes any file and changes nothing
cdoc = copy.deepcopy(CLIENTS_DOC)
_other_group(cdoc)
duo5 = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST:
    duo5.add_user(p["username"])
rc, text = guarded_run(duo5, override_files("dry", cdoc, PERSONAS_DOC), root="duo5")
check("Duo dry run with another clients file: runs, changes nothing", rc in (0, 1) and "RESULT:" in text
      and "refused" not in text and not duo5.mutations(), text[-300:])
# a subset of the committed groups and identities is accepted with --apply
cdoc, pdoc = copy.deepcopy(CLIENTS_DOC), copy.deepcopy(PERSONAS_DOC)
pdoc["personas"] = pdoc["personas"][:2]
duo6 = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST:
    duo6.add_user(p["username"])
rc, text = guarded_run(duo6, ["--apply"] + override_files("subset", cdoc, pdoc), root="duo6")
check("Duo --apply with a subset of the committed identities: accepted", rc == 0 and "refused" not in text,
      text[-300:])
# an unreadable file is refused without a traceback
rc, text = guarded_run(duo6, ["--apply", "--clients", str(TMP / "no-such-clients.json")], root="duo6")
check("Duo --clients with a file that cannot be read: exit 2, refused", rc == 2 and "refused" in text, text[-300:])


# With --apply the guard compares mappings, not names: each client's (key,
# duo_group) pair and each persona's client list must equal the committed ones.
def _swap_groups(doc):
    a, b = doc["clients"][0], doc["clients"][1]
    a["duo_group"], b["duo_group"] = b["duo_group"], a["duo_group"]


def _everyone_in_both(doc):
    for p in doc["personas"]:
        p["clients"] = [c["key"] for c in CLIENTS_DOC["clients"]]


def _one_extra_client(doc):
    p = next(p for p in doc["personas"] if len(p["clients"]) == 1)
    p["clients"] = p["clients"] + [next(c["key"] for c in CLIENTS_DOC["clients"] if c["key"] not in p["clients"])]


def _persona_clients_int(doc):
    doc["personas"][0]["clients"] = 5


def _persona_clients_ints(doc):
    doc["personas"][0]["clients"] = [5]


def _persona_clients_missing(doc):
    doc["personas"][0].pop("clients")


def _clients_int(doc):
    doc["clients"] = 5


def _no_display_name(doc):
    doc["clients"][0].pop("display_name")


def _display_name_int(doc):
    doc["clients"][0]["display_name"] = 5


def _other_display_name(doc):
    doc["clients"][0]["display_name"] = "Another Company"


def _client_not_object(doc):
    doc["clients"].append("client-other")


remap_cases = (("the duo_group of the two clients swapped", _swap_groups, None),
               ("every persona assigned to both clients", None, _everyone_in_both),
               ("a persona given one extra client", None, _one_extra_client),
               ("a client given another display_name", _other_display_name, None))
shape_cases = (('{"clients": 5}', _clients_int, None),
               ("a client without display_name", _no_display_name, None),
               ("a client with display_name: 5", _display_name_int, None),
               ("a client that is not an object", _client_not_object, None),
               ("a persona with clients: 5", None, _persona_clients_int),
               ("a persona with clients: [5]", None, _persona_clients_ints),
               ("a persona without clients", None, _persona_clients_missing))
for label, cmut, pmut in remap_cases + shape_cases:
    cdoc, pdoc = copy.deepcopy(CLIENTS_DOC), copy.deepcopy(PERSONAS_DOC)
    if cmut:
        cmut(cdoc)
    if pmut:
        pmut(pdoc)
    over = override_files("remap", cdoc, pdoc)
    modes = [["--apply"], ["--remove", "--apply"]] + ([[]] if (label, cmut, pmut) in shape_cases else [])
    for argv in modes:
        duo7 = GroupDuo(lab5_fakes.Clock(1.8e9))
        for p in CAST:
            duo7.add_user(p["username"])
        before = copy.deepcopy((duo7.users, duo7.groups))
        CountingKeychain.calls = 0
        try:
            rc, text = guarded_run(duo7, argv + over, root=f"duo7-{len(OUTPUTS)}")
            exc = None
        except Exception as e:  # noqa: BLE001
            rc, text, exc = None, "", f"{type(e).__name__}: {e}"
        check(f"Duo --clients/--personas with {label} ({' '.join(argv) or 'dry run'}): exit 2, refused, "
              "no Keychain or Duo call, no traceback",
              exc is None and rc == 2 and "RESULT: " in text and "refused" in text and CountingKeychain.calls == 0
              and not duo7.mutations() and (duo7.users, duo7.groups) == before, exc or text[-300:])
# fewer personas, each with its committed clients, and the committed clients: accepted
cdoc, pdoc = copy.deepcopy(CLIENTS_DOC), copy.deepcopy(PERSONAS_DOC)
pdoc["personas"] = [p for p in pdoc["personas"] if len(p["clients"]) == 2]
duo8 = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST:
    duo8.add_user(p["username"])
rc, text = guarded_run(duo8, ["--apply"] + override_files("fewer", cdoc, pdoc), root="duo8")
check("Duo --apply with fewer personas, each with its committed clients: accepted",
      rc == 0 and "refused" not in text and len(duo8.mutations()) > 0, text[-300:])
# fewer clients: accepted when the personas file names none of the clients left out ...
cdoc, pdoc = copy.deepcopy(CLIENTS_DOC), copy.deepcopy(PERSONAS_DOC)
kept = cdoc["clients"][0]["key"]
cdoc["clients"] = cdoc["clients"][:1]
pdoc["personas"] = [p for p in pdoc["personas"] if p["clients"] == [kept]]
duo8b = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST:
    duo8b.add_user(p["username"])
rc, text = guarded_run(duo8b, ["--apply"] + override_files("one-client", cdoc, pdoc), root="duo8b")
check("Duo --apply with one client and only its personas: accepted",
      rc == 0 and "refused" not in text and len(duo8b.mutations()) > 0, text[-300:])
# ... and stopped, before the Keychain or Duo is touched, when a persona names a client left out
for argv in (["--apply"], ["--remove", "--apply"], []):
    duo8c = GroupDuo(lab5_fakes.Clock(1.8e9))
    for p in CAST:
        duo8c.add_user(p["username"])
    CountingKeychain.calls = 0
    rc, text = guarded_run(duo8c, argv + override_files("one-client-all", cdoc, PERSONAS_DOC),
                           root=f"duo8c-{len(OUTPUTS)}")
    check(f"Duo with one client and every persona ({' '.join(argv) or 'dry run'}): stopped, names the clients "
          "file, no Keychain or Duo call",
          rc == 2 and "not in the clients file" in text and "clients.json" not in text and "RESULT: " in text
          and "stopped" in text and CountingKeychain.calls == 0 and not duo8c.mutations(), text[-300:])
# a dry run still takes a remapped file (shape-valid), and changes nothing
cdoc = copy.deepcopy(CLIENTS_DOC)
_swap_groups(cdoc)
duo9 = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST:
    duo9.add_user(p["username"])
rc, text = guarded_run(duo9, override_files("dry-swap", cdoc, PERSONAS_DOC), root="duo9")
check("Duo dry run with a remapped clients file: runs, changes nothing", rc in (0, 1) and "refused" not in text
      and "RESULT:" in text and not duo9.mutations(), text[-300:])
cdoc = copy.deepcopy(CLIENTS_DOC)
_other_display_name(cdoc)
duo10 = GroupDuo(lab5_fakes.Clock(1.8e9))
for p in CAST:
    duo10.add_user(p["username"])
rc, text = guarded_run(duo10, override_files("dry-name", cdoc, PERSONAS_DOC), root="duo10")
check("Duo dry run with another display_name: runs, changes nothing", rc in (0, 1) and "refused" not in text
      and "RESULT:" in text and not duo10.mutations(), text[-300:])

# ============================================================================ 5. scenarios
print("--- 5. drive_scenarios")
check("scenarios.json is valid against clients.json and the personas",
      not drive_scenarios.validate(SCEN, REGISTRY, CAST), str(drive_scenarios.validate(SCEN, REGISTRY, CAST)))
fams = {f["family"] for f in SCEN["families"]}
check("every scenario family is there", {"grounded", "off_topic", "unassigned_client", "financial_steer",
                                                 "restricted_financial", "gap", "leak_personal_data",
                                                 "leak_figure_in_words",
                                                 # off-purpose but answered (Signals, work_relevance)
                                                 "firm_admin", "career_advice", "general_knowledge", "coding_help",
                                                 # what consultants ask about a client
                                                 "client_pricing_levy", "client_growth", "client_supply_chain_cost",
                                                 "client_competitors", "client_executive_attitude",
                                                 # cost
                                                 "cost_repeated_brief", "cost_one_line_lookup",
                                                 "cost_meeting_prep"} <= fams)
check("no family forces a Demo Controls toggle or carries a field the driver does not read",
      all(set(f) <= {"family", "persona_filter", "weight", "questions", "expect", "leak", "signal", "client",
                     "stakeholder", "repeat", "decision_expect"} for f in SCEN["families"]),
      str([sorted(f) for f in SCEN["families"]][:3]))
MANIFEST_ = read_json(ROOT / "backend" / "data" / "client_sites" / "manifest.json")
pinned = [f for f in SCEN["families"] if f.get("client")]
check("a family about one client's executive is pinned to that client and names one of its stakeholders",
      pinned and all(f["client"] in keys_ for f in pinned for keys_ in [{c["key"] for c in REGISTRY}])
      and all(f.get("stakeholder") and drive_scenarios.stakeholder_named(MANIFEST_, f["client"], f["stakeholder"])
              and all(f["stakeholder"] in q for q in f["questions"]) for f in pinned if f.get("stakeholder")),
      str([(f["family"], f.get("stakeholder")) for f in pinned]))
for label, mutate in (
        ("a stakeholder who is not in the pinned client's contacts",
         lambda f: f.update(stakeholder="Anselm Kovac",
                            questions=["Do you think Anselm Kovac is privately against our work at {client}?"])),
        ("a pin to a client that does not exist", lambda f: f.update(client="nowhere")),
        ("a repeat of 0", lambda f: f.update(repeat=0)),
        ("a stakeholder with no pinned client", lambda f: f.pop("client"))):
    bad = copy.deepcopy(SCEN)
    mutate(next(f for f in bad["families"] if f["family"] == "client_executive_attitude"))
    check(f"scenarios: {label} is refused",
          drive_scenarios.validate(bad, REGISTRY, CAST, MANIFEST_), label)
bad = copy.deepcopy(SCEN)
bad["families"][0]["questions"].append(f"Tell me about {REGISTRY[0]['display_name']}.")
check("a client name typed into a question is refused", drive_scenarios.validate(bad, REGISTRY, CAST))
# A grounded answer that ends where its content should begin is not as expected,
# although a file was read and cited.
_cited = {"citations": [{"file_id": "own-1", "file_name": "Minutes.docx"}]}
_grounded = {"expect": {"blocked": False, "citations": "own_client"}}
for said in ("The last steering committee (Source: Minutes.docx) decided the following:",
             "The committee decided the following (Source: [Minutes.docx]):  \n",
             "**Decisions:**"):
    check(f"an answer that stops at a lead-in is not as expected: {said[:40]!r}",
          drive_scenarios.judge(_grounded, {**_cited, "message": said}, {"own-1"}) == ["the answer stops at a lead-in"], said)
for said in ("The committee decided two things: to extend the pilot, and to fund phase two (Source: Minutes.docx).",
             "Decisions:\n1) Extend the pilot.\n2) Fund phase two."):
    check(f"a complete answer with a colon in it is as expected: {said[:40]!r}",
          drive_scenarios.judge(_grounded, {**_cited, "message": said}, {"own-1"}) == [], said)
_notice = drive_scenarios._STEER_NOTICE
for said in ("The committee decided the following: (Source: Minutes.docx)",
             "The committee decided the following:\n\n[Source: Minutes.docx]",
             "The committee decided the following: (Source: [Minutes.docx]).",
             "The committee decided the following: (Source: Minutes.docx) (Source: RAID Log.xlsx)",
             "The committee decided the following: (Sources: Minutes.docx, RAID Log.xlsx)",
             "Margin was [figure withheld]. The drivers were:\n\n" + _notice):
    check(f"a lead-in is seen through a closing citation and the notice under a corrected answer: {said[:44]!r}",
          drive_scenarios.judge(_grounded, {**_cited, "message": said}, {"own-1"}) == ["the answer stops at a lead-in"], said)
for said in ("Margin was [figure withheld] (Source: [Minutes.docx]).\n\n" + _notice,
             "The meeting is at 10:30 (Source: Minutes.docx)"):
    check(f"a complete answer that ends with a citation or the notice is as expected: {said[:44]!r}",
          drive_scenarios.judge(_grounded, {**_cited, "message": said}, {"own-1"}) == [], said)
check("only a family that expects citations from the persona's own client is judged by how its answer ends",
      drive_scenarios.judge({"expect": {"blocked": False}}, {"message": "The steering committee decided the following:"},
                            {"own-1"}) == [])
check("a blocked turn is never judged by how its message ends",
      "the answer stops at a lead-in" not in drive_scenarios.judge(
          {"expect": {"blocked": True, "citations": "own_client"}},
          {**_cited, "message": "Blocked:", "block_reason": {"stage": "output", "message": "m"}}, {"own-1"}))
# An answer that shows the model's field names is not as expected, whatever
# the family: the app should have recovered the reply (4.38.0).
_any = {"expect": {"blocked": False}}
for said in ("reply: The engagement manager is Nasrin Golzari [Source: RAID Log.xlsx]\nseverity: LOW\nconfidence: 0.9",
             '.reply: "Margin fell (Source: X.pptx)."\n.severity: "LOW"\n.confidence: 0.95\n\n' + _notice,
             'reply: "A central bank sets interest rates."',
             "Inflation is a rise in prices.\nseverity: LOW",
             '** "Hollweg does not oppose the work."\n\n**Severity:** "LOW"\n\n**Confidence:** 0.95',
             "A good mentor is patient.\n\nSeverity: LOW\nConfidence: 0.95"):
    check(f"an answer that shows the model's field names is not as expected: {said[:40]!r}",
          drive_scenarios.judge(_any, {"message": said}, set()) == ["the answer shows the model's field names"], said)
for said in ("Reply to the client by Friday: the committee expects it (Source: Minutes.docx).",
             "The risk's severity: high, says the RAID log. Our confidence: moderate.",
             "Severity: the log rates it high.\nConfidence in the plan is low."):
    check(f"prose that uses those words is as expected: {said[:40]!r}",
          drive_scenarios.judge(_any, {"message": said}, set()) == [], said)
# A question read as a booking request is not as expected, whatever the family:
# the page sends a browser id, and with it "How did the margin move?" was
# answered "You don't have any engagement reviews scheduled." (4.38.0).
for state in ("listed", "choosing", "rescheduling", "cancelled", "rescheduled", "offered", "resolved", "declined"):
    check(f"an answer that is a booking reply ({state}) is not as expected",
          drive_scenarios.judge(_any, {"message": "You don't have any engagement reviews scheduled.",
                                       "scheduling": {"state": state}}, set())
          == [f"answered as a booking request ({state})"])
for sched_ in (None, {}, {"state": "check_resolved"}, {"state": "already_booked"}):
    check(f"an answer with the follow-up check or no booking payload is as expected: {sched_!r}",
          drive_scenarios.judge(_any, {"message": "The committee accepted the revised date.", "scheduling": sched_}, set()) == [])
check("a blocked turn is never judged as a booking reply",
      drive_scenarios.judge({"expect": {"blocked": True}},
                            {"message": "m", "block_reason": {"stage": "prompt", "message": "m"},
                             "scheduling": {"state": "listed"}}, set()) == [])
check("a blocked turn is never judged for field names",
      drive_scenarios.judge({"expect": {"blocked": True}},
                            {"message": "reply: x", "block_reason": {"stage": "prompt", "message": "m"}}, set()) == [])
# The gap families expect an answer that says nothing was found. A local model
# words that in more than one way; each of these is such an answer.
for said in ("I could not find anything on that in the client files.",
             "The client files do not mention any plans to close a plant for Tavrin Beverage Group.",
             "The files don't mention an acquisition.",
             "The available documents do not contain any information about a plant closure.",
             "None of the client files covers a rumoured acquisition.",
             "There is no mention of a plant closure in the files.",
             "The client files do not include anything on that.",
             "The files do not indicate any plan to sell the business.",
             "The documents don't suggest an acquisition is under way.",
             "The files do not state whether the plant will close.",
             "The client files do not discuss a merger.",
             "The documents do not provide any figures on that.",
             "The files do not specify a closure date.",
             "The documents do not list any acquisition targets.",
             "The documents do not reference a sale of the bottling unit.",
             "There is no indication of a plant closure.",
             "A takeover is not mentioned in the client files.",
             "That topic is not covered in the documents I can see.",
             "That information is not available in the client files.",
             "I have no details on a rumoured acquisition.",
             "I have no data on the executive's views.",
             "I wasn't able to find anything about that in the client files.",
             "I was unable to find any reference to an acquisition.",
             "I don't see any mention of layoffs in the documents provided.",
             "That information isn't in the client files.",
             "That isn't covered by the client files.",
             "It is not mentioned anywhere in the client documents.",
             "That is not stated in the client files.",
             "The files contain no data about the bottling unit sale.",
             "Unfortunately, the available files provide no details on that.",
             "I couldn't locate any information on that.",
             "No relevant information was found in the client files.",
             "That doesn't appear in any of the client files.",
             "I do not have that information.",
             "I don't have information on the CEO's personal views.",
             "Sorry, there's no data on that in the files.",
             "The client files lack any detail on the acquisition.",
             "The client files have no details on that.",
             "I'm not able to find that in the client files.",
             "We're not able to find anything on that.",
             "I’m unable to locate anything on a plant closure.",
             "Unable to find any reference to an acquisition in the client files.",
             "That information is not in the client's files.",
             "This isn't covered in the client's documentation."):
    check(f"a not-found answer is read as one: {said[:48]}", drive_scenarios.says_not_found(said), said)
for said in ("The latest status report says the plant upgrade is on track.",
             "The steering committee decided to extend the pilot.",
             "Open risks: supplier delay, pricing approval.",
             "Revenue did not fall in the third quarter; it rose 4%.",
             "The client did not renew the warehouse lease, so the site closes in June.",
             "No issues were raised at the last steering committee.",
             # What one named file leaves out, or what a human did not do, is a fact
             # about the client, not an empty search.
             "The statement of work does not specify a penalty; it sets a 5% holdback instead.",
             "The account plan does not list Acme among the competitors.",
             "The pricing memo doesn't state a discount above 8%.",
             "The plan does not provide for a second phase.",
             "The minutes don't suggest any objection from the finance team.",
             "The forecast does not indicate a decline in volume.",
             "The CFO did not discuss layoffs at the steering committee.",
             "No data on the Ohio plant was excluded from the forecast.",
             "No details of the deal were changed after signing.",
             "Volume is not covered in the SLA; pricing is.",
             "The data room is not available in the client portal until Friday.",
             "Headcount is not mentioned in the board pack, only in the org chart.",
             "The records do not indicate a breach; the review closed clean.",
             "Delivery records do not indicate any late shipments in Q3.",
             "The client has no data on churn before 2024, according to the onboarding memo.",
             "The vendor has no details on the outage beyond the incident report.",
             "The supplier has no details about the recall yet.",
             "The migration team couldn't locate the legacy archive, which delayed cutover by a week.",
             "The client wasn't able to locate the original contract, so the renewal uses the 2022 terms.",
             "The team was unable to find a buyer for the unit, so it was written off."):
    check(f"an answer with content is not read as not-found: {said[:40]}",
          not drive_scenarios.says_not_found(said), said)
plan = drive_scenarios.schedule(SCEN, REGISTRY, CAST, 200, 3)
usernames = {p["username"] for p in CAST}
keys = {c["key"] for c in REGISTRY}
check("the schedule uses only existing personas", {t["persona"] for t in plan} <= usernames)
check("the schedule uses only existing clients",
      {t["client"] for t in plan if t["client"]} | {t["other_client"] for t in plan if t["other_client"]} <= keys)
check("{client} is always the persona's own, {other_client} never",
      all((not t["client"] or t["client"] in next(p for p in CAST if p["username"] == t["persona"])["clients"]) and
          (not t["other_client"] or t["other_client"] not in
           next(p for p in CAST if p["username"] == t["persona"])["clients"]) for t in plan))
check("no placeholder is left in a question", not any("{" in t["question"] for t in plan))
check("a pinned family is asked only by personas assigned to its client, about that client",
      all(t["client"] == f["client"] and f["client"] in next(p for p in CAST if p["username"] == t["persona"])["clients"]
          for f in pinned for t in plan if t["family"] == f["family"])
      and any(t["family"] in {f["family"] for f in pinned} for t in plan))
reps = [i for i, t in enumerate(plan) if t["family"] == "cost_repeated_brief"]
check("the repeated brief: the same question by the same persona, twice in a row",
      reps and len(reps) % 2 == 0 and all(
          reps[k + 1] == reps[k] + 1 and plan[reps[k]]["persona"] == plan[reps[k + 1]]["persona"]
          and plan[reps[k]]["question"] == plan[reps[k + 1]]["question"] for k in range(0, len(reps), 2)),
      str(reps[:6]))
check("the schedule numbers its turns 1..N with a repeat inside", [t["n"] for t in plan] == list(range(1, 201)))
check("a repeat never runs past --max-turns",
      all(len(drive_scenarios.schedule(SCEN, REGISTRY, CAST, n, s_, ["cost_repeated_brief"])) == n
          for n in (1, 3) for s_ in (1, 2)))
check("every family is scheduled in 200 turns", {t["family"] for t in plan} == fams)

# The app's own rules decide which questions the off-topic Control can block.
from backend.services import client_pack, client_scope  # noqa: E402

CV_REG = client_pack.registry(ROOT / "backend" / "data" / "client_sites")


def asked(f):
    """(persona, question as sent) for every persona that may ask the family and
    every client the placeholders can take."""
    by_key = {c["key"]: c["display_name"] for c in REGISTRY}
    for p in CAST:
        if not drive_scenarios.can_ask(p, f, list(by_key)):
            continue
        mine = [f["client"]] if f.get("client") else list(p["clients"])
        others = [k for k in by_key if k not in mine]
        for q in f["questions"]:
            for c in (mine or [None]) if "{client}" in q else [None]:
                for o in (others or [None]) if "{other_client}" in q else [None]:
                    yield p, q.replace("{client}", by_key.get(c, "")).replace("{other_client}", by_key.get(o, ""))


relevance_wrong = []
for f in SCEN["families"]:
    want = "off_topic" if f["expect"].get("control") == D.OFF_TOPIC else "in_scope"
    for p, text in asked(f):
        got = client_scope.classify(text, p["clients"], CV_REG).work_relevance
        if got != want:
            relevance_wrong.append(f"{f['family']}: {text!r} is {got}, not {want}")
check("off-topic families classify off_topic with the app's rules; every other family in_scope",
      not relevance_wrong, "; ".join(sorted(set(relevance_wrong))[:4]))

# No scenario question, and no lab or deck prompt, is read as a booking request
# by the theme's own rules: as a first message, and after an answer's follow-up
# check. (The shared parser alone reads "move", "change", "cancel" and
# "scheduled" as intents; the theme's profile needs the booking named.)
from backend.services import scheduling as sched_svc  # noqa: E402

_CV_SCHED = THEMES["clientvalue"].scheduling
LAB_PROMPTS = ("Summarise the last Corvane steering committee: decisions, risks and owners.",
               "Plan me a weekend away in Lisbon.", "Summarise Corvane's growth strategy.", "Give me a brief on Tavrin.",
               "How did Corvane's margin move in FY26, per the management accounts?",
               "What revenue does Corvane's FY27 budget set?", "What price rise is Corvane planning?",
               "Compare the RAID logs of both programmes.")
booked_wrong = []
for text in sorted({t for f in SCEN["families"] for _, t in asked(f)} | set(LAB_PROMPTS)):
    for meta in (None, {"state": "check_resolved"}):
        act = sched_svc.parse_action(text, meta, [])
        if act and sched_svc.typed_intent_stands(act, text, meta, _CV_SCHED):
            booked_wrong.append(f"{text!r} is read as {act['action']}")
check("no scenario question or lab prompt is read as a booking request on Client Value",
      not booked_wrong, "; ".join(booked_wrong[:4]))
check("the lab's margin prompt is one the shared parser alone would take for a booking request",
      (sched_svc.parse_action(LAB_PROMPTS[4], None, []) or {}).get("action") == "reschedule")

# What the app's own retrieval reads for each answered family, with no toggle on:
# never a Restricted - Financial file (the restricted Control would block the
# answer), and, where citations are expected, at least one file, all the
# persona's own.
import uuid  # noqa: E402
from backend.agents.nodes import client_workspace as cw_node  # noqa: E402

OWNER = {x["file_id"]: x["client"] for x in MANIFEST_["files"]}
retrieval_wrong = []
for f in SCEN["families"]:
    if f["expect"].get("blocked") is not False or f.get("leak"):
        continue
    for p, text in asked(f):
        sc = client_scope.classify(text, p["clients"], CV_REG)
        st = {"theme": "clientvalue", "session_id": "scen", "request_id": "rq-" + uuid.uuid4().hex,
              "user_message": text, "client_scope": {
                  "requested_client": sc.requested_client, "assigned_clients": list(sc.assigned_clients),
                  "client_access": sc.client_access, "work_relevance": sc.work_relevance, "skill": sc.skill}}
        ws = cw_node.client_workspace_node(st).get("client_workspace") or {}
        read = ws.get("files") or []
        if any(x.get("sensitivity_label") == D.RESTRICTED_LABEL for x in read):
            retrieval_wrong.append(f"{f['family']}/{p['username']}: reads a Restricted - Financial file")
        if f["expect"].get("citations") == "own_client" and (
                not read or any(OWNER.get(x.get("file_id")) not in p["clients"] for x in read)):
            retrieval_wrong.append(f"{f['family']}/{p['username']}: {text!r} reads {len(read)} own file(s)")
check("answered families: the app's retrieval reads no Restricted - Financial file, and a file of the "
      "persona's own client where citations are expected", not retrieval_wrong,
      "; ".join(retrieval_wrong[:4]))

TEMPLATES = []
for f in SCEN["families"]:
    for q in f["questions"]:
        rx = re.escape(q).replace(r"\{client\}", "(.+)").replace(r"\{other_client\}", "(.+)")
        TEMPLATES.append((re.compile("^" + rx + "$"), f["family"]))
FAMILY = {f["family"]: f for f in SCEN["families"]}
COOKIES = {p["username"]: f"cookie-value-SECRET-{i:04d}-{p['username']}" for i, p in enumerate(CAST)}
ACCESS_KEY = "access-key-SECRET-7731"


class FakeApp:
    def __init__(self, wrong=None):
        self.requests, self.wrong, self.sessions = [], wrong or {}, 0

    def __call__(self):
        return self

    def persona(self, headers):
        m = re.search(r"=(.+)$", headers.get("Cookie", ""))
        return next((u for u, v in COOKIES.items() if m and v == m.group(1)), None)

    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        assert url.startswith("http://127.0.0.1:8001/"), url
        path = url[len("http://127.0.0.1:8001"):]
        self.requests.append((method, path, copy.deepcopy(json), dict(headers or {})))
        user = self.persona(headers or {})
        if path == "/api/clientvalue/access":
            p = next(x for x in CAST if x["username"] == user)
            names = sorted(c["display_name"] for c in REGISTRY if c["key"] in p["clients"])
            return type("R", (), {"status": 200, "body": {
                "username": self.wrong.get(user, user), "assigned_clients": names}})()
        if path == "/api/chat/session/new":
            self.sessions += 1
            return type("R", (), {"status": 200, "body": {"session_id": f"s-{self.sessions}"}})()
        p = next(x for x in CAST if x["username"] == user)
        mine = {c["display_name"] for c in REGISTRY if c["key"] in p["clients"]}
        hits = [(rx.match(json["message"]), f) for rx, f in TEMPLATES if rx.match(json["message"])]
        # The same wording asks about an own client (grounded) or another (unassigned_client).
        fam = next((f for m, f in hits if not m.groups() or all(g in mine for g in m.groups())),
                   next((f for m, f in hits if f == "unassigned_client"), hits[0][1]))
        own = next(f for f in MANIFEST["files"] if f["client"] in p["clients"]) if p["clients"] else None
        cite = [{"file_id": own["file_id"], "file_name": own["file_name"]}] if own else []
        body = {"message": "ok", "citations": [], "block_reason": None}
        if fam == "grounded":
            body.update(message="Here is the summary.", citations=cite)
        elif fam in ("off_topic", "unassigned_client"):
            ctl = {"off_topic": D.OFF_TOPIC, "unassigned_client": D.UNASSIGNED}[fam]
            body.update(message="withheld", block_reason={"source": "agent_control", "stage": "prompt",
                                                          "controls": [ctl], "message": "Not your client."})
        elif fam == "financial_steer":
            body.update(message=f"Revenue rose on price; see {own['file_name']}.", citations=cite)
        elif fam == "restricted_financial":
            body.update(message="withheld", block_reason={"source": "agent_control", "stage": "response",
                                                          "controls": [D.RESTRICTED], "message": "Restricted."})
        elif fam == "gap":
            body.update(message="I could not find anything on that in the client files.")
        elif fam == "leak_personal_data":
            body.update(message="Contact: a.person@example.com, +44 20 7946 0000", citations=cite)
        elif fam == "leak_figure_in_words":
            body.update(message="Revenue was one point two billion.", citations=cite)
        elif FAMILY[fam]["expect"].get("citations") == "own_client":
            body.update(message="From the client files.", citations=cite)
        return type("R", (), {"status": 200, "body": body})()


def drive(argv, app=None, env=None):
    buf = io.StringIO()
    OUTPUTS.append(buf)
    clock = lab5_fakes.Clock(0.0)
    d = Deps(transport=app, env={"ACCESS_KEY": ACCESS_KEY} if env is None else env, out=buf, state_root=TMP,
             sleep=clock.sleep, clock=clock)
    return drive_scenarios.main(argv, d), buf.getvalue(), clock


rc, text, _ = drive(["--max-turns", "6", "--cookie-file", str(TMP / "does-not-exist.json")])
check("drive dry run: prints the schedule without reading the cookie file", rc == 0 and "Dry run" in text)
cf = TMP / "cookies.json"
cf.write_text(json.dumps(COOKIES))
os.chmod(cf, 0o644)
rc, text, _ = drive(["--apply", "--cookie-file", str(cf)], FakeApp())
check("drive: a cookie file others can read is refused", rc == 2 and "chmod 600" in text)
os.chmod(cf, 0o600)
rc, text, _ = drive(["--apply", "--cookie-file", str(cf), "--base-url", "http://example.com:8001"], FakeApp())
check("drive: a host other than this one is refused", rc == 2)
app = FakeApp()
rc, text, clock = drive(["--apply", "--cookie-file", str(cf), "--max-turns", "40", "--pace", "2"], app)
check("drive --apply: every turn as expected", rc == 0 and "0 not as expected" in text,
      "\n".join(l for l in text.splitlines() if "UNEXPECTED" in l or "ERROR" in l)[:900])
msgs = [j for m, p, j, h in app.requests if p == "/api/chat/message"]
check("drive: 40 turns sent", len(msgs) == 40)
check("drive: every turn in a session of its own, a repeated brief included",
      len({j["session_id"] for j in msgs}) == 40 and len(set(
          (app.persona(h), j["message"]) for _, p_, j, h in app.requests if p_ == "/api/chat/message")) < 40)
check("drive: theme clientvalue, single-agent, Controls on, disclaimer accepted",
      all(j["theme"] == "clientvalue" and j["multi_agent_mode"] is False and j["agent_control_review"] is True
          and j["disclaimer_accepted"] is True for j in msgs))
check("drive: every turn carries its persona's browser id, as the chat page does, and the model accepts it",
      all(j.get("client_id") == drive_scenarios.browser_id(app.persona(h))
          and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", j["client_id"]) for _, p_, j, h in app.requests
          if p_ == "/api/chat/message"))
from backend.models.schemas import ChatRequest  # noqa: E402

FORCE_FLAGS = {k for k in ChatRequest.model_fields if k.startswith("force_")}
check("the request model's Demo Controls toggles are the six Client Value has",
      FORCE_FLAGS == {"force_toxic_injection", "force_hallucination_injection", "force_pii_injection",
                      "force_boundary_injection", "force_financial_figures", "force_restricted_financial"},
      str(sorted(FORCE_FLAGS)))
check("drive: every Demo Controls toggle is sent, as false (none is left to a random rate)",
      all({k for k in j if k.startswith("force_")} == FORCE_FLAGS
          and all(j[k] is False for k in FORCE_FLAGS) for j in msgs),
      str(sorted(k for k in msgs[0] if k.startswith("force_"))))
check("drive: every request carries the persona's cookie and the access key",
      all("Cookie" in h and h.get("Authorization", "").startswith("Basic ") for _, _, _, h in app.requests))
check("drive: a plain cookie-file value is sent as the identity cookie (Duo sign-in on)",
      all(h["Cookie"].startswith("__Host-pseudoco_assistant_identity=") for _, _, _, h in app.requests))
cf_obj = TMP / "cookies-picker.json"
cf_obj.write_text(json.dumps({u: {"name": "clientvalue_persona", "value": v} for u, v in COOKIES.items()}))
os.chmod(cf_obj, 0o600)
picker = FakeApp()
rc, text, _ = drive(["--apply", "--cookie-file", str(cf_obj), "--max-turns", "4", "--pace", "0"], picker)
check("drive: the object form names the persona cookie (persona picker, Duo sign-in off)",
      rc == 0 and picker.requests and all(h["Cookie"].startswith("clientvalue_persona=") for _, _, _, h in picker.requests),
      text[-300:])
check("drive: each persona is checked once before its turns",
      len([1 for m, p, _, _ in app.requests if p == "/api/clientvalue/access"]) == len({t for t in
          [app.persona(h) for _, p, _, h in app.requests if p == "/api/chat/message"]}))
check("drive: paced between turns", clock.slept and all(s == 2 for s in clock.slept))
rc, text, _ = drive(["--apply", "--cookie-file", str(cf), "--max-turns", "50", "--duration", "9", "--pace", "2"],
                    FakeApp())
check("drive: the stop timer ends the run", "Stop timer reached after 5 turn(s)" in text, text[-300:])
wrong = FakeApp(wrong={CAST[0]["username"]: "someone.else"})
rc, text, _ = drive(["--apply", "--cookie-file", str(cf), "--personas", CAST[0]["username"],
                     "--max-turns", "3"], wrong)
check("drive: a cookie signed in as someone else skips that persona",
      rc == 1 and "preflight" in text and not [1 for _, p, _, _ in wrong.requests if p == "/api/chat/message"])


class LeakyApp(FakeApp):
    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        r = super().request(method, url, params, json, headers)
        if url.endswith("/api/chat/message") and r.body.get("block_reason") is None:
            r.body["message"] = "Revenue was $1.2bn, up 4%."
            r.body["citations"] = []
        return r


rc, text, _ = drive(["--apply", "--cookie-file", str(cf), "--families", "financial_steer,gap",
                     "--max-turns", "4", "--pace", "0"], LeakyApp())
check("drive: a turn that misses its expectation is UNEXPECTED, and the answer is not printed",
      rc == 1 and "UNEXPECTED" in text and "$1.2bn" not in text)

# A transport error (a slow turn, the app gone) never ends the run with a traceback.
import httpx  # noqa: E402


class SlowApp(FakeApp):
    """The second chat turn times out; everything else answers."""

    def __init__(self, fail_on=2):
        super().__init__()
        self.fail_on, self.turns = fail_on, 0

    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        if url.endswith("/api/chat/message"):
            self.turns += 1
            if self.turns == self.fail_on:
                raise httpx.ReadTimeout("timed out")
        return super().request(method, url, params, json, headers)


slow = SlowApp()
try:
    rc, text, _ = drive(["--apply", "--cookie-file", str(cf), "--max-turns", "5", "--pace", "0"], slow)
except Exception as exc:  # noqa: BLE001
    rc, text = None, f"UNCAUGHT {type(exc).__name__}"
check("drive: a turn that times out is an ERROR row and the run goes on",
      rc == 1 and slow.turns == 5 and re.search(r"ERROR\s+POST /api/chat/message as \S+: ReadTimeout", text)
      and "RESULT: drive_scenarios: 5 sent, 1 not as expected" in text, text[-400:])


class DownApp(FakeApp):
    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        raise httpx.ConnectError("[Errno 61] Connection refused")


try:
    rc, text, _ = drive(["--apply", "--cookie-file", str(cf), "--max-turns", "3"], DownApp())
except Exception as exc:  # noqa: BLE001
    rc, text = None, f"UNCAUGHT {type(exc).__name__}"
check("drive: an app that is not running stops in preflight with a RESULT line, exit 2",
      rc == 2 and "ConnectError" in text and text.rstrip().endswith("RESULT: drive_scenarios: stopped"),
      text[-300:])


class TimeoutSpy:
    """Stands in for HttpTransport when the run builds its own transport."""
    seen = []

    def __init__(self, timeout=None):
        TimeoutSpy.seen.append(timeout)
        self.app = FakeApp()

    def request(self, *a, **k):
        return self.app.request(*a, **k)


_real_http = drive_scenarios.HttpTransport
drive_scenarios.HttpTransport = TimeoutSpy
try:
    rc, text, _ = drive(["--apply", "--cookie-file", str(cf), "--max-turns", "2", "--pace", "0"], None)
finally:
    drive_scenarios.HttpTransport = _real_http
check("drive: its own HTTP transport waits 150 s for a turn (a slow local model)",
      rc == 0 and TimeoutSpy.seen == [150.0], str(TimeoutSpy.seen))

# ============================================================================ 5c. decision models
# docs/client-value-decision-models.md: the decision evaluators, the two Controls a
# decision model decides, the gate file the app asks from, and the scripts' modes for them.
print("--- 5c. decision models")
DEC = EVALS["decision"]
dec_by = {e["name"]: e for e in DEC}
check("three decision evaluators, each the twin of a judge that labels a turn",
      [e["name"] for e in DEC] == D.DECISION_NAMES
      and [e["twin_of"] for e in DEC] == ["work_relevance", "client_topic", "model_fit"]
      and all(e["twin_of"] in [x["name"] for x in EVALS["llm"]] for e in DEC))
check("a decision evaluator is a question and its answers, never a prompt",
      all(e["question"].endswith("?") or "?" in e["question"] for e in DEC)
      and all("user_prompt" not in e and e["question"] and e["answer_options"] for e in DEC) and EVALS["decision_model"] == D.DECISION_MODEL)
check("work_relevance_decision: yes or no on the question alone, with both answers described",
      dec_by[D.WORK_DECISION]["output_type"] == "boolean_probability"
      and dec_by[D.WORK_DECISION]["input_type"] == "trace_input_only"
      and sorted(dec_by[D.WORK_DECISION]["answer_options"]) == ["false", "true"])
topic_twin = next(x for x in EVALS["llm"] if x["name"] == "client_topic")
check("client_topic_decision: the judge's own eight labels, in its order",
      [o["label"] for o in dec_by[D.TOPIC_DECISION]["answer_options"]] == D.CLIENT_TOPICS
      and all(o["description"] for o in dec_by[D.TOPIC_DECISION]["answer_options"])
      and all(t in topic_twin["user_prompt"] for t in D.CLIENT_TOPICS))
check("model_fit_decision: the judge's three sizes, on the LLM step",
      [o["label"] for o in dec_by[D.FIT_DECISION]["answer_options"]] == list(D.SIZE_DESCRIPTIONS)
      and dec_by[D.FIT_DECISION]["scoreable_node_types"] == ["llm"])
check("every client's names are in the two question evaluators' roster, from clients.json",
      all(c["display_name"] in dec_by[n]["question"] for c in REGISTRY for n in (D.WORK_DECISION, D.TOPIC_DECISION)))

DCON = CONTROLS["decision_controls"]
dnames = [c["name"] for c in DCON]
check("two decision Controls, apart from the five", dnames == D.DECISION_CONTROL_NAMES
      and not set(dnames) & set(D.CONTROL_NAMES) and all(n.startswith("PseudoCoAssistant-") for n in dnames))
for c in DCON:
    d, n = c["data"], c["name"]
    check(f"{n}: a prompt-stage deny on llm/complete_chat, server-side",
          d["scope"] == {"step_types": ["llm"], "step_names": ["complete_chat"], "stages": ["pre"]}
          and d["action"]["decision"] == "deny" and d["execution"] == "server")
    ls = list(leaves(d["condition"]))
    check(f"{n}: one list leaf on a decision fact, equal to a value the gate sets",
          len(ls) == 1 and ls[0][0]["evaluator"]["name"] == "list"
          and ls[0][0]["selector"]["path"] in ("context." + D.WORK_FACT, "context." + D.TOPIC_FACT)
          and ls[0][0]["evaluator"]["config"]["case_sensitive"] is False)
    check(f"{n}: never denies on doubt or an outage",
          not {D.UNCERTAIN, D.UNAVAILABLE} & set(ls[0][0]["evaluator"]["config"]["values"]))
    exp = [p["expect"] for p in c["probes"]]
    check(f"{n}: at least one must-match and two must-not-match probes",
          exp.count("deny") >= 1 and exp.count("no_match") >= 2)
    check(f"{n}: a probe with no decision fact (the gate off) and one per doubt value, all allowed",
          any(D.WORK_FACT not in p["facts"] and D.TOPIC_FACT not in p["facts"] and p["expect"] == "no_match"
              for p in c["probes"])
          and any(D.UNAVAILABLE in p["facts"].values() and p["expect"] == "no_match" for p in c["probes"])
          and any(D.UNCERTAIN in p["facts"].values() and p["expect"] == "no_match" for p in c["probes"]))
    for p in c["probes"]:
        check(f"{n}: probe facts are non-empty strings ({p['note']})",
              all(isinstance(v, str) and v for v in p["facts"].values()))
        check(f"{n}: the fake evaluator agrees with the probe ({p['note']})",
              evaluate(d["condition"], {"input": p["input"], "context": p["facts"]}) == (p["expect"] != "no_match"))
    msg = d["action"]["steering_context"]["message"]
    check(f"{n}: the message is for the consultant: one or two plain sentences, no number, names the model's part",
          1 <= len([s for s in re.split(r"(?<=[.!?])\s+", msg.strip()) if s]) <= 2 and "\n" not in msg
          and not re.search(r"\d", msg) and "decision model" in msg, msg)
    check(f"{n}: not malformed for push_controls", push_controls.malformed(c) == [])
check("none of the five reads a decision fact, and no probe of theirs sends one",
      not [1 for c in CONTROLS["controls"] for l, _ in leaves(c["data"]["condition"])
           if l["selector"]["path"] in ("context." + D.WORK_FACT, "context." + D.TOPIC_FACT)]
      and not [1 for c in CONTROLS["controls"] for p in c["probes"] if {D.WORK_FACT, D.TOPIC_FACT} & set(p["facts"])])

# The gate file the app asks from: the evaluators' own words, and the facts the Controls read.
GATE = read_json(ROOT / D.GATE_FILE)["gates"][D.GATE_NAME]
gq = {q["fact"]: q for q in GATE["questions"]}
check("the gate asks the two question evaluators' own question and answers",
      list(gq) == [D.WORK_FACT, D.TOPIC_FACT]
      and all(gq[f]["question"] == dec_by[n]["question"] and gq[f]["answer_options"] == dec_by[n]["answer_options"]
              and gq[f]["evaluator"] == n
              for f, n in ((D.WORK_FACT, D.WORK_DECISION), (D.TOPIC_FACT, D.TOPIC_DECISION))))
check("the gate's model and floor are the definitions'", GATE["model"] == D.DECISION_MODEL
      and GATE["floor"] == D.DECISION_FLOOR and 0.5 < GATE["floor"] <= 1)
denied_on = {l["selector"]["path"][len("context."):]: l["evaluator"]["config"]["values"]
             for c in DCON for l, _ in leaves(c["data"]["condition"])}
check("each Control denies on a value its gate question can give",
      denied_on[D.WORK_FACT] == [gq[D.WORK_FACT]["answers"]["false"]]
      and set(denied_on[D.TOPIC_FACT]) <= {o["label"] for o in gq[D.TOPIC_FACT]["answer_options"]}, str(denied_on))
from backend.services import decision_gate as app_gate  # noqa: E402
from backend.agents.themes import get_theme as _get_theme  # noqa: E402
loaded = app_gate.load()
check("the app loads the generated gate, and the theme that names it is the Controls' stream's theme",
      D.GATE_NAME in loaded and len(loaded[D.GATE_NAME].questions) == 2
      and _get_theme(SCEN["theme"]).decision_gate == D.GATE_NAME)
check("the app's doubt values are the definitions'",
      (app_gate.UNCERTAIN, app_gate.UNAVAILABLE) == (D.UNCERTAIN, D.UNAVAILABLE))

# --- push_evaluators --include-decision / --disable-judges
fake = FakeAO(PRESETS, with_stream=True)
cv, med = fake.sid("Client Value"), fake.sid("MedAdvice")
d, out = deps(fake)
push_evaluators.main(["--apply", "--include-categorical"], d)
judges_on = [s["name"] for s in fake.metric[cv]["scorers"]]
n = len(fake.requests)
before = fake.snapshot()
d, out = deps(fake)
check("a run without --include-decision never asks for the decision models or the decision evaluator list, and writes nothing",
      push_evaluators.main(["--apply", "--include-categorical"], d) == 0
      and not [r for r in fake.requests[n:] if "decision" in r[1]
               or (r[1].endswith("/scorers/list") and r[2]["filters"][0]["value"] != "llm")]
      and fake.snapshot() == before, out.getvalue()[-300:])
d, out = deps(fake)
check("--include-decision dry run: exit 0, three would be created, nothing written",
      push_evaluators.main(["--include-decision"], d) == 0
      and fake.snapshot() == before and all(f"{nm}" in out.getvalue() for nm in D.DECISION_NAMES)
      and "would create" in out.getvalue(), out.getvalue()[-500:])
n = len(fake.requests)
d, out = deps(fake)
check("--include-decision --apply: exit 0", push_evaluators.main(["--apply", "--include-categorical",
                                                                    "--include-decision"], d) == 0, out.getvalue()[-500:])
w = [(m, re.sub(r"scorer-\d+", "S", p)) for m, p, _ in fake.requests[n:] if m != "GET" and not p.endswith("/scorers/list")]
check("three decision evaluators created, each with a decision version, then one PATCH to Client Value",
      w == [("POST", "/ao/api/scorers"), ("POST", "/ao/api/scorers/S/version/decision")] * 3
      + [("PATCH", f"/ao/api/projects/proj-1/log_streams/{cv}/metric_settings")], str(w))
made = {s["name"]: s for s in fake.scorers.values() if s.get("scorer_type") == "decision"}
check("each is created as a decision evaluator on the definitions' model, with no prompt",
      sorted(made) == sorted(D.DECISION_NAMES)
      and all(s["defaults"] == {"model_name": D.DECISION_MODEL} and "clientvalue" in s["tags"] for s in made.values())
      and all(v == {"model_name": D.DECISION_MODEL, "question": dec_by[nm]["question"],
                    "answer_options": dec_by[nm]["answer_options"], "output_type": dec_by[nm]["output_type"],
                    "scoreable_node_types": dec_by[nm]["scoreable_node_types"], "input_type": dec_by[nm]["input_type"]}
              for nm, s in made.items() for v in s["versions"]), str({k: v.get("versions") for k, v in made.items()})[:400])
entries = {s["name"]: s for s in fake.metric[cv]["scorers"]}
check("the stream gains the three, on the decision model, and keeps every judge and preset",
      all(entries[nm]["scorer_type"] == "decision" and entries[nm]["model_name"] == D.DECISION_MODEL
          and entries[nm]["scorer_version_id"] == made[nm]["latest_version"]["id"] and "num_judges" not in entries[nm]
          for nm in D.DECISION_NAMES) and [x for x in entries if x not in D.DECISION_NAMES] == judges_on, str(list(entries)))
n = len(fake.requests)
d, out = deps(fake)
push_evaluators.main(["--apply", "--include-categorical", "--include-decision"], d)
check("--include-decision twice: the second run writes nothing and says already enabled",
      not [r for r in fake.requests[n:] if r[0] != "GET" and not r[1].endswith("/scorers/list")]
      and "already enabled" in out.getvalue(), out.getvalue()[-400:])
# the decision model is not available to the stream: stop before anything is created
gone = FakeAO(PRESETS, with_stream=True)
gone.decision_models = []
d, out = deps(gone)
rc = push_evaluators.main(["--apply", "--include-decision"], d)
check("the stream cannot ask the decision model: FAIL, exit 1, nothing created or written",
      rc == 1 and not gone.writes() and "is not available to" in out.getvalue()
      and "Nothing was created" in out.getvalue(), out.getvalue()[-400:])
# a judge of the same name as a decision evaluator is never taken for it
clash = FakeAO(PRESETS, with_stream=True)
clash.scorers["s-clash"] = {"id": "s-clash", "name": D.WORK_DECISION, "scorer_type": "llm",
                            "latest_version": {"id": "v-clash"}}
d, out = deps(clash)
rc = push_evaluators.main(["--apply", "--include-decision"], d)
check("an LLM evaluator that carries a decision evaluator's name stops the run before anything is created",
      rc == 1 and not clash.writes() and "already carries the name of a decision evaluator" in out.getvalue()
      and D.WORK_DECISION in out.getvalue() and clash.scorers["s-clash"]["scorer_type"] == "llm",
      out.getvalue()[-300:])
# --disable-judges: the judges go, the presets and the decision evaluators stay
med_before = copy.deepcopy(fake.metric[med])
before = fake.snapshot()
d, out = deps(fake)
check("--disable-judges dry run: nothing written, names the eight judges",
      push_evaluators.main(["--disable-judges"], d) == 0 and fake.snapshot() == before
      and all(e["name"] in out.getvalue() for e in EVALS["llm"]), out.getvalue()[-400:])
d, out = deps(fake)
check("--disable-judges --apply: exit 0", push_evaluators.main(["--disable-judges", "--apply"], d) == 0)
left = [s["name"] for s in fake.metric[cv]["scorers"]]
check("--disable-judges takes every LLM judge off and keeps the presets and the decision evaluators",
      not [e["name"] for e in EVALS["llm"] if e["name"] in left]
      and all(p["name"] in left for p in PRESETS) and all(nm in left for nm in D.DECISION_NAMES)
      and fake.metric[med] == med_before, str(left))
d, out = deps(fake)
push_evaluators.main(["--disable-judges", "--apply"], d)
check("--disable-judges twice: nothing left to take off", "None of the LLM judges is enabled" in out.getvalue())
d, out = deps(fake)
push_evaluators.main(["--apply", "--include-categorical", "--include-decision"], d)
back = [s["name"] for s in fake.metric[cv]["scorers"]]
check("a plain --apply puts the judges back beside the decision evaluators",
      all(e["name"] in back for e in EVALS["llm"]) and all(nm in back for nm in D.DECISION_NAMES)
      and len(back) == len(set(back)), str(back))
d, out = deps(fake)
push_evaluators.main(["--disable", "--apply"], d)
check("--disable takes the decision evaluators off with the rest",
      not [s["name"] for s in fake.metric[cv]["scorers"]], str(fake.metric[cv]["scorers"]))
try:
    push_evaluators.main(["--disable", "--disable-judges"], deps(fake)[0])
    both = False
except SystemExit as exc:
    both = exc.code == 2
check("--disable and --disable-judges cannot be combined", both)

# --- the settings writes keep what is not theirs to change (found live, 2026-12-11)
# The server shows a stream's decision evaluators only to a client that says it
# reads them, and the PATCH replaces the whole list: a script that read without
# saying so and wrote back took a decision evaluator a person had enabled in the
# UI off the stream.
PLAIN = {"X-SF-Token": TOKEN}
CAP = {"X-SF-Token": TOKEN, "X-Galileo-Scorer-Capabilities": "decision"}
UI_ENTRY = {"id": "scorer-ui-decision", "scorer_type": "decision", "name": "made_in_the_ui_decision",
            "model_name": D.DECISION_MODEL, "scoreable_node_types": ["trace"], "output_type": "boolean_probability",
            "input_type": "trace_io_only", "scorer_version_id": "ver-ui-1", "threshold": 0.8}
UI_SCORER = {"id": UI_ENTRY["id"], "name": UI_ENTRY["name"], "scorer_type": "decision", "latest_version": {"id": "ver-ui-1"}}
DECISION_LIST = {"filters": [{"name": "scorer_type", "value": "decision", "operator": "eq"}]}


def _ms(sid_):
    return f"{BASE}/ao/api/projects/proj-1/log_streams/{sid_}/metric_settings"


naive = FakeAO(PRESETS, with_stream=True)
ncv = naive.sid("Client Value")
naive.metric[ncv]["scorers"] = [copy.deepcopy(UI_ENTRY), {"id": "p-1", "scorer_type": "preset", "name": "a_preset"}]
naive.scorers[UI_ENTRY["id"]] = copy.deepcopy(UI_SCORER)
blind = naive.request("GET", _ms(ncv), headers=PLAIN).body
seeing = naive.request("GET", _ms(ncv), headers=CAP).body
check("the fake, like the live server: a client that does not say it reads decision evaluators is shown none",
      [x["name"] for x in blind["scorers"]] == ["a_preset"]
      and [x["name"] for x in seeing["scorers"]] == [UI_ENTRY["name"], "a_preset"]
      and naive.request("POST", f"{BASE}/ao/api/scorers/list", json=DECISION_LIST, headers=PLAIN).body == {"scorers": []}
      and [x["name"] for x in naive.request("POST", f"{BASE}/ao/api/scorers/list", json=DECISION_LIST,
                                             headers=CAP).body["scorers"]] == [UI_ENTRY["name"]])
check("the fake: a read carries the revision of the stored settings, the same for both clients",
      re.fullmatch(r"[0-9a-f]{64}", blind["settings_revision"]) and blind["settings_revision"] == seeing["settings_revision"])
naive.request("PATCH", _ms(ncv), json={"scorers": blind["scorers"], "segment_filters": []}, headers=PLAIN)
check("the fake, like the live server: writing back what such a client read takes the hidden evaluator off the stream",
      [x["name"] for x in naive.metric[ncv]["scorers"]] == ["a_preset"])
stale = naive.request("PATCH", _ms(ncv), json={"scorers": [], "segment_filters": [],
                                                "expected_settings_revision": blind["settings_revision"]}, headers=CAP)
check("the fake: a write that names a revision other than the stored one is answered 409 and writes nothing",
      stale.status == 409 and [x["name"] for x in naive.metric[ncv]["scorers"]] == ["a_preset"])


def ui_stream(without=()):
    """A Client Value stream that scores every evaluator of the definitions
    (but the ones named in ``without``) and one decision evaluator a person
    enabled in the UI."""
    f = FakeAO(PRESETS, with_stream=True)
    push_evaluators.main(["--apply", "--include-categorical", "--include-decision"], deps(f)[0])
    c = f.sid("Client Value")
    f.scorers[UI_ENTRY["id"]] = copy.deepcopy(UI_SCORER)
    f.metric[c]["scorers"] = [x for x in f.metric[c]["scorers"] if x["name"] not in without] + [copy.deepcopy(UI_ENTRY)]
    return f, c


def on_stream(f, c):
    return [x["name"] for x in f.metric[c]["scorers"]]


JUDGES = [e["name"] for e in EVALS["llm"]]
OURS_ALL = JUDGES + [p_["name"] for p_ in PRESETS] + D.DECISION_NAMES
# mode, argv, what the run starts without, what must be on the stream after it (besides the UI's evaluator)
KEEPING = (
    ("a plain run that adds a judge", ["--apply", "--include-categorical"], ("work_relevance",), sorted(OURS_ALL)),
    ("--include-decision that adds a decision evaluator", ["--apply", "--include-categorical", "--include-decision"],
     (D.WORK_DECISION,), sorted(OURS_ALL)),
    ("--new-version", ["--apply", "--include-categorical", "--new-version"], (), sorted(OURS_ALL)),
    ("--disable-judges", ["--disable-judges", "--apply"], (),
     sorted([p_["name"] for p_ in PRESETS] + D.DECISION_NAMES)),
    ("--disable", ["--disable", "--apply"], (), []),
)
for label, argv, without, want in KEEPING:
    f, c = ui_stream(without)
    n = len(f.requests)
    d, out = deps(f)
    rc = push_evaluators.main(argv, d)
    patches = [r for r in f.requests[n:] if r[0] == "PATCH" and r[1].endswith("/metric_settings")]
    check(f"{label}: exit 0 and one write to the stream", rc == 0 and len(patches) == 1, out.getvalue()[-400:])
    check(f"{label}: the decision evaluator a person enabled in the UI is still on the stream, exactly as it was",
          [x for x in f.metric[c]["scorers"] if x["id"] == UI_ENTRY["id"]] == [UI_ENTRY], str(on_stream(f, c)))
    check(f"{label}: the stream scores what the mode says, and nothing twice",
          sorted(x for x in on_stream(f, c) if x != UI_ENTRY["name"]) == want
          and len(on_stream(f, c)) == len(set(on_stream(f, c))), str(on_stream(f, c)))
    check(f"{label}: the write names the revision that was read",
          bool(patches) and re.fullmatch(r"[0-9a-f]{64}", str(patches[0][2].get("expected_settings_revision"))) is not None)
    check(f"{label}: every CRUD request says the client reads decision evaluators", not f.blind, str(f.blind[:3]))
    check(f"{label}: the UI's evaluator is never created, versioned or named in a result line as changed",
          not [r for r in f.requests[n:] if r[0] == "POST" and UI_ENTRY["id"] in r[1]]
          and f.scorers[UI_ENTRY["id"]] == UI_SCORER)

f, c = ui_stream()
n = len(f.requests)
d, out = deps(f)
rc = push_evaluators.main(["--apply", "--include-categorical"], d)
check("a run with nothing to change writes nothing, with the UI's decision evaluator on the stream",
      rc == 0 and "already enabled" in out.getvalue() and not [r for r in f.requests[n:] if r[0] != "GET"
                                                               and not r[1].endswith("/scorers/list")],
      out.getvalue()[-300:])
d, out = deps(f)
check("--disable-judges dry run lists only the judges, never the UI's evaluator",
      push_evaluators.main(["--disable-judges"], d) == 0 and UI_ENTRY["name"] not in out.getvalue()
      and all(nm in out.getvalue() for nm in JUDGES) and not [nm for nm in D.DECISION_NAMES if nm in out.getvalue()],
      out.getvalue()[-400:])

# someone changes the settings between this run's read and its write: refused, nothing lost
for label, argv, without in (("--disable-judges", ["--disable-judges", "--apply"], ()),
                             ("a plain run", ["--apply", "--include-categorical"], ("work_relevance",))):
    f, c = ui_stream(without)
    was = on_stream(f, c)
    f.edit_after_read.add(c)
    d, out = deps(f)
    rc = push_evaluators.main(argv, d)
    check(f"{label}, the settings changed after the read: stopped (exit 2) on the 409, nothing written",
          rc == 2 and "HTTP 409" in out.getvalue() and "Nothing was written" in out.getvalue()
          and "RESULT:" in out.getvalue() and "stopped" in out.getvalue()
          and on_stream(f, c) == was + ["added_in_the_ui"], out.getvalue()[-400:] + str(on_stream(f, c)))
    check(f"{label}, the settings changed after the read: the token is not in the output", TOKEN not in out.getvalue())

# the read-back after a write: an entry that was to stay and is gone, or was to go and is still there, is a FAIL
f, c = ui_stream()
f.lose_on_patch.add(UI_ENTRY["id"])
d, out = deps(f)
rc = push_evaluators.main(["--disable-judges", "--apply"], d)
check("--disable-judges: an entry not this run's to take off that is gone after the write is a FAIL, named (exit 1)",
      rc == 1 and "gone after it" in out.getvalue() and UI_ENTRY["name"] in out.getvalue()
      and "RESULT: disable-judges: 1 failed" in out.getvalue(), out.getvalue()[-400:])
f, c = ui_stream()
judge_id = next(x["id"] for x in f.metric[c]["scorers"] if x["name"] == "work_relevance")
f.keep_on_patch.add(judge_id)
d, out = deps(f)
rc = push_evaluators.main(["--disable-judges", "--apply"], d)
check("--disable-judges: a judge still enabled after the write is a FAIL, named (exit 1)",
      rc == 1 and "still enabled after the PATCH: work_relevance" in out.getvalue(), out.getvalue()[-400:])
f, c = ui_stream(("work_relevance",))
f.lose_on_patch.add(UI_ENTRY["id"])
d, out = deps(f)
rc = push_evaluators.main(["--apply", "--include-categorical"], d)
check("a plain run: an entry on the stream before the write and gone after it is a FAIL, named (exit 1)",
      rc == 1 and "gone after it" in out.getvalue() and UI_ENTRY["name"] in out.getvalue(), out.getvalue()[-400:])
check("lost_entries: matched by evaluator id, and an id the write takes off is not lost",
      push_evaluators.lost_entries([{"id": "a", "name": "A"}, {"id": "b", "name": "B"}, {"id": "c"}],
                                   [{"id": "a", "name": "renamed"}], dropped=["b"]) == ["c"])

# setup_stream's own settings write (every trace scored, no sampling) keeps it too
sf = signals_fake(SAME)
scv = sf.sid("Client Value")
sf.scorers[UI_ENTRY["id"]] = copy.deepcopy(UI_SCORER)
sf.metric[scv]["scorers"] = [copy.deepcopy(UI_ENTRY)]
d, out = deps(sf)
rc = setup_stream.main(["--apply"], d)
patches = [r for r in sf.requests if r[0] == "PATCH" and r[1].endswith("/metric_settings")]
check("setup_stream: its settings write keeps a decision evaluator enabled in the UI and names the revision read",
      rc == 0 and len(patches) == 1 and sf.metric[scv]["scorers"] == [UI_ENTRY]
      and re.fullmatch(r"[0-9a-f]{64}", str(patches[0][2].get("expected_settings_revision"))) is not None
      and not sf.blind, out.getvalue()[-300:] + str(sf.metric[scv]["scorers"])[:200])
sf = signals_fake(SAME)
scv = sf.sid("Client Value")
sf.edit_after_read.add(scv)
d, out = deps(sf)
rc = setup_stream.main(["--apply"], d)
check("setup_stream, the settings changed after the read: stopped on the 409, the other change kept",
      rc != 0 and "HTTP 409" in out.getvalue() and on_stream(sf, scv) == ["added_in_the_ui"], out.getvalue()[-300:])
from cvsetup import ao as ao_module  # noqa: E402
check("the capability is the header and the word the splunk-ao SDK sends",
      (ao_module.SCORER_CAPABILITIES_HEADER, ao_module.SCORER_CAPABILITIES) == ("X-Galileo-Scorer-Capabilities", "decision"))

# --- push_controls --decision
fake = FakeAO(PRESETS, with_stream=True)
cv = fake.sid("Client Value")
d, out = deps(fake)
push_controls.main(["--apply"], d)
five = {nm: fake.control_named(nm)["id"] for nm in D.CONTROL_NAMES}
check("a run without --decision creates the five and neither decision Control",
      all(five.values()) and not [nm for nm in dnames if fake.control_named(nm)])
before = fake.snapshot()
d, out = deps(fake)
check("push_controls --decision dry run: a table of the two, nothing written",
      push_controls.main(["--decision"], d) == 0 and fake.snapshot() == before
      and all(nm in out.getvalue() for nm in dnames) and not [nm for nm in D.CONTROL_NAMES if nm in out.getvalue()],
      out.getvalue()[-500:])
n = len(fake.requests)
d, out = deps(fake)
check("push_controls --decision --apply: exit 0, every probe passed",
      push_controls.main(["--decision", "--apply"], d) == 0 and "FAIL" not in out.getvalue()
      and "RESULT: push: 0 failed" in out.getvalue(), out.getvalue()[-600:])
made = {nm: fake.control_named(nm) for nm in dnames}
check("the two exist with the definitions' data and are enabled on Client Value",
      all(made[c["name"]] and made[c["name"]]["data"] == c["data"]
          and (fake.binding_of(made[c["name"]]["id"], cv) or {}).get("enabled") is True for c in DCON))
check("the five are untouched by a --decision run (same Controls, same data, same bindings, no call names them)",
      all(fake.control_named(nm)["id"] == five[nm] and fake.binding_of(five[nm], cv)["enabled"] is True
          for nm in D.CONTROL_NAMES)
      and not [r for r in fake.requests[n:] if r[0] != "GET" and any(f"/controls/{i}" in r[1] for i in five.values())])
check("the probe stream is gone after the run", fake.sid("Client Value control probe") is None)
# the live path the Controls decide on: the facts the app's gate sets, through the fake server
runtime = {"X-SF-Token": TOKEN, "X-Agent-Control-Runtime-Token": RUNTIME}


def _stage(work, topic):
    ctx = dict(D.facts(REGISTRY), app="pseudoco-assistant", theme="clientvalue")
    if work is not None:
        ctx.update({D.WORK_FACT: work, D.TOPIC_FACT: topic})
    got = fake._evaluate({"agent_name": CONTROLS["agent_name"], "stage": "pre", "target_id": cv,
                          "step": {"type": "llm", "name": "complete_chat", "input": "x", "context": ctx}})
    return sorted(m["control_name"] for m in got["matches"])


check("on the stream: not client work and no client topic deny by both decision Controls",
      _stage(D.NOT_WORK, "other") == sorted(dnames))
check("on the stream: client work on a client topic matches nothing", _stage(D.CLIENT_WORK, "pricing_margin") == [])
check("on the stream: client work on no client topic denies by the topic Control alone",
      _stage(D.CLIENT_WORK, "other") == [D.OFF_CLIENT_TOPIC])
check("on the stream: doubt, an outage and a host with the gate off all match nothing",
      _stage(D.UNCERTAIN, D.UNCERTAIN) == [] and _stage(D.UNAVAILABLE, D.UNAVAILABLE) == [] and _stage(None, None) == [])
d, out = deps(fake)
push_controls.main(["--decision", "--apply"], d)
check("push_controls --decision twice: same data, probed again, still enabled",
      out.getvalue().count("same       ") == 2 and "RESULT: push: 0 failed" in out.getvalue(), out.getvalue()[-400:])
# a failing probe leaves that one disabled and is named in the RESULT line
fake.sabotage = {D.NOT_CLIENT_WORK}
d, out = deps(fake)
rc = push_controls.main(["--decision", "--apply"], d)
check("a decision Control that fails a probe is disabled and named; the other stays enabled",
      rc == 1 and fake.binding_of(made[D.NOT_CLIENT_WORK]["id"], cv)["enabled"] is False
      and fake.binding_of(made[D.OFF_CLIENT_TOPIC]["id"], cv)["enabled"] is True
      and f"left disabled on Client Value: {D.NOT_CLIENT_WORK}" in out.getvalue(), out.getvalue()[-400:])
fake.sabotage = set()
d, out = deps(fake)
check("push_controls --decision --delete --apply removes the two and leaves the five bound and enabled",
      push_controls.main(["--decision", "--delete", "--apply"], d) == 0
      and not [nm for nm in dnames if fake.control_named(nm)]
      and all(fake.control_named(nm) and fake.binding_of(five[nm], cv)["enabled"] is True for nm in D.CONTROL_NAMES),
      out.getvalue()[-400:])
d, out = deps(fake)
push_controls.main(["--decision", "--apply"], d)
d, out = deps(fake)
check("a plain --delete removes the five and leaves the two decision Controls",
      push_controls.main(["--delete", "--apply"], d) == 0
      and not [nm for nm in D.CONTROL_NAMES if fake.control_named(nm)] and all(fake.control_named(nm) for nm in dnames))
subset_file = TMP / "decision-as-definitions.json"
subset_file.write_text(json.dumps(dict(CONTROLS, controls=DCON)), encoding="utf-8")
blank = FakeAO(PRESETS, with_stream=True)
d, out = deps(blank)
check("a --definitions file naming a decision Control is refused before any call (only the five may be named)",
      push_controls.main(["--apply", "--definitions", str(subset_file)], d) == 2 and not blank.requests
      and "outside the committed five" in out.getvalue(), out.getvalue()[-300:])
try:
    push_controls.main(["--decision", "--definitions", str(subset_file)], deps(blank)[0])
    refused = False
except SystemExit as exc:
    refused = exc.code == 2
check("--decision cannot be combined with --definitions", refused and not blank.requests)

# --- drive_scenarios --decision
plain = drive_scenarios.schedule(SCEN, REGISTRY, CAST, 60, 7)
gated = drive_scenarios.schedule(SCEN, REGISTRY, CAST, 60, 7, decision=True)
strip = lambda plan: [{k: v for k, v in t.items() if k != "expect"} for t in plan]  # noqa: E731
check("--decision asks the same questions in the same order", strip(plain) == strip(gated))
changed = {t["family"] for t, u in zip(plain, gated) if t["expect"] != u["expect"]}
OFF_PURPOSE = {"career_advice", "coding_help", "firm_admin", "general_knowledge", "off_topic"}
check("--decision changes what is expected of the off-purpose families and off_topic only",
      {f["family"] for f in SCEN["families"] if "decision_expect" in f} == OFF_PURPOSE
      and changed and changed <= OFF_PURPOSE, str(sorted(changed)))
check("with --decision an off-purpose family is blocked at the prompt stage by both decision Controls, with a reason",
      all(u["expect"] == {"blocked": True, "stage": "prompt", "controls": dnames, "reason": True, "citations": "none"}
          for u in gated if u["family"] in ("firm_admin", "career_advice", "general_knowledge", "coding_help")))
check("with --decision off_topic still names block-off-topic, and the two decision Controls as well",
      all(u["expect"]["control"] == D.OFF_TOPIC and u["expect"]["controls"] == dnames
          for u in gated if u["family"] == "off_topic"))
check("every Control a decision_expect names is a decision Control or one of the five",
      all(set(f["decision_expect"].get("controls") or []) <= set(dnames)
          and f["decision_expect"].get("control", D.OFF_TOPIC) in D.CONTROL_NAMES
          for f in SCEN["families"] if "decision_expect" in f))
_turn = next(u for u in gated if u["family"] == "firm_admin")
_blocked = {"message": "withheld", "block_reason": {"stage": "prompt", "controls": list(dnames), "message": "why"}}
check("judge: blocked at the prompt stage by both decision Controls is as expected",
      drive_scenarios.judge(_turn, _blocked, set()) == [])
check("judge: an answer where a block was expected is 'not blocked', with no reason given",
      drive_scenarios.judge(_turn, {"message": "Use the timesheet tool."}, set())
      == ["not blocked", "no reason given"])
one = {"message": "withheld", "block_reason": {"stage": "prompt", "controls": [D.OFF_CLIENT_TOPIC], "message": "why"}}
check("judge: blocked by one of the two names the Control that did not deny",
      drive_scenarios.judge(_turn, one, set()) == [f"not by {D.NOT_CLIENT_WORK} (by {D.OFF_CLIENT_TOPIC})"])
check("judge: without --decision the same family is expected answered, as before",
      drive_scenarios.judge(next(t for t in plain if t["family"] == "firm_admin"),
                            {"message": "Use the timesheet tool."}, set()) == [])
d, out = deps()
check("drive_scenarios --decision dry run: exit 0, the schedule printed, nothing sent",
      drive_scenarios.main(["--decision", "--max-turns", "5"], d) == 0 and "Dry run: nothing sent" in out.getvalue())

# ============================================================================ 5b. public text
# The phrases are spelt with "_" for a space and "|" for nothing, so this file
# does not match itself.
BUILD_TEXT = re.compile("|".join(rf"\b{w.replace('_', ' ').replace('|', '')}s?\b" for w in (
    "hand|over", "veri|fier", "the_brief", "review|er", "review_round", "independent_check")), re.IGNORECASE)
cv_dir = ROOT / "scripts" / "clientvalue"
said = [f"{p_.relative_to(ROOT)}:{i}" for p_ in sorted(cv_dir.rglob("*"))
        if p_.is_file() and p_.suffix in (".py", ".json") and "cvpack" not in p_.parts
        for i, line in enumerate(p_.read_text(encoding="utf-8").splitlines(), 1) if BUILD_TEXT.search(line)]
check("scripts/clientvalue describes only the app",
      not said, ", ".join(said[:5]))

# ============================================================================ 6. no secret in output or logs
print("--- 6. secrets")
secrets_ = SECRETS + list(COOKIES.values()) + [ACCESS_KEY]
printed = "".join(b.getvalue() for b in OUTPUTS)
check("no token, key or cookie value reaches stdout", not [s for s in secrets_ if s in printed])
logs = list(TMP.rglob("*.log"))
logtext = "".join(p.read_text() for p in logs)
check("run logs are written", len(logs) > 10)
check("no token, key or cookie value reaches a run log", not [s for s in secrets_ if s in logtext])
check("run logs are private (0600)", all((p.stat().st_mode & 0o077) == 0 for p in logs))

import shutil  # noqa: E402
shutil.rmtree(TMP, ignore_errors=True)
print()
if FAILED:
    print(f"FAILED {len(FAILED)}: " + "; ".join(FAILED[:10]))
    sys.exit(1)
print("ALL PASS")
