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
     the correction is not counted as a model call.

    venv/bin/python tests/test_steer_corrections.py    # exit 0 = pass
"""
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
]
for answer, corrected in WHOLE:
    got, count = fix(answer)
    check(f"withheld whole: {answer[:44]!r}", got == corrected and count == corrected.count(MARK), f"{count} {got!r}")
check("what the pattern finds only a piece of is still withheld whole",
      all(PAT.search(sc._fold(a)) and not PAT.search(sc._fold(fix(a)[0])) for a, _c in WHOLE))
check("no digit of a withheld figure is left next to its marker",
      not any(re.search(r"\d[\d,.' ]*\[figure|\][,.']?\d", fix(a)[0]) for a, _c in WHOLE + [(c[0], c[1]) for c in CASES]))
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
check("build_definitions writes one app file, the corrections", list(app_files) == ["backend/data/steer_corrections.json"])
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
    ("a marker its pattern matches", {"corrections": [{**GOOD, "marker": "[5%]"}]}),
    ("a Control listed twice", {"corrections": [GOOD, GOOD]}),
]:
    try:
        sc.parse(bad)
        check(f"parse refuses {label}", False)
    except ValueError:
        check(f"parse refuses {label}", True)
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
      llm_spans[-1]["model"] == ao._CORRECTION_MODEL == "app-correction")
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

print(f"\n{'ALL PASS' if not _fails else str(_fails) + ' FAILED'}")
sys.exit(1 if _fails else 0)
