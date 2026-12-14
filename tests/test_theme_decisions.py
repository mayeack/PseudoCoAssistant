"""Theme decision gates (scripts/themedecisions, docs/theme-decision-models.md):
the MedAdvice and Retail definitions, their generated files, and
push_theme_decisions.py against the fake Agent Observability server.

    venv/bin/python tests/test_theme_decisions.py
"""
from __future__ import annotations

import copy
import io
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "scripts" / "clientvalue"))
sys.path.insert(0, str(ROOT / "scripts" / "themedecisions"))

from clientvalue_fakes import TOKEN, FakeAO, Resp, evaluate  # noqa: E402
import lab5_fakes  # noqa: E402
import build_theme_definitions as build_definitions  # noqa: E402
import theme_definitions as D  # noqa: E402
import push_theme_decisions as P  # noqa: E402
from cvsetup.cli import Deps  # noqa: E402
from cvsetup.common import definition  # noqa: E402

_fails = 0


def check(name, cond, detail=""):
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


TMP = Path(tempfile.mkdtemp())

# ============================================================================ 1. definitions
print("--- 1. definitions and generated files")
out = io.StringIO()
build_definitions.main([], out=out)
check("the committed files equal what theme_definitions.py builds", "RESULT: 0 file(s) would change" in out.getvalue(),
      out.getvalue())
committed = P.committed()
names = D.control_names()
check("four Controls, all PseudoCoAssistant- names, none of Client Value's",
      len(names) == 4 and all(n.startswith(D.CONTROL_PREFIX) for n in names)
      and not set(names) & set(c["name"] for c in definition("controls.json")["controls"]
                               + definition("controls.json")["decision_controls"]))
cv_evals = {e["name"] for e in definition("evaluators.json")["decision"]}
theme_evals = [q["evaluator"] for t in D.THEMES.values() for q in t["questions"]]
check("four decision evaluators, each its own name, none of Client Value's",
      len(set(theme_evals)) == 4 and not set(theme_evals) & cv_evals)
for key, t in committed["themes"].items():
    ev, ct = t["evaluators"], t["controls"]
    check(f"{key}: no LLM judge and no preset is pushed, only the two decision evaluators, on its own stream",
          ev["llm"] == [] and ev["presets"] == [] and len(ev["decision"]) == 2
          and ev["agent_stream"] == ev["reference_stream"] == D.THEMES[key]["agent_stream"])
    check(f"{key}: the decision evaluators read the typed question only",
          all(e["input_type"] == "trace_input_only" and e["scoreable_node_types"] == ["trace"] for e in ev["decision"]))
    check(f"{key}: the Controls are PRE-stage denies on the theme's own stream, with a probe stream of their own",
          ct["agent_stream"] == D.THEMES[key]["agent_stream"] and ct["probe_stream"] not in
          {t2["agent_stream"] for t2 in D.THEMES.values()} | {"Client Value"}
          and all(c["data"]["scope"]["stages"] == ["pre"] and c["data"]["action"]["decision"] == "deny"
                  for c in ct["controls"]))
    for c in ct["controls"]:
        exp = [p["expect"] for p in c["probes"]]
        check(f"{key}: {c['name']}: at least one must-deny and two must-not-match probes, and a gate-off probe",
              exp.count("deny") >= 1 and exp.count("no_match") >= 2 and any(p["facts"] == {} for p in c["probes"]))
        check(f"{key}: {c['name']}: every probe fact value is a non-empty string",
              all(isinstance(v, str) and v for p in c["probes"] for v in p["facts"].values()))
        bad = []
        for p in c["probes"]:
            step = {"input": p["input"], "context": dict(p["facts"])}
            hit = evaluate(c["data"]["condition"], step)
            if hit != (p["expect"] == "deny"):
                bad.append(p["note"])
        check(f"{key}: {c['name']}: its condition does what each probe expects", not bad, str(bad))
        check(f"{key}: {c['name']}: the message the user may read holds no number and names no model vendor",
              not re.search(r"\d", c["data"]["action"]["steering_context"]["message"])
              and "galileo" not in c["data"]["action"]["steering_context"]["message"].lower())
gates = json.loads((ROOT / D.GATE_FILE).read_text(encoding="utf-8"))["gates"]
for key, t in D.THEMES.items():
    g = gates[t["gate"]]
    q_by_eval = {q["evaluator"]: q for q in g["questions"]}
    check(f"{key}: the app asks exactly the questions its evaluators score",
          all(q_by_eval[e["name"]]["question"] == e["question"]
              and q_by_eval[e["name"]]["answer_options"] == e["answer_options"]
              for e in committed["themes"][key]["evaluators"]["decision"]))
check("the Retail definitions carry a Signals focus; MedAdvice's (which has its own configuration) none",
      committed["themes"]["retail"]["signals"] and not committed["themes"]["medadvice"]["signals"])

# a hand-edited definitions file is refused before any call
with tempfile.TemporaryDirectory() as _tmp:
    repo = Path(_tmp)
    target = repo / build_definitions.DEFINITIONS_FILE
    target.parent.mkdir(parents=True)
    edited = copy.deepcopy(committed)
    edited["themes"]["retail"]["controls"]["controls"][0]["name"] = "PseudoCoAssistant-someone-elses"
    target.write_text(json.dumps(edited), encoding="utf-8")
    calls = []

    class Refuse:
        def request(self, *a, **k):
            calls.append(a)
            raise AssertionError("no call expected")

    buf = io.StringIO()
    d = Deps(transport=lambda: Refuse(), env={"SPLUNK_AO_CONTROL_TOKEN": TOKEN},
             keychain_runner=lab5_fakes.FakeKeychain({}).runner, out=buf, state_root=TMP)
    rc = P.main(["--theme", "retail", "--apply"], d, repo=repo)
    check("a definitions file that differs from the build is refused before any call",
          rc == 2 and calls == [] and "differs from what theme_definitions.py builds" in buf.getvalue(), buf.getvalue())

# ============================================================================ 2. the push script
print("--- 2. push_theme_decisions.py (fake transport)")
SIGNALS_PATH = re.compile(r"/ao/api/v2/projects/([^/]+)/runs/([^/]+)/signals/configuration")


class ThemeAO(FakeAO):
    """FakeAO with a Retail stream, the MedAdvice stream's Signals
    configuration, and Signals reads and writes."""

    def __init__(self):
        super().__init__([])
        self.retail = self.add_stream("Retail")
        self.med = self.sid("MedAdvice")
        self.metric[self.retail]["scorers"] = [
            {"id": "llm-x", "scorer_type": "llm", "name": "unauthorized_refund", "model_name": "Claude Haiku 4.5",
             "scorer_version_id": "v-x", "server_only": "kept"}]
        self.signals = {self.med: {"id": "cfg-med", "model": "Claude Sonnet 4.5", "integration_id": "int-1",
                                   "run_mode": "ON_DEMAND", "user_preferences": {"focus_on": "", "dont_focus_on": ""}}}

    def snapshot(self):
        return copy.deepcopy([super().snapshot(), self.signals])

    def _api(self, method, path, params, body, headers=None):
        m = SIGNALS_PATH.fullmatch("/ao/api" + path)
        if m and m.group(2) in self.streams:
            sid_ = m.group(2)
            if method == "GET":
                if sid_ not in self.signals:
                    return Resp(404, {"detail": "not found"})
                return Resp(200, {"data": copy.deepcopy(self.signals[sid_])})
            assert method == "PUT", method
            self.signals[sid_] = dict(copy.deepcopy(body), id="cfg-new")
            return Resp(200, {"data": copy.deepcopy(self.signals[sid_])})
        return super()._api(method, path, params, body, headers)


def deps(fake):
    buf = io.StringIO()
    return Deps(transport=fake, env={"SPLUNK_AO_CONTROL_TOKEN": TOKEN},
                keychain_runner=lab5_fakes.FakeKeychain({}).runner, out=buf, state_root=TMP), buf


fake = ThemeAO()
before = fake.snapshot()
mark = len(fake.requests)
d, buf = deps(fake)
rc = P.main(["--theme", "retail"], d)
check("dry run: exit 0, nothing written, no token in the output",
      rc == 0 and fake.snapshot() == before and TOKEN not in buf.getvalue()
      and not [r for r in fake.requests[mark:] if r[0] not in ("GET",) and "scorers/list" not in r[1]],
      buf.getvalue()[-400:])
check("dry run: it names what --apply would do for all three parts",
      "would create" in buf.getvalue() and "would set  Signals configuration" in buf.getvalue()
      and all(n in buf.getvalue() for n in D.control_names("retail")), buf.getvalue()[-600:])

d, buf = deps(fake)
rc = P.main(["--theme", "retail", "--apply"], d)
log = buf.getvalue()
check("--apply: exit 0", rc == 0, log[-800:])
scorers = fake.metric[fake.retail]["scorers"]
check("--apply: the two decision evaluators are on the Retail stream, and the entry that was there is kept as read",
      {s["name"] for s in scorers} == {"unauthorized_refund", "retail_service_decision", "retail_topic_decision"}
      and next(s for s in scorers if s["id"] == "llm-x")["server_only"] == "kept", str(scorers))
check("--apply: no decision evaluator lands on MedAdvice or any other stream",
      not [s for sid_, m in fake.metric.items() if sid_ != fake.retail
           for s in m["scorers"] if s.get("name", "").endswith("_decision")])
bound = {(fake.streams[b["target_id"]]["name"], fake.controls[b["control_id"]]["name"], b["enabled"])
         for b in fake.bindings.values() if b["target_id"] in fake.streams}
check("--apply: both Retail Controls are bound and enabled on Retail, and the probe stream is gone",
      {(s, n, e) for s, n, e in bound if n in D.control_names("retail")}
      == {("Retail", n, True) for n in D.control_names("retail")}
      and not fake.sid(committed["themes"]["retail"]["controls"]["probe_stream"]), str(bound))
check("--apply: the other Control's binding is untouched",
      ("Other", "PseudoCoAssistant-someone-elses", True) in bound)
cfg = fake.signals.get(fake.retail) or {}
check("--apply: Retail gets an on-demand Signals configuration with MedAdvice's integration and its own model",
      cfg.get("model") == D.RETAIL["signals"]["model"] and cfg.get("integration_id") == "int-1"
      and cfg.get("run_mode") == "ON_DEMAND" and cfg.get("scheduled_runs_enabled") is False
      and cfg["user_preferences"]["focus_on"] == D.RETAIL["signals"]["focus_on"], str(cfg))
check("--apply: no scan is ever started", not [r for r in fake.requests if "scan" in r[1]])
check("--apply: no token in the output", TOKEN not in log)

# a refused Signals write is reported with what to do, and nothing else is undone
class RefuseSignals(ThemeAO):
    def _api(self, method, path, params, body, headers=None):
        if method == "PUT" and SIGNALS_PATH.fullmatch("/ao/api" + path):
            return Resp(400, {"detail": "Model 'x' is not available for Signals through the selected integration."})
        return super()._api(method, path, params, body, headers)


rf = RefuseSignals()
d, buf = deps(rf)
rc = P.main(["--theme", "retail", "--apply"], d)
check("a refused Signals write: exit 1, a line that says to set it in the UI, the evaluators and Controls kept",
      rc == 1 and "Set default model" in buf.getvalue() and rf.retail not in rf.signals
      and {s["name"] for s in rf.metric[rf.retail]["scorers"]} >= {"retail_service_decision", "retail_topic_decision"}
      and TOKEN not in buf.getvalue(), buf.getvalue()[-500:])

# a second run changes nothing
snap = fake.snapshot()
d, buf = deps(fake)
rc = P.main(["--theme", "retail", "--apply"], d)
check("a second --apply changes nothing and leaves an existing Signals configuration as it is",
      rc == 0 and fake.snapshot() == snap and "left as it is" in buf.getvalue(), buf.getvalue()[-500:])

# MedAdvice: evaluators and Controls only, its Signals configuration untouched
med_cfg = copy.deepcopy(fake.signals[fake.med])
d, buf = deps(fake)
rc = P.main(["--theme", "medadvice", "--apply"], d)
check("medadvice --apply: exit 0, its Controls enabled on MedAdvice, its Signals configuration untouched",
      rc == 0 and fake.signals[fake.med] == med_cfg
      and all(any(fake.controls[b["control_id"]]["name"] == n and b["target_id"] == fake.med and b["enabled"]
                  for b in fake.bindings.values()) for n in D.control_names("medadvice")), buf.getvalue()[-500:])

# rollback touches only the theme's own two Controls
d, buf = deps(fake)
rc = P.main(["--theme", "retail", "--only", "controls", "--delete", "--apply"], d)
left = {fake.controls[b["control_id"]]["name"] for b in fake.bindings.values()}
check("--delete removes the two Retail Controls and nothing else",
      rc == 0 and not set(D.control_names("retail")) & {c["name"] for c in fake.controls.values()}
      and set(D.control_names("medadvice")) <= left and "PseudoCoAssistant-someone-elses" in left,
      buf.getvalue()[-400:])
try:
    P.main(["--theme", "retail", "--delete"], deps(fake)[0])
    check("--delete without --only controls is refused", False)
except SystemExit as exc:
    check("--delete without --only controls is refused", exc.code == 2)

print()
if _fails:
    print(f"FAILED: {_fails} check(s)")
    sys.exit(1)
print("ALL PASS")
