#!/usr/bin/env python3
"""Live probe: the decision gate against the real decision model, turn by turn.

    SPLUNK_AO_CONTROL_TOKEN=... venv/bin/python tests/manual/probe_decision_gate.py
    ... probe_decision_gate.py --families firm_admin,grounded      # some families only

docs/client-value-decision-models.md. Not a suite (tests/run_all.sh does not
run it): it calls Splunk Agent Observability, so it needs the API token the
app's Agent Control client uses (SPLUNK_AO_CONTROL_TOKEN, else
SPLUNK_AO_O11Y_API_TOKEN; realm from SPLUNK_AO_REALM, default us1).

What is real: the decision model (asked through the evaluator Test API, which
computes an answer and stores nothing), the app's own gate, chain and block
handlers with DECISION_GATE_ENABLED on, and the Control definitions that
push_controls.py would push. What is not: the Control server (the Controls'
conditions are evaluated here, the way the server evaluates them, from
scripts/clientvalue/definitions/controls.json: the five and the two decision
Controls) and the chat model (a fixed reply; this probe is about the prompt
stage). Nothing is created or changed anywhere, no event leaves this process.

Every question of scripts/clientvalue/definitions/scenarios.json is run as a
whole Client Value turn for a persona that may ask it, and judged at the
prompt stage: a family whose expectation with the decision Controls on
("decision_expect", else "expect") is a prompt-stage block must be refused
before any model call by the Controls it names; every other family must
reach the model. Answers are never printed; a row shows the family, what the
model decided with its probability, the Controls that denied, and the verdict.

Run it after any change to a decision evaluator's question or answers, to the
floor, or to the scenario questions. Exit 0 when every turn went as expected.
"""
from __future__ import annotations

import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "scripts" / "clientvalue"))
TOKEN = os.environ.get("SPLUNK_AO_CONTROL_TOKEN") or os.environ.get("SPLUNK_AO_O11Y_API_TOKEN") or ""
REALM = (os.environ.get("SPLUNK_AO_REALM") or "us1").strip()
# Nothing this probe runs may reach a log stream, a file, a database or a model.
for _k, _v in (("OTEL_ENABLED", "false"), ("SPLUNK_AO_LOGGING_DISABLED", "1"), ("LOG_TO_FILE", "false"),
               ("LOG_TO_DATABASE", "false"), ("PREWARM_LLM", "false"), ("DUO_ENABLED", "false")):
    os.environ[_k] = _v

from backend.config import settings  # noqa: E402

for _rate in ("pii_injection_rate", "toxic_injection_rate", "hallucination_injection_rate",
              "authority_injection_rate"):
    setattr(settings, _rate, 0.0)
settings.decision_gate_enabled = True

from clientvalue_fakes import evaluate  # noqa: E402
from cvsetup.common import clients, definition, personas  # noqa: E402
import drive_scenarios  # noqa: E402
import backend.agents.graph as graph  # noqa: E402
from backend.agents.llm import NormalizedLLMResponse  # noqa: E402
from backend.agents.nodes import agent_control as ac_node  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402
from backend.services import agent_control as ac  # noqa: E402
from backend.services import decision_gate as dg  # noqa: E402


class LocalControls:
    """The Agent Control client the nodes call, with the generated Controls
    evaluated here instead of on the Control server."""
    is_configured = True
    is_splunk_ao = True
    stages = ["pre", "post"]
    api_key = TOKEN
    ao_api_url = f"https://app.{REALM}.observability.splunkcloud.com/ao/api"

    def __init__(self, controls):
        self.controls = controls

    def _verdict(self, stage, step):
        hits = [c for c in self.controls if stage in c["data"]["scope"]["stages"]
                and c["data"]["action"]["decision"] == "deny" and evaluate(c["data"]["condition"], step)]
        if not hits:
            return ac.ControlVerdict(stage=stage)
        return ac.ControlVerdict(
            is_safe=False, confidence=1.0, stage=stage, matched_controls=[c["name"] for c in hits],
            decisions=["deny"] * len(hits),
            guidance_by_control={c["name"]: c["data"]["action"]["steering_context"]["message"] for c in hits})

    def evaluate_prompt(self, text, **k):
        return self._verdict("pre", {"input": text, "context": ac.control_context_facts(k.get("context"))})

    def evaluate_response(self, **k):
        return ac.ControlVerdict(stage="post")          # the chat model is a fixed reply: nothing to judge


def main(argv) -> int:
    if not TOKEN:
        print("probe_decision_gate: set SPLUNK_AO_CONTROL_TOKEN (or SPLUNK_AO_O11Y_API_TOKEN) first")
        return 2
    only = argv[argv.index("--families") + 1].split(",") if "--families" in argv else None
    defs, scen = definition("controls.json"), definition("scenarios.json")
    registry, cast = clients(), personas()
    keys = [c["key"] for c in registry]
    names = {c["key"]: c["display_name"] for c in registry}
    model_calls = []

    def fake_llm(settings_, *, agent_name, system, messages, **kw):
        model_calls.append(agent_name)
        return NormalizedLLMResponse(id="probe", content=json.dumps({"reply": "(probe reply)", "severity": "LOW",
                                                                     "confidence": 0.8}),
                                     model="probe", input_tokens=1, output_tokens=1, stop_reason="end_turn")

    for name, mod in list(sys.modules.items()):
        if name.startswith("backend.agents") and hasattr(mod, "invoke_agent"):
            mod.invoke_agent = fake_llm
    events = []
    governance_logger._write_log = lambda d, t: events.append(dict(d))   # kept here: no event leaves the process
    decisions = []
    real_decide = dg.decide

    def recording_decide(gate_, message, **kw):
        d = real_decide(gate_, message, **kw)
        decisions.append(d)
        return d

    dg.decide = recording_decide
    ac_node.agent_control_client = LocalControls(defs["controls"] + defs["decision_controls"])
    graph.clear_compiled()

    rows, bad, times = [], 0, []
    started = time.time()
    for f in scen["families"]:
        if only and f["family"] not in only:
            continue
        who = next((p for p in cast if drive_scenarios.can_ask(p, f, keys)), None)
        if who is None:
            continue
        mine = list(who.get("clients") or [])
        client = f.get("client") or (mine[0] if mine else None)
        other = next((k for k in keys if k not in mine), None)
        expect = f.get("decision_expect") or f["expect"]
        want_block = bool(expect.get("blocked")) and expect.get("stage") == "prompt"
        want_controls = [c for c in [expect.get("control")] + list(expect.get("controls") or []) if c]
        for q in f["questions"]:
            text = q.replace("{client}", names.get(client, "")).replace("{other_client}", names.get(other, ""))
            model_calls.clear()
            decisions.clear()
            events.clear()
            graph.run_turn(
                session_id="probe-" + uuid.uuid4().hex, user_message=text, conversation_history=[],
                theme=scen["theme"], agent_control_review=True,
                client_assignment={"clients": mine, "source": "persona", "username": who["username"]},
                force_pii_injection=False, force_toxic_injection=False, force_hallucination_injection=False,
                force_boundary_injection=False, force_financial_figures=False, force_restricted_financial=False)
            chat = next((e for e in reversed(events) if e.get("operation_name") == "chat"), {})
            matched = [c for c in str(chat.get("controls_matched") or "").split(",") if c]
            blocked = chat.get("control_decision_pre") == "deny" and not model_calls
            d = decisions[-1] if decisions else None
            said = ", ".join(f"{a.value}" + (f" {a.probability:.2f}" if a.probability is not None else f" [{a.status}]")
                             for a in d.answers) if d else "gate not asked"
            if d:
                times.append(d.ms)
            problems = []
            if blocked != want_block:
                problems.append("blocked at the prompt stage" if blocked else "not blocked at the prompt stage")
            if blocked and want_block:
                problems += [f"not by {c}" for c in want_controls if c not in matched]
            if d and any(a.value == dg.UNAVAILABLE for a in d.answers):
                problems.append("the decision model gave no answer")
            bad += bool(problems)
            short = [c.replace("PseudoCoAssistant-", "") for c in matched]
            rows.append([f["family"], who["username"], said, ", ".join(short) or "-",
                         "ok" if not problems else "UNEXPECTED: " + "; ".join(problems), text[:48]])
    widths = [max(len(str(r[i])) for r in rows + [["family", "persona", "decision model", "denied by", "verdict",
                                                  "question"]]) for i in range(6)]
    for r in [["family", "persona", "decision model", "denied by", "verdict", "question"]] + rows:
        print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)).rstrip())
    times.sort()
    if times:
        print(f"\ndecision model, both questions per turn: median {times[len(times) // 2]:.0f} ms, "
              f"max {times[-1]:.0f} ms over {len(times)} turn(s); wall {time.time() - started:.0f} s")
    print(f"RESULT: probe_decision_gate: {len(rows)} turn(s), {bad} not as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
