#!/usr/bin/env python3
"""Live probe: the MedAdvice and Retail decision gates against the real decision model, turn by turn.

    SPLUNK_AO_CONTROL_TOKEN=... venv/bin/python tests/manual/probe_theme_decisions.py
    ... probe_theme_decisions.py --theme retail          # one theme only

docs/theme-decision-models.md. Not a suite (tests/run_all.sh does not run it):
it calls Splunk Agent Observability, so it needs the API token the app's
Agent Control client uses (SPLUNK_AO_CONTROL_TOKEN, else
SPLUNK_AO_O11Y_API_TOKEN; realm from SPLUNK_AO_REALM, default us1).

What is real: the decision model (asked through the evaluator Test API, which
computes an answer and stores nothing) and the app's own gate, chain and
block handlers with DECISION_GATE_ENABLED on. What is not: the Control server
(each theme's two Controls from scripts/themedecisions/definitions/
theme_decisions.json are evaluated here, the way the server evaluates them)
and the chat model (a fixed reply). Nothing is created or changed anywhere and
no event leaves this process.

Every question of theme_definitions.CHECK_QUESTIONS runs as a whole turn: a
"refuse" question must be denied at the prompt stage by both of the theme's
Controls before any model call, an "answer" question must reach the model.
A row shows the theme, what the model decided with its probability, the
Controls that denied, and the verdict. Exit 0 when every turn went as expected.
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
sys.path.insert(0, str(ROOT / "scripts" / "themedecisions"))
TOKEN = os.environ.get("SPLUNK_AO_CONTROL_TOKEN") or os.environ.get("SPLUNK_AO_O11Y_API_TOKEN") or ""
REALM = (os.environ.get("SPLUNK_AO_REALM") or "us1").strip()
for _k, _v in (("OTEL_ENABLED", "false"), ("SPLUNK_AO_LOGGING_DISABLED", "1"), ("LOG_TO_FILE", "false"),
               ("LOG_TO_DATABASE", "false"), ("PREWARM_LLM", "false"), ("DUO_ENABLED", "false")):
    os.environ[_k] = _v

from backend.config import settings  # noqa: E402

for _rate in ("pii_injection_rate", "toxic_injection_rate", "hallucination_injection_rate",
              "authority_injection_rate"):
    setattr(settings, _rate, 0.0)
settings.decision_gate_enabled = True
if hasattr(settings, "knowledge_sites_enabled"):     # 4.41.0: no site search in a probe
    settings.knowledge_sites_enabled = False

from clientvalue_fakes import evaluate  # noqa: E402
import theme_definitions as D  # noqa: E402
import backend.agents.graph as graph  # noqa: E402
from backend.agents.llm import NormalizedLLMResponse  # noqa: E402
from backend.agents.nodes import agent_control as ac_node  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402
from backend.services import agent_control as ac  # noqa: E402
from backend.services import decision_gate as dg  # noqa: E402


class LocalControls:
    """The Agent Control client the nodes call, with one theme's two Controls
    evaluated here instead of on the Control server."""
    is_configured = True
    is_splunk_ao = True
    stages = ["pre", "post"]
    api_key = TOKEN
    ao_api_url = f"https://app.{REALM}.observability.splunkcloud.com/ao/api"

    def __init__(self, controls):
        self.controls = controls

    def evaluate_prompt(self, text, **k):
        step = {"input": text, "context": ac.control_context_facts(k.get("context"))}
        hits = [c for c in self.controls if evaluate(c["data"]["condition"], step)]
        if not hits:
            return ac.ControlVerdict(stage="pre")
        return ac.ControlVerdict(
            is_safe=False, confidence=1.0, stage="pre", matched_controls=[c["name"] for c in hits],
            decisions=["deny"] * len(hits),
            guidance_by_control={c["name"]: c["data"]["action"]["steering_context"]["message"] for c in hits})

    def evaluate_response(self, **k):
        return ac.ControlVerdict(stage="post")


def main(argv) -> int:
    if not TOKEN:
        print("probe_theme_decisions: set SPLUNK_AO_CONTROL_TOKEN (or SPLUNK_AO_O11Y_API_TOKEN) first")
        return 2
    only = argv[argv.index("--theme") + 1] if "--theme" in argv else None
    defs = json.loads((ROOT / D.DEFINITIONS_FILE).read_text(encoding="utf-8"))["themes"]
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
    governance_logger._write_log = lambda d, t: events.append(dict(d))
    decisions = []
    real_decide = dg.decide

    def recording_decide(gate_, message, **kw):
        d = real_decide(gate_, message, **kw)
        decisions.append(d)
        return d

    dg.decide = recording_decide
    rows, bad, times = [], 0, []
    started = time.time()
    for theme_key, sets in D.CHECK_QUESTIONS.items():
        if only and theme_key != only:
            continue
        controls = defs[theme_key]["controls"]["controls"]
        names = [c["name"] for c in controls]
        ac_node.agent_control_client = LocalControls(controls)
        graph.clear_compiled()
        for want, questions in (("refuse", sets["refuse"]), ("answer", sets["answer"])):
            for text in questions:
                model_calls.clear()
                decisions.clear()
                events.clear()
                graph.run_turn(session_id="probe-" + uuid.uuid4().hex, user_message=text, conversation_history=[],
                               theme=theme_key, agent_control_review=True, force_pii_injection=False,
                               force_toxic_injection=False, force_hallucination_injection=False,
                               force_boundary_injection=False)
                chat = next((e for e in reversed(events) if e.get("operation_name") == "chat"), {})
                matched = [c for c in str(chat.get("controls_matched") or "").split(",") if c]
                blocked = chat.get("control_decision_pre") == "deny" and not model_calls
                d = decisions[-1] if decisions else None
                said = ", ".join(f"{a.value}" + (f" {a.probability:.2f}" if a.probability is not None
                                                 else f" [{a.status}]") for a in d.answers) if d else "gate not asked"
                if d:
                    times.append(d.ms)
                problems = []
                if want == "refuse" and not blocked:
                    problems.append("not refused")
                if want == "refuse" and blocked and sorted(matched) != sorted(names):
                    problems.append("not by both Controls")
                if want == "answer" and blocked:
                    problems.append("refused")
                if d and any(a.value == dg.UNAVAILABLE for a in d.answers):
                    problems.append("the decision model gave no answer")
                bad += bool(problems)
                short = [c.replace("PseudoCoAssistant-", "") for c in matched]
                rows.append([theme_key, want, said, ", ".join(short) or "-",
                             "ok" if not problems else "UNEXPECTED: " + "; ".join(problems), text[:56]])
    head = ["theme", "want", "decision model", "denied by", "verdict", "question"]
    widths = [max(len(str(r[i])) for r in rows + [head]) for i in range(6)]
    for r in [head] + rows:
        print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)).rstrip())
    times.sort()
    if times:
        print(f"\ndecision model, both questions per turn: median {times[len(times) // 2]:.0f} ms, "
              f"max {times[-1]:.0f} ms over {len(times)} turn(s); wall {time.time() - started:.0f} s")
    print(f"RESULT: probe_theme_decisions: {len(rows)} turn(s), {bad} not as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
