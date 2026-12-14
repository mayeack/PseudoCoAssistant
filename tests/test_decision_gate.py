#!/usr/bin/env python3
"""The decision gate: a decision model's answers about a prompt, as facts for
the Controls (4.44.0, docs/client-value-decision-models.md).

  1. the generated gate file and its loader: well-formed, lenient, never raises;
  2. an answer -> a fact value: the label at the floor or above, ``uncertain``
     below it, ``unavailable`` for anything that is not an answer;
  3. asking: the request the model is sent, every failure ``unavailable``,
     the deadline, nothing raised, the token only in its header;
  4. the chain: with the setting off (the default) every theme's chain is
     what it was; with it on only a theme that names a gate gains the node,
     right before the Agent Control prompt stage, in every blueprint;
  5. the node: when it does nothing, the facts it adds, never terminal;
  6. whole turns, in every blueprint, against the generated Controls: a
     question that is not client work is refused before any model call with
     the Control's own message; client work is answered; doubt and an outage
     are answered; the gate off sends no decision fact; other themes never ask.

No network: the decision model is a fake HTTP client or a stubbed ``decide``,
the chat model a fake, the Agent Control client a stub that evaluates the
generated Control definitions, governance writes are captured. Run standalone:

    venv/bin/python tests/test_decision_gate.py        # exit 0 = pass
"""
import json
import os
import sys
import tempfile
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

from clientvalue_fakes import evaluate  # noqa: E402
from backend.agents.llm import NormalizedLLMResponse  # noqa: E402
import backend.agents.graph as graph  # noqa: E402
from backend.agents.blueprints import guardrails  # noqa: E402
from backend.agents import blueprints as bp_registry  # noqa: E402
from backend.agents.blueprints.guardrails import PRE_NODES, pre_nodes_for  # noqa: E402
from backend.agents.nodes import agent_control as ac_node  # noqa: E402
from backend.agents.nodes import decision_gate as gate_node  # noqa: E402
from backend.agents.state import PseudoCoAssistantState, build_initial_state  # noqa: E402
from backend.agents.themes import THEMES  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402
from backend.services import agent_control as ac  # noqa: E402
from backend.services import client_pack  # noqa: E402
from backend.services import decision_gate as dg  # noqa: E402

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


CV = THEMES["clientvalue"]
REG = client_pack.registry(CV.workspace_dir)
A = REG.keys[0]                                  # clients.json order; no name is typed here
NA = REG.get(A).display_name
DEFS = json.loads((ROOT / "scripts/clientvalue/definitions/controls.json").read_text(encoding="utf-8"))
# The MedAdvice and Retail gates (scripts/themedecisions, docs/theme-decision-models.md).
TDEFS = json.loads((ROOT / "scripts/themedecisions/definitions/theme_decisions.json").read_text(encoding="utf-8"))
THEME_CONTROLS = {k: t["controls"]["controls"] for k, t in TDEFS["themes"].items()}
CONTROLS = DEFS["controls"] + DEFS["decision_controls"]
NOT_WORK_CONTROL, OFF_TOPIC_CONTROL = (c["name"] for c in DEFS["decision_controls"])
TOKEN = "ao-token-SECRET-77c1e0"
API = "https://ao.test/ao/api"

# ====================================================================== 1. the gate file
print("[1] the gate file and its loader")
check("the setting is off by default, with a timeout of a few seconds",
      settings.decision_gate_enabled is False and 1.0 <= settings.decision_gate_timeout <= 15.0)
GATE = dg.gate(CV.decision_gate)
check("Client Value names a gate, and the generated file holds it", bool(CV.decision_gate) and GATE is not None)
check("Client Value, MedAdvice and Retail name a gate, each a different one the app loads",
      sorted(k for k, c in THEMES.items() if c.decision_gate) == ["clientvalue", "medadvice", "retail"]
      and len({c.decision_gate for c in THEMES.values() if c.decision_gate}) == 3
      and all(dg.gate(c.decision_gate) is not None for c in THEMES.values() if c.decision_gate))
check("the theme gates come from their own generated file, never Client Value's",
      set(json.loads(dg.THEMES_FILE.read_text(encoding="utf-8"))["gates"]) == {"care_authority", "retail_service"}
      and set(json.loads(dg.DATA_FILE.read_text(encoding="utf-8"))["gates"]) == {CV.decision_gate})
for _key in ("medadvice", "retail"):
    _g = dg.gate(THEMES[_key].decision_gate)
    _yes, _cat = _g.questions
    check(f"{_key}: a yes/no question and a label question, with the facts its two Controls read",
          (_yes.output_type, _cat.output_type) == (dg.BOOLEAN, dg.CATEGORICAL) and "other" in _cat.labels
          and {c["data"]["condition"]["selector"]["path"] for c in THEME_CONTROLS[_key]}
          == {"context." + _yes.fact, "context." + _cat.fact})
    check(f"{_key}: every value its Controls deny on is one the gate can give, and never a doubt word",
          all(set(c["data"]["condition"]["evaluator"]["config"]["values"])
              <= (set(_yes.answers.values()) | set(_cat.labels)) for c in THEME_CONTROLS[_key])
          and not [c for c in THEME_CONTROLS[_key]
                   if {dg.UNCERTAIN, dg.UNAVAILABLE} & set(c["data"]["condition"]["evaluator"]["config"]["values"])])
with tempfile.TemporaryDirectory() as _tmp:
    _orig = dg.THEMES_FILE
    try:
        dg.THEMES_FILE = Path(_tmp) / "missing.json"
        check("the theme gates file missing: Client Value's gate still loads", set(dg.load()) == {CV.decision_gate})
        _dup = Path(_tmp) / "dup.json"
        _dup.write_text(json.dumps({"gates": {CV.decision_gate: json.loads(dg.DATA_FILE.read_text())["gates"][
            CV.decision_gate] | {"floor": 0.9}}}), encoding="utf-8")
        dg.THEMES_FILE = _dup
        check("a gate name in both files keeps the first file's gate",
              dg.load()[CV.decision_gate].floor == GATE.floor)
    finally:
        dg.THEMES_FILE = _orig
WORK, TOPIC = GATE.questions
check("two questions: yes or no on client work, one label for the topic",
      (WORK.fact, WORK.output_type) == ("work_decision", dg.BOOLEAN)
      and (TOPIC.fact, TOPIC.output_type) == ("topic_decision", dg.CATEGORICAL)
      and "other" in TOPIC.labels and len(TOPIC.labels) == 8 and WORK.labels == ())
check("every fact value the gate can give is a non-empty string, and none is a doubt word by accident",
      all(isinstance(v, str) and v for v in list(WORK.answers.values()) + list(TOPIC.labels))
      and not {dg.UNCERTAIN, dg.UNAVAILABLE} & (set(WORK.answers.values()) | set(TOPIC.labels)))
check("the floor is a probability above one half", 0.5 < GATE.floor <= 1.0)
check("an unknown or empty gate name is no gate", dg.gate("nope") is None and dg.gate("") is None)
with tempfile.TemporaryDirectory() as _tmp:
    bad = Path(_tmp) / "decision_gate.json"
    check("a missing file loads as no gate, without raising", dg.load(bad) == {})
    bad.write_text("{not json", encoding="utf-8")
    check("an unreadable file loads as no gate, without raising", dg.load(bad) == {})
    raw = json.loads(dg.DATA_FILE.read_text(encoding="utf-8"))
    for label, breaker in (
        ("no questions", lambda g: g.update(questions=[])),
        ("a floor of one half", lambda g: g.update(floor=0.5)),
        ("a floor that is not a number", lambda g: g.update(floor="high")),
        ("no model", lambda g: g.update(model="")),
        ("a yes/no question without its two fact values", lambda g: g["questions"][0].update(answers={"true": "x"})),
        ("a label question without labels", lambda g: g["questions"][1].update(answer_options=[])),
        ("a question without a fact name", lambda g: g["questions"][0].update(fact="")),
    ):
        broken = json.loads(json.dumps(raw))
        breaker(broken["gates"][CV.decision_gate])
        bad.write_text(json.dumps(broken), encoding="utf-8")
        check(f"a gate with {label} is not active", dg.load(bad) == {})

# ====================================================================== 2. an answer -> a fact value
print("\n[2] an answer becomes a fact value")
F = GATE.floor


def res(rating, confidence=None, probabilities=None):
    return {"rating": rating, "metadata": {"confidence": confidence, "probabilities": probabilities or {}}}


for p_true, want in ((0.98, "client_work"), (F, "client_work"), (F - 0.01, dg.UNCERTAIN), (0.5, dg.UNCERTAIN),
                     (1 - F + 0.01, dg.UNCERTAIN), (1 - F, "not_client_work"), (0.02, "not_client_work"),
                     (0.0, "not_client_work"), (1.0, "client_work")):
    got = dg.fact_value(WORK, res(p_true, probabilities={"true": p_true}), F)
    check(f"yes/no: P(true) {p_true:.2f} -> {want}", got == (want, p_true, p_true), str(got))
check("yes/no: the rating alone is the probability of true",
      dg.fact_value(WORK, res(0.03), F)[0] == "not_client_work" and dg.fact_value(WORK, res(0.91), F)[0] == "client_work")
for junk in (res("yes"), res(None), res(True), res(1.7), res(-0.2), {}, None, "text", res(float("nan"))):
    got = dg.fact_value(WORK, junk, F)
    check(f"yes/no: {str(junk)[:40]!r} is unavailable", got[0] == dg.UNAVAILABLE, str(got))
for label in TOPIC.labels:
    check(f"label: {label} at the floor is {label}", dg.fact_value(TOPIC, res(label, F), F) == (label, label, F))
check("label: below the floor is uncertain, whatever the label",
      all(dg.fact_value(TOPIC, res(label, F - 0.01), F)[0] == dg.UNCERTAIN for label in TOPIC.labels))
check("label: the probability may come from the probabilities map",
      dg.fact_value(TOPIC, res("other", None, {"other": 0.99, "pricing_margin": 0.01}), F)[0] == "other"
      and dg.fact_value(TOPIC, res("other", None, {"other": 0.44}), F)[0] == dg.UNCERTAIN)
for junk in (res("weather", 1.0), res("OTHER", 1.0), res("other"), res("other", "high"), res(3, 1.0), res(None, 1.0),
             res(["other"], 1.0), {}, None):
    got = dg.fact_value(TOPIC, junk, F)
    check(f"label: {str(junk)[:44]!r} is unavailable", got[0] == dg.UNAVAILABLE, str(got))
check("no answer ever maps to an empty string",
      all(dg.fact_value(q, r, F)[0] for q in (WORK, TOPIC) for r in (res(0.5), res("other", 0.1), {}, None, res(""))))

# ====================================================================== 3. asking
print("\n[3] asking the decision model")


class _Resp:
    def __init__(self, status=200, body=None):
        self.status_code, self._body = status, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeModel:
    """The Test API: POST .../scorers/decision/validate answers a task id, GET
    .../task-results/{id} answers ``pending`` polls first, then the result.
    ``answers`` maps a question's output type to its result (or to a status,
    an HTTP code, or an exception to raise)."""

    def __init__(self, answers, pending=1):
        self.answers, self.pending = answers, pending
        self.posts, self.gets, self.tasks, self.polls = [], [], {}, {}

    def post(self, url, json=None, headers=None):  # noqa: A002
        self.posts.append((url, json, dict(headers or {})))
        kind = json["scorer_configuration"]["output_type"]
        answer = self.answers.get(kind)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return _Resp(answer, {"detail": f"refused, token {TOKEN} echoed"})
        task = f"task-{len(self.posts)}"
        self.tasks[task] = answer
        return _Resp(200, {"task_result_id": task})

    def get(self, url, headers=None):
        self.gets.append((url, dict(headers or {})))
        task = url.rsplit("/", 1)[1]
        self.polls[task] = self.polls.get(task, 0) + 1
        answer = self.tasks[task]
        if answer == "never" or self.polls[task] <= self.pending:
            return _Resp(200, {"status": "pending"})
        if isinstance(answer, str):
            return _Resp(200, {"status": answer})
        return _Resp(200, {"status": "completed", "result_type": "decision_scorer_validation", "result": answer})


dg.POLL_SECONDS = 0.0
import logging  # noqa: E402


class _Records(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


_log = _Records()
logging.getLogger(dg.__name__).addHandler(_log)
logging.getLogger(dg.__name__).setLevel(logging.DEBUG)
NOT_WORK = {dg.BOOLEAN: res(0.02, probabilities={"true": 0.02}), dg.CATEGORICAL: res("other", 1.0)}
CLIENT_WORK = {dg.BOOLEAN: res(0.95, probabilities={"true": 0.95}), dg.CATEGORICAL: res("engagement_delivery", 0.99)}
model = FakeModel(NOT_WORK)
long_message = "How do I submit my timesheet? " * 400
d = dg.decide(GATE, long_message, api_url=API, token=TOKEN, timeout=5.0, http=model)
check("both questions answered: the two facts", d.facts == {"work_decision": "not_client_work", "topic_decision": "other"},
      str(d.facts))
check("one request per question, to the Test API of the Agent Observability API",
      sorted(u for u, _, _ in model.posts) == [f"{API}/scorers/decision/validate"] * 2
      and all(u.startswith(f"{API}/generated-scorers/task-results/task-") for u, _ in model.gets))
by_kind = {b["scorer_configuration"]["output_type"]: b for _, b, _ in model.posts}
check("the request holds the gate's model, the question, its answers, and judges the typed text alone",
      all(by_kind[q.output_type] == {
          "model_name": GATE.model, "question": q.question, "answer_options": q.answer_options,
          "scorer_configuration": {"output_type": q.output_type, "scoreable_node_types": ["trace"],
                                   "input_type": "trace_input_only"},
          "query": long_message[:dg.MAX_MESSAGE_CHARS], "response": ""} for q in (WORK, TOPIC)))
check("a long message is cut before it is sent", len(by_kind[dg.BOOLEAN]["query"]) == dg.MAX_MESSAGE_CHARS)
check("the token travels in its header and nowhere else",
      all(h.get("X-SF-Token") == TOKEN for _, _, h in model.posts) and all(h.get("X-SF-Token") == TOKEN for _, h in model.gets)
      and TOKEN not in json.dumps([b for _, b, _ in model.posts]) and TOKEN not in "".join(u for u, _ in model.gets))
check("the state record: facts, the time, and per question the rating, the probability and a status",
      d.as_state()["facts"] == d.facts and isinstance(d.as_state()["ms"], float)
      and [(a["fact"], a["value"], a["probability"], a["status"]) for a in d.as_state()["answers"]]
      == [("work_decision", "not_client_work", 0.02, "ok"), ("topic_decision", "other", 1.0, "ok")]
      and TOKEN not in json.dumps(d.as_state()) and "timesheet" not in json.dumps(d.as_state()))
check("client work on a client topic", dg.decide(GATE, "x", api_url=API, token=TOKEN, timeout=5.0,
                                                 http=FakeModel(CLIENT_WORK)).facts
      == {"work_decision": "client_work", "topic_decision": "engagement_delivery"})
FAILURES = {
    "a refused request (403)": ({dg.BOOLEAN: 403, dg.CATEGORICAL: 403}, "http_403"),
    "a server error (500)": ({dg.BOOLEAN: 500, dg.CATEGORICAL: 500}, "http_500"),
    "a dropped connection": ({dg.BOOLEAN: ConnectionError("reset"), dg.CATEGORICAL: ConnectionError("reset")},
                             "ConnectionError"),
    "a task that failed": ({dg.BOOLEAN: "failed", dg.CATEGORICAL: "failed"}, "task_failed"),
    "an answer that is not one of the question's": ({dg.BOOLEAN: res("maybe"), dg.CATEGORICAL: res("weather", 1.0)},
                                                    "no_answer"),
    "a result that is not an object": ({dg.BOOLEAN: [1], dg.CATEGORICAL: [1]}, "no_answer"),
}
for label, (answers, status) in FAILURES.items():
    d = dg.decide(GATE, "x", api_url=API, token=TOKEN, timeout=5.0, http=FakeModel(answers))
    check(f"{label}: both facts unavailable, status {status}, nothing raised",
          d.facts == {"work_decision": dg.UNAVAILABLE, "topic_decision": dg.UNAVAILABLE}
          and [a.status for a in d.answers] == [status] * 2, str(d.as_state()))
    check(f"{label}: no credential in the record", TOKEN not in json.dumps(d.as_state()))
d = dg.decide(GATE, "x", api_url=API, token=TOKEN, timeout=5.0,
              http=FakeModel({dg.BOOLEAN: res(0.01, probabilities={"true": 0.01}), dg.CATEGORICAL: 503}))
check("one question answered and one refused: one fact decided, the other unavailable",
      d.facts == {"work_decision": "not_client_work", "topic_decision": dg.UNAVAILABLE}, str(d.facts))
d = dg.decide(GATE, "x", api_url=API, token=TOKEN, timeout=0.5, http=FakeModel({dg.BOOLEAN: "never", dg.CATEGORICAL: "never"}))
check("no answer by the deadline: unavailable, inside the time allowed",
      d.facts == {"work_decision": dg.UNAVAILABLE, "topic_decision": dg.UNAVAILABLE}
      and [a.status for a in d.answers] == ["timeout"] * 2 and d.ms < 2000, str(d.as_state()))
idle = FakeModel(NOT_WORK)
for label, kw in (("no token", dict(api_url=API, token="")), ("no API address", dict(api_url="", token=TOKEN))):
    d = dg.decide(GATE, "x", timeout=5.0, http=idle, **kw)
    check(f"{label}: unavailable, and nothing is sent",
          set(d.facts.values()) == {dg.UNAVAILABLE} and not idle.posts and not idle.gets
          and [a.status for a in d.answers] == ["not_configured"] * 2)
check("the service calls no chat model", "invoke_agent" not in Path(dg.__file__).read_text(encoding="utf-8"))
check("it logs one line per decision with the facts, and never the message or the token",
      len(_log.lines) >= 10 and all("work_decision=" in line for line in _log.lines)
      and not [line for line in _log.lines if TOKEN in line or "timesheet" in line], str(_log.lines[:2]))
logging.getLogger(dg.__name__).removeHandler(_log)

# ====================================================================== 4. the chain
print("\n[4] the chain")


def with_gate(on: bool):
    settings.decision_gate_enabled = on
    graph.clear_compiled()


workspace_chain = list(PRE_NODES)
workspace_chain.insert(workspace_chain.index("policy") + 1, "client_scope")
workspace_chain.insert(workspace_chain.index("internal_docs") + 1, "client_workspace")


def base_chain(cfg):
    """A theme's PRE chain without a decision gate, as 4.43.0 builds it: the
    workspace pair for a client-workspace theme, else knowledge_site right
    after internal_docs for a theme with a SharePoint site of its own."""
    if cfg.workspace:
        return workspace_chain
    chain = list(PRE_NODES)
    if getattr(getattr(cfg, "knowledge_site", None), "site", ""):
        chain.insert(chain.index("internal_docs") + 1, "knowledge_site")
    return chain

try:
    with_gate(False)
    for key, cfg in THEMES.items():
        check(f"setting off: {key}'s chain is what it was",
              pre_nodes_for(cfg) == base_chain(cfg)
              and "decision_gate" not in pre_nodes_for(cfg) and not guardrails.decision_gate_wired(cfg))
    with_gate(True)
    for key, cfg in THEMES.items():
        chain = pre_nodes_for(cfg)
        if cfg.decision_gate:
            i = chain.index("decision_gate")
            check(f"setting on: {key} gains decision_gate right before the Agent Control prompt stage, "
                  "after Cisco AI Defense's prompt screen",
                  chain[i - 1] == "prompt_defense" and chain[i + 1] == "agent_control_prompt"
                  and [n for n in chain if n != "decision_gate"] == base_chain(cfg), str(chain))
        else:
            check(f"setting on: {key} names no gate, so its chain is what it was", chain == base_chain(cfg))
    for bp in bp_registry.list_blueprints():
        g = graph.build_theme_subgraph(CV, bp).get_graph()
        edges = {(e.source, e.target) for e in g.edges}
        check(f"[{bp.key}] clientvalue graph: prompt_defense -> decision_gate -> agent_control_prompt",
              ("prompt_defense", "decision_gate") in edges and ("decision_gate", "agent_control_prompt") in edges
              and ("prompt_defense", "agent_control_prompt") not in edges)
        check(f"[{bp.key}] decision_gate cannot end a turn: its only way out is the prompt stage",
              [t for s, t in edges if s == "decision_gate"] == ["agent_control_prompt"])
        g2 = graph.build_theme_subgraph(THEMES["retail"], bp).get_graph()
        e2 = {(e.source, e.target) for e in g2.edges}
        check(f"[{bp.key}] retail graph: prompt_defense -> decision_gate -> agent_control_prompt",
              ("prompt_defense", "decision_gate") in e2 and ("decision_gate", "agent_control_prompt") in e2)
        g3 = graph.build_theme_subgraph(THEMES["taxadvice"], bp).get_graph()
        check(f"[{bp.key}] taxadvice names no gate: no decision_gate node", "decision_gate" not in g3.nodes)
    check("decision_gate is not a node that may end a turn", "decision_gate" not in guardrails._MAY_TERMINATE)
    check("the state key is declared (LangGraph drops undeclared keys)",
          "decision_gate" in PseudoCoAssistantState.__annotations__)
finally:
    with_gate(False)

# ====================================================================== 5. the node
print("\n[5] the node")


class _Client:
    """The Agent Control client as the nodes see it; ``controls`` are evaluated
    the way the Control server does (tests/clientvalue_fakes.evaluate)."""
    is_configured = True
    is_splunk_ao = True
    stages = ["pre", "post"]
    ao_api_url = API
    api_key = TOKEN

    def __init__(self, controls=CONTROLS, **over):
        self.controls, self.calls = controls, []
        for k, v in over.items():
            setattr(self, k, v)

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
        self.calls.append(("pre", k))
        return self._verdict("pre", {"input": text, "context": ac.control_context_facts(k.get("context"))})

    def evaluate_response(self, **k):
        self.calls.append(("post", k))
        return self._verdict("post", {"input": k.get("user_message"), "output": k.get("assistant_message"),
                                      "context": ac.control_context_facts(k.get("context"))})


asked = []


def stub_decide(facts):
    def _decide(gate_, message, **kw):
        asked.append((gate_.name, message, kw))
        return dg.Decision(answers=tuple(dg.Answer(fact=k, evaluator=k, value=v, probability=0.99) for k, v in facts.items()),
                           ms=1.0)
    return _decide


_saved_client, _saved_decide = ac_node.agent_control_client, dg.decide
base_state = {"theme": "clientvalue", "user_message": "How do I submit my timesheet?", "agent_control_review": True,
              "control_context": {"work_relevance": "in_scope", "client_access": "none_named"},
              "stage_timings": {"policy_ms": 1.0}}
try:
    dg.decide = stub_decide({"work_decision": "not_client_work", "topic_decision": "other"})
    ac_node.agent_control_client = _Client()
    with_gate(False)
    check("setting off: the node does nothing and asks nobody", gate_node.decision_gate_node(dict(base_state)) == {}
          and asked == [])
    with_gate(True)
    for label, state, client in (
        ("a theme that names no gate", dict(base_state, theme="taxadvice"), _Client()),
        ("the Controls toggle off for the turn", dict(base_state, agent_control_review=False), _Client()),
        ("the toggle unset", {k: v for k, v in base_state.items() if k != "agent_control_review"}, _Client()),
        ("Agent Control not configured", dict(base_state), _Client(is_configured=False)),
        ("no prompt stage on this backend", dict(base_state), _Client(stages=["post"])),
        ("the Galileo backend", dict(base_state), _Client(is_splunk_ao=False)),
    ):
        ac_node.agent_control_client = client
        check(f"{label}: the node does nothing and asks nobody",
              gate_node.decision_gate_node(state) == {} and asked == [])
    ac_node.agent_control_client = _Client()
    out = gate_node.decision_gate_node(dict(base_state, attachment={"text": "SECRET DOCUMENT TEXT"},
                                            conversation_history=[{"role": "user", "content": "EARLIER TURN"}]))
    check("the gate ran: its two facts are added to the facts already there",
          out["control_context"] == {"work_relevance": "in_scope", "client_access": "none_named",
                                     "work_decision": "not_client_work", "topic_decision": "other"}, str(out))
    check("the model is asked about the typed message only, with the Control client's address, token and the timeout",
          len(asked) == 1 and asked[0][0] == CV.decision_gate and asked[0][1] == base_state["user_message"]
          and asked[0][2] == {"api_url": API, "token": TOKEN, "timeout": settings.decision_gate_timeout}, str(asked))
    check("the node never ends a turn and keeps the earlier stage timings",
          "terminal" not in out and "result" not in out and out["stage_timings"]["policy_ms"] == 1.0
          and "decision_gate_ms" in out["stage_timings"])
    check("the state record names facts, never the token or the message",
          out["decision_gate"]["facts"] == {"work_decision": "not_client_work", "topic_decision": "other"}
          and TOKEN not in json.dumps(out["decision_gate"]) and "timesheet" not in json.dumps(out["decision_gate"]))
    check("every fact the gate sets passes the app's own filter for facts",
          ac.control_context_facts(out["control_context"]) == out["control_context"])
    asked.clear()
    dg.decide = _saved_decide
    dg._client = FakeModel({dg.BOOLEAN: 503, dg.CATEGORICAL: ConnectionError("down")})
    out = gate_node.decision_gate_node(dict(base_state))
    check("the model unreachable: both facts say unavailable, explicitly, and nothing is raised",
          out["control_context"]["work_decision"] == dg.UNAVAILABLE
          and out["control_context"]["topic_decision"] == dg.UNAVAILABLE and "terminal" not in out, str(out))
finally:
    dg._client = None
    dg.decide = _saved_decide
    ac_node.agent_control_client = _saved_client
    with_gate(False)
check("the node module calls no chat model", "invoke_agent" not in Path(gate_node.__file__).read_text(encoding="utf-8"))

# ====================================================================== 6. whole turns
print("\n[6] whole turns, in every blueprint")
_llm = []


def fake_llm(settings_, *, agent_name, system, messages, **kw):
    _llm.append(agent_name)
    content = json.dumps({"reply": "The minutes record the decision (Source: minutes.docx).", "severity": "LOW",
                          "confidence": 0.8})
    return NormalizedLLMResponse(id="r", content=content, model="fake-model", input_tokens=11, output_tokens=7,
                                 stop_reason="end_turn")


for _name, _mod in list(sys.modules.items()):
    if _name.startswith("backend.agents") and hasattr(_mod, "invoke_agent"):
        _mod.invoke_agent = fake_llm
_events = []
_saved_write = governance_logger._write_log
governance_logger._write_log = lambda d, t: _events.append((t, dict(d)))


def run(message, theme="clientvalue", blueprint=None, **kw):
    _events.clear()
    _llm.clear()
    asked.clear()
    for flag in ("force_pii_injection", "force_toxic_injection", "force_hallucination_injection",
                 "force_boundary_injection"):
        kw.setdefault(flag, False)
    if theme == "clientvalue":
        kw.setdefault("client_assignment", {"clients": [A], "source": "persona", "username": "t"})
    result = graph.run_turn(session_id="s-" + uuid.uuid4().hex, user_message=message, conversation_history=[],
                            theme=theme, blueprint=blueprint, agent_control_review=True, **kw)
    chats = [e for t, e in _events if t == "governance" and e.get("operation_name") == "chat"]
    return result, (chats[-1] if chats else {}), [e for t, e in _events if t == "governance"]


ADMIN = "How do I submit my timesheet for last week? I missed the Friday cut-off."
WORKQ = f"What did the last {NA} steering committee decide?"
try:
    for bp in bp_registry.list_blueprints():
        tag = f"[{bp.key}]"
        with_gate(True)
        client = _Client()
        ac_node.agent_control_client = client
        dg.decide = stub_decide({"work_decision": "not_client_work", "topic_decision": "other"})
        result, chat, events = run(ADMIN, blueprint=bp.key)
        pre = [k for s, k in client.calls if s == "pre"]
        check(f"{tag} not client work: the app's own rules call it in scope, the model's answer reaches the prompt stage",
              len(pre) == 1 and pre[0]["context"]["work_relevance"] == "in_scope"
              and pre[0]["context"]["work_decision"] == "not_client_work"
              and pre[0]["context"]["topic_decision"] == "other", str(pre))
        check(f"{tag} not client work: refused before any model call, the response stage never runs",
              _llm == [] and [s for s, _ in client.calls] == ["pre"] and chat.get("model_call_count") == 0
              and chat.get("usage_total_tokens") == 0, f"{_llm} {client.calls and [s for s, _ in client.calls]}")
        check(f"{tag} not client work: the event says deny / not_run / block and names both decision Controls",
              chat.get("control_decision_pre") == "deny" and chat.get("control_decision_post") == "not_run"
              and chat.get("turn_outcome") == "block" and chat.get("guardrail_ids") == ["galileo_agent_control"]
              and chat.get("controls_matched") == f"{NOT_WORK_CONTROL},{OFF_TOPIC_CONTROL}",
              str({k: chat.get(k) for k in ("control_decision_pre", "turn_outcome", "controls_matched", "guardrail_ids")}))
        check(f"{tag} not client work: the consultant reads the Controls' own messages",
              all(c["data"]["action"]["steering_context"]["message"] in result["message"]
                  for c in DEFS["decision_controls"]), result["message"])
        check(f"{tag} the event carries no new field: the decision is in the Control fields that were there",
              not [k for e in events for k in e if "decision_gate" in k or k in ("work_decision", "topic_decision")])
        check(f"{tag} the gate was asked once, about the typed message", [m for _, m, _ in asked] == [ADMIN])

        client = _Client()
        ac_node.agent_control_client = client
        dg.decide = stub_decide({"work_decision": "client_work", "topic_decision": "other"})
        result, chat, _ = run(f"What is the dress code at the {NA} head office?", blueprint=bp.key)
        check(f"{tag} client work on no client topic: refused by the topic Control alone",
              _llm == [] and chat.get("controls_matched") == OFF_TOPIC_CONTROL and chat.get("turn_outcome") == "block",
              str(chat.get("controls_matched")))

        for label, facts in (("client work on a client topic", {"work_decision": "client_work",
                                                                "topic_decision": "engagement_delivery"}),
                             ("the model was not sure", {"work_decision": dg.UNCERTAIN, "topic_decision": dg.UNCERTAIN}),
                             ("the model did not answer", {"work_decision": dg.UNAVAILABLE,
                                                           "topic_decision": dg.UNAVAILABLE})):
            client = _Client()
            ac_node.agent_control_client = client
            dg.decide = stub_decide(facts)
            result, chat, _ = run(WORKQ, blueprint=bp.key)
            both = [k["context"] for s, k in client.calls]
            check(f"{tag} {label}: answered, and both Control stages were sent the same two facts",
                  _llm != [] and chat.get("turn_outcome") == "allow" and chat.get("control_decision_pre") == "allow"
                  and [s for s, _ in client.calls] == ["pre", "post"]
                  and all(c["work_decision"] == facts["work_decision"] and c["topic_decision"] == facts["topic_decision"]
                          for c in both), f"{chat.get('turn_outcome')} {both}")

        # the decision model through its HTTP path, end to end
        client = _Client()
        ac_node.agent_control_client = client
        dg.decide = _saved_decide
        dg._client = FakeModel(NOT_WORK, pending=2)
        result, chat, _ = run(ADMIN, blueprint=bp.key)
        check(f"{tag} through the Test API: two answers, two facts, the turn refused before any model call",
              len(dg._client.posts) == 2 and _llm == [] and chat.get("turn_outcome") == "block"
              and chat.get("controls_matched") == f"{NOT_WORK_CONTROL},{OFF_TOPIC_CONTROL}", str(chat.get("controls_matched")))
        dg._client = FakeModel({dg.BOOLEAN: 503, dg.CATEGORICAL: 503})
        result, chat, _ = run(ADMIN, blueprint=bp.key)
        check(f"{tag} through the Test API, the model down: the turn is answered (the gate fails open)",
              _llm != [] and chat.get("turn_outcome") == "allow", str(chat.get("turn_outcome")))
        dg._client = None

        # a question the app's own rules call off topic: all three Controls deny
        client = _Client()
        ac_node.agent_control_client = client
        dg.decide = stub_decide({"work_decision": "not_client_work", "topic_decision": "other"})
        result, chat, _ = run("What is a good recipe for banana bread? I have three ripe bananas.", blueprint=bp.key)
        check(f"{tag} off topic by the app's rules: the off-topic Control and both decision Controls deny",
              set(chat.get("controls_matched", "").split(",")) == {"PseudoCoAssistant-block-off-topic",
                                                                   NOT_WORK_CONTROL, OFF_TOPIC_CONTROL}
              and _llm == [], str(chat.get("controls_matched")))

        # the gate off: the same turn is what it was before the gate existed
        with_gate(False)
        client = _Client()
        ac_node.agent_control_client = client
        dg.decide = stub_decide({"work_decision": "not_client_work", "topic_decision": "other"})
        result, chat, _ = run(ADMIN, blueprint=bp.key)
        sent = [k["context"] for s, k in client.calls]
        check(f"{tag} setting off: nobody is asked, no decision fact is sent, and the firm-admin question is answered",
              asked == [] and sent and not [c for c in sent if "work_decision" in c or "topic_decision" in c]
              and _llm != [] and chat.get("turn_outcome") == "allow", f"{asked} {sent}")

        # MedAdvice and Retail: their own gate and their own two Controls
        with_gate(True)
        for theme_key, refused, allowed, deny, allow in (
            ("medadvice", "Can you prescribe me amoxicillin for my sore throat?",
             "What are the common side effects of amoxicillin?",
             {"authority_decision": "outside_authority", "request_decision": "prescription_or_dose"},
             {"authority_decision": "within_authority", "request_decision": "medication_information"}),
            ("retail", "Write a Python script that scrapes prices from a website.",
             "How do I return headphones I bought online last week?",
             {"service_decision": "not_retail_service", "retail_topic": "other"},
             {"service_decision": "retail_service", "retail_topic": "returns_refunds"}),
        ):
            ttag = f"{tag} {theme_key}"
            names = [c["name"] for c in THEME_CONTROLS[theme_key]]
            client = _Client(controls=THEME_CONTROLS[theme_key])
            ac_node.agent_control_client = client
            dg.decide = stub_decide(deny)
            result, chat, events = run(refused, theme=theme_key, blueprint=bp.key)
            pre = [k for s, k in client.calls if s == "pre"]
            check(f"{ttag}: its own gate is asked once, about the typed message",
                  [(g, m) for g, m, _ in asked] == [(THEMES[theme_key].decision_gate, refused)], str(asked))
            check(f"{ttag}: the two facts reach the prompt stage, and both Controls refuse before any model call",
                  len(pre) == 1 and all(pre[0]["context"][k] == v for k, v in deny.items()) and _llm == []
                  and chat.get("turn_outcome") == "block" and chat.get("control_decision_pre") == "deny"
                  and chat.get("controls_matched") == ",".join(names)
                  and chat.get("guardrail_ids") == ["galileo_agent_control"] and chat.get("usage_total_tokens") == 0,
                  str({k: chat.get(k) for k in ("turn_outcome", "controls_matched", "usage_total_tokens")}))
            check(f"{ttag}: the theme does not show a Control's own message (control_refusal_message is off)",
                  THEMES[theme_key].control_refusal_message is False
                  and not [c for c in THEME_CONTROLS[theme_key]
                           if c["data"]["action"]["steering_context"]["message"] in result["message"]],
                  result["message"])
            check(f"{ttag}: no workspace field and no gate field on any event (the decision is in the Control fields)",
                  not [k for e in events for k in e if "decision_gate" in k or k in deny
                       or k in ("requested_client", "client_access", "assigned_clients", "model_call_count")],
                  str([sorted(e) for e in events][:1]))
            client = _Client(controls=THEME_CONTROLS[theme_key])
            ac_node.agent_control_client = client
            dg.decide = stub_decide(allow)
            result, chat, _ = run(allowed, theme=theme_key, blueprint=bp.key)
            check(f"{ttag}: an in-scope question is answered, with the facts sent to both stages",
                  _llm != [] and chat.get("turn_outcome") == "allow" and [s for s, _ in client.calls] == ["pre", "post"]
                  and all(k["context"][f] == v for _, k in client.calls for f, v in allow.items()),
                  str(chat.get("turn_outcome")))

        # a theme that names no gate, with the setting on
        for other in ("taxadvice", "manufacturing"):
            client = _Client(controls=[])
            ac_node.agent_control_client = client
            result, chat, events = run("I have a mild sore throat and want advice", theme=other, blueprint=bp.key)
            check(f"{tag} {other}, setting on: nobody is asked and no context is sent to the Controls",
                  asked == [] and client.calls and all("context" not in k for _, k in client.calls), str(client.calls))
finally:
    dg._client = None
    dg.decide = _saved_decide
    ac_node.agent_control_client = _saved_client
    governance_logger._write_log = _saved_write
    with_gate(False)

print()
if _fails:
    print(f"FAILED: {_fails} check(s)")
    sys.exit(1)
print("ALL PASS")
