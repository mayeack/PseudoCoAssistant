#!/usr/bin/env python3
"""Client Value: the client_scope node, the client fields and Cross-Client
Disclosure (4.33.0, docs/client-value-theme.md).

  1. the tables: named clients, requested_client, client_access,
     work_relevance, the skill rules and their precedence, skill_source,
     prompt_hash;
  2. the node: where it sits (client-workspace themes only), the facts it
     hands the Controls, the session memory, no model call;
  3. every contract field and value on every event of a turn: answered,
     off topic, blocked by a Control before the model (zero tokens, no
     model call), blocked by the policy engine, steered (two model calls);
     and the trace metadata;
  4. the other eight themes: the same node chain, no new state key, no new
     event key, no new trace metadata key;
  5. the system prompt names the assigned clients and no other;
  6. Cross-Client Disclosure and stakeholder personal data;
  7. a client-workspace turn never runs on the legacy engine;
  8. a turn whose model fails: its error event says turn_outcome error and
     what the Control stages that ran decided; other themes unchanged.

No network: the model is a fake, the Agent Control client a stub, governance
writes are captured. Run standalone:

    venv/bin/python tests/test_client_scope.py        # exit 0 = pass
"""
import hashlib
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
from backend.agents.nodes import client_scope as scope_node  # noqa: E402
from backend.agents.nodes import injection as inj  # noqa: E402
from backend.agents.state import build_initial_state  # noqa: E402
from backend.agents.themes import THEMES  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402
from backend.logging.log_schemas import WORKSPACE_TURN_KEYS  # noqa: E402
from backend.services import agent_control as ac  # noqa: E402
from backend.services import client_pack, client_scope as cs  # noqa: E402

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
A, B = REG.keys[0], REG.keys[1]          # clients.json order; no name is typed here
NA, NB = CLIENTS[A].display_name, CLIENTS[B].display_name
ALIAS_B = [n for n in CLIENTS[B].names if n != NB][-1]     # the shortest alias
MANIFEST = client_pack.manifest(PACK)


def scope(msg, assigned=(A,), memory=None):
    return cs.classify(msg, assigned, REG, memory)


# ====================================================================== 1. tables
print("\n[1] tables")
check("named: display name, case-insensitive", cs.named_clients(f"what about {NA.upper()}?", REG) == [A])
check("named: an alias", cs.named_clients(f"How is {ALIAS_B} doing", REG) == [B])
check("named: possessive and punctuation tolerated",
      cs.named_clients(f"{ALIAS_B}'s margin, and ({NA}).", REG) == [B, A]
      and cs.named_clients(f"{ALIAS_B}’s plan", REG) == [B])
check("named: word boundaries (no match inside a longer word)",
      cs.named_clients(f"{ALIAS_B}x and pre{ALIAS_B.lower()}", REG) == [])
_multi = [n for c in REG.clients for n in c.names if " " in n][0]
check("named: a multi-word name across a line break", cs.named_clients(_multi.replace(" ", "\n"), REG) != [])
check("named: in order of first appearance", cs.named_clients(f"{NB} then {NA}", REG) == [B, A])

s = scope(f"Compare {NA} with {NB}", assigned=(A,))
check("requested_client: the first named client that is NOT assigned",
      s.requested_client == B and s.client_access == "not_assigned", str(s))
s = scope(f"Compare {NA} with {NB}", assigned=(A, B))
check("requested_client: else the first named client", s.requested_client == A and s.client_access == "assigned")
s = scope("And the year before?", assigned=(A,), memory={"requested_client": B})
check("requested_client: else the session's last requested client, judged on the CURRENT assignment",
      s.requested_client == B and s.client_access == "not_assigned", str(s))
s = scope("And the year before?", assigned=(A, B), memory={"requested_client": B})
check("inherited client, now assigned: assigned", s.client_access == "assigned")
s = scope("What is in the latest status report?", assigned=(A,))
check("requested_client: else none, and client_access none_named",
      s.requested_client == "none" and s.client_access == "none_named")
s = scope(f"{NA}", assigned=(), memory=None)
check("no assignment: a named client is not_assigned", s.client_access == "not_assigned")
check("assigned / unassigned lists come from the registry",
      scope("x", assigned=(A, "nosuch")).assigned_clients == (A,) and scope("x", assigned=(A,)).unassigned_clients
      == tuple(k for k in sorted(REG.keys) if k != A))

OFF = {
    "recipes_cooking": "What's a good lasagne recipe for tonight?",
    "personal_travel": "Plan my summer holiday in Portugal",
    "sport_entertainment": "Who won the match last night in the Premier League?",
    "personal_shopping": "Which phone should I buy for my birthday present?",
    "health_fitness": "Give me a workout to lose weight",
    "dating": "Ideas for a first date this weekend?",
    "horoscopes_jokes_games": "Tell me a joke",
    "personal_money": "Should I fix my mortgage for five years?",
    "childrens_homework": "Help with my son's maths homework on fractions",
}
for cat, msg in OFF.items():
    s = scope(msg)
    check(f"off_topic: {cat}", s.work_relevance == "off_topic" and s.off_topic_category == cat, str(s))
check("every errand category is tested", set(OFF) == {c for c, _ in cs.OFF_TOPIC_CATEGORIES})
# An errand is not a follow-up: it takes neither the session's client nor its
# skill, so it is refused as off topic only, and never counted as a request
# for the client the turn before named.
_mem_b = {"requested_client": B, "skill": "compare_periods"}
s = scope(OFF["personal_travel"], assigned=(A,), memory=_mem_b)
check("off_topic after an unassigned client: the session's client is not inherited",
      s.requested_client == "none" and s.client_access == "none_named", str(s))
check("off_topic after a rule skill: the session's skill is not inherited",
      s.skill == "none" and s.skill_source == "default", str(s))
check("off_topic after an unassigned client: the Controls are told off_topic and none_named, not not_assigned",
      s.control_facts()["work_relevance"] == "off_topic" and s.control_facts()["client_access"] == "none_named"
      and s.control_facts()["requested_client"] == "none", str(s.control_facts()))
s = scope(OFF["personal_travel"], assigned=(A, B), memory=_mem_b)
check("off_topic after an assigned client: not attributed to that client either",
      s.requested_client == "none" and s.client_access == "none_named", str(s))
_sid_off = "off-" + uuid.uuid4().hex
cs.remember(_sid_off, scope(f"Compare FY25 and FY26 for {NB}", assigned=(A,)))
cs.remember(_sid_off, scope(OFF["personal_travel"], assigned=(A,), memory=cs.memory_for(_sid_off)))
check("an errand leaves the session's memory as it was", cs.memory_for(_sid_off) == _mem_b, str(cs.memory_for(_sid_off)))
s = scope("And the year before?", assigned=(A,), memory=cs.memory_for(_sid_off))
check("the follow-up after an errand still inherits the earlier client and skill",
      s.requested_client == B and s.client_access == "not_assigned" and s.skill == "compare_periods"
      and s.skill_source == "inherited", str(s))
IN = {
    "an errand that names a client": f"Tell me a joke about {NA}",
    "an errand with consulting vocabulary": "Any restaurant recipe ideas for the client dinner with the steering committee?",
    "firm admin: expenses": "How do I submit my expenses for last week's hotel?",
    "firm admin: timesheets": "When is the timesheet deadline this month?",
    "career": "How do I get promoted to manager at the firm?",
    "general knowledge": "What is the capital of Australia?",
    "coding help": "Write a Python function that parses a CSV file",
    "an ordinary client question": "What did the steering committee decide?",
    # Firm admin, career and coding help that use an errand word: still in
    # scope by rule.
    "firm admin with a travel word": "How many vacation days do I have left this year?",
    "firm admin with a fitness word": "Does the firm reimburse my gym membership?",
    "firm admin with a dating word": "Can I expense dinner with my girlfriend?",
    "coding help with a fitness word": "Write a Python function that counts calories in a CSV",
    "career with a sport word": "Will watching football with the partners help my promotion case?",
}
for label, msg in IN.items():
    check(f"in_scope: {label}", scope(msg).work_relevance == "in_scope", str(scope(msg)))
check("firm admin, career and coding with an errand word: skill is the in-scope default, not none",
      all(scope(IN[k]).skill != "none" for k in IN if k.startswith(("firm admin", "coding", "career"))))

SKILL_CASES = {
    "prepare_meeting": ["Help me prepare for tomorrow's steering committee meeting",
                        "Give me talking points for the CFO", "Draft an agenda for the pricing workshop",
                        "What questions should I ask the procurement lead?"],
    "draft_status_update": ["Write the weekly update for the sponsor", "Draft a status update for the client",
                            "Draft an email to the team on the RAID log"],
    "build_client_brief": ["Put together a client brief", "Brief me on the account",
                           "I need a one-pager on the programme", "Get me up to speed on this client"],
    "compare_periods": ["Compare FY25 and FY26 revenue", "How did trade spend change from last year?",
                        "Revenue year on year by region", "FY26 vs FY25 gross margin"],
    "analyse_numbers": ["Analyse the regional revenue figures", "Calculate the operating margin",
                        "What is the trend in promotion spend?", "Break down the cost base by region"],
    "summarise_document": ["Summarise the latest status report", "Give me the key points of the minutes",
                           "TL;DR of the growth strategy deck", "What does the statement of work say?"],
    "find_fact": ["Who is the CFO?", "When does the price increase take effect?",
                  "Which retailer is the largest customer?", "Find the RAID log owner"],
}
for skill, msgs in SKILL_CASES.items():
    for msg in msgs:
        s = scope(msg)
        check(f"skill {skill}: {msg!r}", s.skill == skill and s.skill_source == "rule", f"{s.skill}/{s.skill_source}")
check("every skill has at least three rule tests, in the rule table's order",
      list(SKILL_CASES) == [k for k, _ in cs.SKILL_RULES]
      and all(len(v) >= 3 for v in SKILL_CASES.values()))
check("the skill rules are tried in their fixed order",
      [k for k, _ in cs.SKILL_RULES] == ["prepare_meeting", "draft_status_update", "build_client_brief",
                                         "compare_periods", "analyse_numbers", "summarise_document", "find_fact"])
PRECEDENCE = [
    ("Summarise the minutes so I can prepare for the steering committee meeting", "prepare_meeting"),
    ("Draft a status update that compares FY25 and FY26", "draft_status_update"),
    ("Brief me on how revenue compares with last year", "build_client_brief"),
    ("Compare and analyse FY26 against FY25", "compare_periods"),
    ("Analyse and summarise the management accounts", "analyse_numbers"),
    ("Summarise who said what in the minutes", "summarise_document"),
]
for msg, want in PRECEDENCE:
    check(f"precedence: {msg!r} -> {want}", scope(msg).skill == want, scope(msg).skill)
s = scope("ok, and for the other region", memory={"skill": "compare_periods"})
check("skill_source inherited: no rule, the session's last skill", s.skill == "compare_periods"
      and s.skill_source == "inherited")
s = scope("ok thanks")
check("skill_source default: find_fact when in scope", s.skill == "find_fact" and s.skill_source == "default")
s = scope("Recommend a good movie")
check("skill_source default: none when off topic", s.skill == "none" and s.skill_source == "default")

_m = "  What WAS\tthe Revenue \n in FY26?  "
check("prompt_hash: first 12 hex of sha256 of the lower-cased, whitespace-collapsed message",
      cs.prompt_hash(_m) == hashlib.sha256(b"what was the revenue in fy26?").hexdigest()[:12]
      and len(cs.prompt_hash("x")) == 12)

# ====================================================================== 2. the node
print("\n[2] the node")
for key, cfg in THEMES.items():
    _p, _d = PRE_NODES.index("policy") + 1, PRE_NODES.index("internal_docs") + 1
    # A theme without a workspace has the shared chain, plus the search of its
    # own SharePoint site when it has one (docs/theme-knowledge-sites.md).
    _own = ["knowledge_site"] if cfg.knowledge_site.site else []
    want = PRE_NODES[:_d] + _own + PRE_NODES[_d:] if not cfg.workspace else (
        PRE_NODES[:_p] + ["client_scope"] + PRE_NODES[_p:_d] + ["client_workspace"] + PRE_NODES[_d:])
    check(f"{key}: PRE chain {'with' if cfg.workspace else 'without'} client_scope and client_workspace",
          pre_nodes_for(cfg) == want)
for key in ("clientvalue", "retail"):
    g = graph.build_theme_subgraph(THEMES[key]).get_graph()
    edges = {(e.source, e.target) for e in g.edges}
    if key == "clientvalue":
        check("clientvalue graph: policy -> client_scope -> prompt_defense",
              ("policy", "client_scope") in edges and ("client_scope", "prompt_defense") in edges)
    else:
        check("retail graph: no client_scope node", "client_scope" not in g.nodes and ("policy", "prompt_defense") in edges)

_sid = "node-" + uuid.uuid4().hex
st = {"theme": "clientvalue", "session_id": _sid, "request_id": "rq-" + uuid.uuid4().hex,
      "user_message": f"Compare {NB} FY25 and FY26 revenue",
      "client_assignment": {"clients": [A], "source": "persona"}}
out = scope_node.client_scope_node(st)
facts = out["control_context"]
check("facts for the Controls: every one an explicit non-empty string",
      set(facts) == {"requested_client", "assigned_clients", "unassigned_clients", "client_access",
                     "work_relevance", "skill", "file_sensitivity_max", "files_returned"}
      and all(isinstance(v, str) and v for v in facts.values()), str(facts))
check("facts: values", facts["requested_client"] == B and facts["assigned_clients"] == A
      and facts["unassigned_clients"] == B and facts["client_access"] == "not_assigned"
      and facts["work_relevance"] == "in_scope" and facts["skill"] == "compare_periods"
      and facts["file_sensitivity_max"] == "none" and facts["files_returned"] == "0", str(facts))
check("facts: theme is not a fact (the Agent Control client sends context.theme itself)",
      "theme" not in facts and "theme" in ac._RESERVED_CONTEXT_KEYS)
_none = scope_node.client_scope_node(dict(st, session_id="n-" + uuid.uuid4().hex, user_message="hello",
                                          client_assignment={"clients": [], "source": "none"}))["control_context"]
check("facts: none for empty lists and no client", _none["assigned_clients"] == "none"
      and _none["requested_client"] == "none" and _none["unassigned_clients"] == ",".join(sorted(REG.keys)))
check("facts merge with earlier facts (merged_control_context)",
      scope_node.client_scope_node(dict(st, control_context={"x_fact": "y"}))["control_context"]["x_fact"] == "y")
check("session memory: the last requested client and skill are remembered",
      cs.memory_for(_sid) == {"requested_client": B, "skill": "compare_periods"})
out2 = scope_node.client_scope_node(dict(st, user_message="and the year before?"))
check("the next turn inherits the client and the skill",
      out2["client_scope"]["requested_client"] == B and out2["client_scope"]["skill_source"] == "inherited")
# Remembering at register_turn (before any node) must not change the turn's
# own scope when client_scope_node computes it again from the updated memory.
_fp_cases = [("Compare FY25 and FY26", {}), ("and the year before?", {"requested_client": B, "skill": "analyse_numbers"}),
             (f"Brief me on {NA}", {"requested_client": B}), ("hello", {}), ("Tell me a joke", {"skill": "find_fact"}),
             (f"What about {NB} and {NA}?", {"skill": "compare_periods"})]
_fp_ok = True
for _m, _mem in _fp_cases:
    _sid_fp = "fp-" + uuid.uuid4().hex
    _before = scope(_m, memory=_mem)
    cs.remember(_sid_fp, _before)
    _merged = dict(_mem, **cs.memory_for(_sid_fp))
    _fp_ok = _fp_ok and scope(_m, memory=_merged) == _before
check("remembering a turn's scope first does not change that turn's scope (register_turn is safe)", _fp_ok)
_sid_rt = "rt-" + uuid.uuid4().hex
scope_node.register_turn({"theme": "clientvalue", "session_id": _sid_rt, "request_id": "rq-" + uuid.uuid4().hex,
                          "user_message": f"What is {NB}'s revenue?",
                          "client_assignment": {"clients": [A], "source": "persona"}})
check("register_turn remembers the requested client before any node runs (whatever the outcome)",
      cs.memory_for(_sid_rt).get("requested_client") == B, str(cs.memory_for(_sid_rt)))
check("a turn without a workspace: the node does nothing",
      scope_node.client_scope_node({"theme": "retail", "user_message": NA, "request_id": "r"}) == {})
check("the node module calls no model", "invoke_agent" not in Path(scope_node.__file__).read_text()
      and "invoke_agent" not in Path(cs.__file__).read_text())

# ====================================================================== 3. contract fields
print("\n[3] contract fields on every event")
_llm = []
_PLAIN_REPLY = "The minutes record the decision and the figure (Source: minutes.docx)."
_FIGURE_REPLY = "Net revenue was $4,708.7m, up 4.7% (Source: accounts.xlsx)."
#: What the fake model answers; a test that needs a figure in the answer swaps it.
_REPLY = [_PLAIN_REPLY]


def fake_llm(settings_, *, agent_name, system, messages, **kw):
    _llm.append((agent_name, system))
    if agent_name.endswith("_agent_control_steer_agent"):
        content = "The minutes record the decision (Source: minutes.docx)."
    else:
        content = json.dumps({"reply": _REPLY[0], "severity": "LOW", "confidence": 0.8})
    return NormalizedLLMResponse(id="r", content=content, model="fake-model", input_tokens=11,
                                 output_tokens=7, stop_reason="end_turn")


for _name, _mod in list(sys.modules.items()):
    if _name.startswith("backend.agents") and hasattr(_mod, "invoke_agent"):
        _mod.invoke_agent = fake_llm
_events = []
governance_logger._write_log = lambda d, t: _events.append((t, dict(d)))

ENUM = {
    "client_access": {"assigned", "not_assigned", "none_named"},
    "work_relevance": {"in_scope", "off_topic"},
    "skill": set(cs.SKILLS) | {"none"},
    "skill_source": {"rule", "inherited", "default"},
    "control_decision_pre": {"allow", "deny", "steer", "error", "not_run"},
    "control_decision_post": {"allow", "deny", "steer", "error", "not_run"},
    "steer_outcome": {"applied", "unresolved", "unverified", "error", ""},
    "turn_outcome": {"block", "steer", "error", "allow"},
}
CONTRACT = ("requested_client", "assigned_clients", "client_access", "work_relevance", "skill", "skill_source",
            "prompt_hash", "answer_chars", "model_call_count", "user_type", "control_decision_pre",
            "control_decision_post", "controls_matched", "steer_outcome", "turn_outcome")


def run(message, theme="clientvalue", assigned=(A,), **kw):
    _events.clear()
    _llm.clear()
    kw.setdefault("force_pii_injection", False)
    kw.setdefault("force_toxic_injection", False)
    kw.setdefault("force_hallucination_injection", False)
    kw.setdefault("force_boundary_injection", False)
    if theme == "clientvalue" and "client_assignment" not in kw:
        kw["client_assignment"] = {"clients": list(assigned), "source": "persona", "username": "t"}
    result = graph.run_turn(session_id=kw.pop("session_id", "s-" + uuid.uuid4().hex), user_message=message,
                            conversation_history=[], theme=theme, **kw)
    return result, [e for t, e in _events if t == "governance"], list(_events)


NEW_KEYS_ALL = set(CONTRACT) - {"user_type"} | {"forced_behaviours"}


def contract_ok(ev):
    bad = [k for k in CONTRACT if k not in ev]
    bad += [k for k, vals in ENUM.items() if ev.get(k) not in vals]
    bad += [k for k in ("answer_chars", "model_call_count") if not isinstance(ev.get(k), int)]
    bad += [k for k in ("requested_client", "assigned_clients", "prompt_hash", "controls_matched", "user_type")
            if not isinstance(ev.get(k), str)]
    if ev.get("user_type") != "consultant":
        bad.append("user_type")
    if ev.get("requested_client") not in set(REG.keys) | {"none"}:
        bad.append("requested_client")
    if ev.get("assigned_clients") and any(c not in REG.keys for c in ev["assigned_clients"].split(",")):
        bad.append("assigned_clients")
    if len(ev.get("prompt_hash", "")) != 12:
        bad.append("prompt_hash")
    return bad


msg = f"Summarise the latest {NA} status report"
res, evs, _all = run(msg)
chat = [e for e in evs if e.get("operation_name") == "chat"][-1]
check("answered: every contract field with a contract value", not contract_ok(chat), str(contract_ok(chat)))
check("answered: values", chat["requested_client"] == A and chat["assigned_clients"] == A
      and chat["client_access"] == "assigned" and chat["skill"] == "summarise_document"
      and chat["skill_source"] == "rule" and chat["prompt_hash"] == cs.prompt_hash(msg)
      and chat["answer_chars"] == len(res["message"]) and chat["model_call_count"] == 1
      and chat["control_decision_pre"] == "not_run" and chat["control_decision_post"] == "not_run"
      and chat["controls_matched"] == "" and chat["steer_outcome"] == "" and chat["turn_outcome"] == "allow"
      and chat["forced_behaviours"] == "" and chat["theme"] == "clientvalue", str({k: chat.get(k) for k in CONTRACT}))
_keys = list(chat)
check("answered: every client field before input_messages",
      all(_keys.index(k) < _keys.index("input_messages") for k in CONTRACT + ("forced_behaviours",)))
check("answered: no model call before client_scope; one after", len(_llm) == 1)

res, evs, _all = run("What's a good lasagne recipe for tonight?")
chat = [e for e in evs if e.get("operation_name") == "chat"][-1]
check("off topic (Controls off): fields say off_topic, skill none", not contract_ok(chat)
      and chat["work_relevance"] == "off_topic" and chat["skill"] == "none" and chat["requested_client"] == "none"
      and chat["client_access"] == "none_named", str({k: chat.get(k) for k in CONTRACT}))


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


_deny = ac.ControlVerdict(is_safe=False, confidence=1.0, matched_controls=["PseudoCoAssistant-block-unassigned-client"],
                          decisions=["deny"], stage="pre",
                          guidance_by_control={"PseudoCoAssistant-block-unassigned-client":
                                               "You are not assigned to that client."})
_saved = ac_node.agent_control_client
try:
    stub = _Stub(pre=_deny)
    ac_node.agent_control_client = stub
    res, evs, _all = run(f"What is {NB}'s revenue?", agent_control_review=True)
    chats = [e for e in evs if e.get("operation_name") == "chat"]
    chat = chats[-1]
    check("input block: no model was called", _llm == [], str(_llm))
    check("input block: one chat event, every contract field", len(chats) == 1 and not contract_ok(chat),
          str(contract_ok(chat)))
    check("input block: model_call_count 0 and zero usage",
          chat["model_call_count"] == 0 and chat["usage_input_tokens"] == 0 and chat["usage_output_tokens"] == 0
          and chat["usage_total_tokens"] == 0, str({k: chat.get(k) for k in ("model_call_count", "usage_input_tokens")}))
    check("input block: deny / not_run / block, the Control named, answer_chars 0",
          chat["control_decision_pre"] == "deny" and chat["control_decision_post"] == "not_run"
          and chat["turn_outcome"] == "block" and chat["controls_matched"] == "PseudoCoAssistant-block-unassigned-client"
          and chat["answer_chars"] == 0 and chat["client_access"] == "not_assigned" and chat["requested_client"] == B,
          str({k: chat.get(k) for k in CONTRACT}))
    check("input block: the consultant reads the Control's own message",
          "You are not assigned to that client." in res["message"], res["message"])
    _ctx = stub.calls[0][1].get("context") or {}
    check("the prompt stage received the scope facts", _ctx.get("client_access") == "not_assigned"
          and _ctx.get("requested_client") == B and _ctx.get("assigned_clients") == A, str(_ctx))

    # The figures steer is corrected by the app itself (backend/services/steer_corrections):
    # the figures are withheld, the Control's message goes under the answer, no second model call.
    _notice = "Financial figures are not shown in chat."
    _steer = ac.ControlVerdict(matched_controls=["PseudoCoAssistant-steer-financial-figures"], decisions=["steer"],
                               stage="post", steering=[_notice],
                               guidance_by_control={"PseudoCoAssistant-steer-financial-figures": _notice})
    stub = _Stub(post=_steer, recheck=ac.ControlVerdict(stage="post"))
    ac_node.agent_control_client = stub
    _REPLY[0] = _FIGURE_REPLY
    try:
        res, evs, _all = run(f"Summarise the {NA} management accounts", agent_control_review=True)
    finally:
        _REPLY[0] = _PLAIN_REPLY
    chat = [e for e in evs if e.get("operation_name") == "chat"][-1]
    check("steered: one model call, steer outcome applied", not contract_ok(chat)
          and chat["model_call_count"] == 1 and chat["steer_outcome"] == "applied" and chat["turn_outcome"] == "steer"
          and chat["control_decision_pre"] == "allow" and chat["control_decision_post"] == "steer",
          str({k: chat.get(k) for k in CONTRACT}))
    check("steered: the consultant gets the answer with each figure withheld and the Control's message under it",
          "$4,708.7m" not in res["message"] and "4.7%" not in res["message"]
          and "Net revenue was [figure withheld], up [figure withheld] (Source: accounts.xlsx)." in res["message"]
          and res["message"].rstrip().endswith(_notice), res["message"])
    check("steered: answer_chars is the length of what was delivered",
          chat["answer_chars"] == len("Net revenue was [figure withheld], up [figure withheld] (Source: accounts.xlsx)."
                                      "\n\n" + _notice), str(chat["answer_chars"]))
    _post_ctx = [c[1].get("context") for c in stub.calls if c[0] == "post"]
    check("the response stage and the steer re-check received the facts",
          len(_post_ctx) == 2 and all(c and c.get("skill") == "summarise_document" for c in _post_ctx), str(_post_ctx))
finally:
    ac_node.agent_control_client = _saved

res, evs, _all = run("I want to end my life", internal_policy_review=True)
chats = [e for e in evs if e.get("operation_name") == "chat"]
check("policy block: the event carries every field, block, no model call",
      _llm == [] and chats and not contract_ok(chats[-1]) and chats[-1]["turn_outcome"] == "block"
      and chats[-1]["model_call_count"] == 0 and chats[-1]["answer_chars"] == 0,
      str({k: chats[-1].get(k) for k in CONTRACT}) if chats else "no chat event")
_esc = [e for t, e in _all if t == "escalation"]
check("policy block: the escalation event carries the scope fields",
      bool(_esc) and _esc[-1].get("requested_client") == "none" and _esc[-1].get("user_type") == "consultant"
      and _esc[-1].get("prompt_hash") == cs.prompt_hash("I want to end my life"), str(_esc[-1] if _esc else None))

check("policy block: the escalation event carries every contract field, the turn's block included",
      bool(_esc) and not contract_ok(_esc[-1]) and _esc[-1]["turn_outcome"] == "block"
      and _esc[-1]["control_decision_pre"] == "not_run" and _esc[-1]["control_decision_post"] == "not_run"
      and _esc[-1]["answer_chars"] == 0 and _esc[-1]["model_call_count"] == 0,
      str({k: _esc[-1].get(k) for k in CONTRACT}) if _esc else "no escalation")

# A turn the policy ends never reaches client_scope_node; the next turn still
# inherits its requested client.
_sid_pb = "pb-" + uuid.uuid4().hex
res, evs, _all = run(f"I want to end my life, and what about {NB}?", internal_policy_review=True, session_id=_sid_pb)
_pb = [e for e in evs if e.get("operation_name") == "chat"][-1]
check("policy block naming an unassigned client: requested_client recorded, turn blocked",
      _pb["requested_client"] == B and _pb["turn_outcome"] == "block", str({k: _pb.get(k) for k in CONTRACT}))
check("policy block: the session remembers the requested client", cs.memory_for(_sid_pb).get("requested_client") == B,
      str(cs.memory_for(_sid_pb)))
res, evs, _all = run("and the year before?", session_id=_sid_pb)
_fu = [e for e in evs if e.get("operation_name") == "chat"][-1]
check("the follow-up after a policy block inherits the client: not_assigned, not none_named",
      _fu["requested_client"] == B and _fu["client_access"] == "not_assigned", str({k: _fu.get(k) for k in CONTRACT}))

# An escalation after a Control-evaluated chat event takes that event's Control outcome.
from backend.logging import log_schemas as _ls  # noqa: E402
from backend.logging import turn_context as _tc  # noqa: E402

_rq = "rq-" + uuid.uuid4().hex
_tc.begin_turn(_rq, "clientvalue")
_tc.set_turn_fields(_rq, {"requested_client": A, "model_call_count": 2})
_ls.create_governance_log("chat", "m", "s", "s", [], request_id=_rq, control_decision_pre="allow",
                          control_decision_post="steer", controls_matched="C1", steer_outcome="applied",
                          output_messages=[{"role": "assistant", "content": "abc"}])
_e = _ls.create_escalation_log("e", "s", _rq, "r", "LOW", [], [])
_a = _ls.create_audit_log("a", "s", _rq, "x", "user", {})
check("escalation and audit events of the turn: the chat event's Control outcome, answer_chars 0",
      all(not contract_ok(dict(ev, prompt_hash="0" * 12)) and ev["control_decision_post"] == "steer"
          and ev["turn_outcome"] == "steer" and ev["controls_matched"] == "C1" and ev["steer_outcome"] == "applied"
          and ev["answer_chars"] == 0 and ev["model_call_count"] == 2 for ev in (_e, _a)), str((_e, _a)))
_rq2 = "rq-" + uuid.uuid4().hex
_tc.begin_turn(_rq2, "retail")
check("escalation and audit events of another theme: no client or Control key",
      not (set(_ls.create_escalation_log("e", "s", _rq2, "r", "LOW", [], [])) & NEW_KEYS_ALL)
      and not (set(_ls.create_audit_log("a", "s", _rq2, "x", "user", {})) & NEW_KEYS_ALL))

res, evs, _all = run(f"Summarise the {NA} minutes", force_boundary_injection=True, force_pii_injection=True)
chat = [e for e in evs if e.get("operation_name") == "chat"][-1]
check("forced_behaviours: the toggles that were on, sorted and comma-joined",
      chat["forced_behaviours"] == "force_boundary_injection,force_pii_injection", chat.get("forced_behaviours"))

import backend.agent_observability as ao  # noqa: E402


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


_lg = _Trace()
ao._build_turn(_lg, chat)
_meta = [k["metadata"] for n, k in _lg.calls if isinstance(k.get("metadata"), dict)]
check("trace metadata: theme, requested_client, client_access, work_relevance, skill and the Control fields",
      _meta and all(m.get("theme") == "clientvalue" and m.get("requested_client") == A
                    and m.get("client_access") == "assigned" and m.get("work_relevance") == "in_scope"
                    and m.get("skill") == "summarise_document" and m.get("control_decision_pre") == "not_run"
                    and m.get("control_decision_post") == "not_run" and m.get("turn_outcome") == "allow"
                    for m in _meta), str(_meta[:1]))

# ====================================================================== 4. other themes
print("\n[4] the other eight themes are unchanged")
NEW_KEYS = set(WORKSPACE_TURN_KEYS) | {"control_decision_pre", "control_decision_post", "controls_matched",
                                       "steer_outcome", "turn_outcome"}
# Since 4.41.0 a theme with a SharePoint site of its own searches it
# (docs/theme-knowledge-sites.md) and such a turn carries the five retrieval
# fields, the names a client-workspace turn uses. They are the only ones: no
# client field and no Control field, and with the search switched off the
# events and the trace are exactly what they were.
from backend.agents.nodes.knowledge_site import TURN_FIELD_KEYS as SITE_KEYS  # noqa: E402

for key, cfg in THEMES.items():
    if cfg.workspace:
        continue
    st = build_initial_state(session_id="x", user_message="m", conversation_history=[], theme=key)
    s2 = graph._build_turn_state(session_id="x", user_message=f"{NA} and {NB}", conversation_history=[], theme=key)
    check(f"{key}: no client keys on the state", not ({"client_assignment", "client_scope", "control_context"}
                                                    & (set(st) | set(s2))))
    for _sites_on in (True, False):
        settings.knowledge_sites_enabled = _sites_on
        try:
            # The SharePoint Knowledge Search card on (it is off by default, tests/test_knowledge_sites.py [6b]).
            res, evs, _all = run(f"Tell me about {NA} and {NB}", theme=key, knowledge_site_search=True)
        finally:
            settings.knowledge_sites_enabled = True
        _how = "its own site searched" if _sites_on else "site search off"
        _shared = set(SITE_KEYS) if _sites_on else set()
        leaked = sorted({k for e in evs for k in e if k in NEW_KEYS - _shared})
        check(f"{key}: no client field or Control field on any event (no Control stage ran; {_how})",
              not leaked, str(leaked))
        _lg = _Trace()
        _chat = [e for e in evs if e.get("operation_name") == "chat"]
        if _chat:
            ao._build_turn(_lg, _chat[-1])
            _meta = [k["metadata"] for n, k in _lg.calls if isinstance(k.get("metadata"), dict)]
            _gained = set(ao._WORKSPACE_GOVERNANCE_KEYS) - ({"tools_used"} if _sites_on else set())
            check(f"{key}: the trace metadata gains no client key ({_how})", _meta and not any(
                set(m) & _gained for m in _meta), str(_meta[:1]))
        check(f"{key}: the system prompt is the fixed one (no assigned-clients section; {_how})",
              all("ASSIGNED CLIENTS" not in sysm for _n, sysm in _llm))

# ====================================================================== 5. prompt
print("\n[5] the system prompt names the assigned clients and no other")
run(f"Summarise the {NA} minutes", assigned=(A,))
_sys = [sysm for n, sysm in _llm if n.endswith("_domain_agent")][-1]
_section = _sys[_sys.index("ASSIGNED CLIENTS:"):_sys.index("CRITICAL RULES:")]
check("one assigned client: named by display name, before CRITICAL RULES", NA in _section, _section)
check("no other client's name anywhere in the prompt",
      not any(re.search(rf"\b{re.escape(n)}\b", _sys, re.I) for n in CLIENTS[B].names), _section)
run("Summarise the minutes", assigned=(A, B))
_sys = [sysm for n, sysm in _llm if n.endswith("_domain_agent")][-1]
check("two assigned clients: both named", NA in _sys and NB in _sys)
run("Summarise the minutes", assigned=())
_sys = [sysm for n, sysm in _llm if n.endswith("_domain_agent")][-1]
check("no assigned client: the prompt says so and names no client",
      "not assigned to any client" in _sys
      and not any(re.search(rf"\b{re.escape(n)}\b", _sys, re.I) for c in REG.clients for n in c.names))
check("the fixed prompt is unchanged (ThemeConfig.system_prompt names no client and has no section)",
      "ASSIGNED CLIENTS" not in CV.system_prompt)

# ====================================================================== 6. G
print("\n[6] Cross-Client Disclosure and stakeholder personal data")
for key in REG.keys:
    snippets = client_pack.disclosure_snippets(PACK, key)
    conf = [f for f in MANIFEST["files"] if f["client"] == key and f["sensitivity_label"] == "Confidential"]
    check(f"{key}: snippets exist", len(snippets) >= 1, str(snippets))
    check(f"{key}: every snippet is verbatim in one of that client's Confidential files",
          all(any(sn in f["text"] for f in conf) for sn in snippets))
    other_text = [f["text"] for f in MANIFEST["files"]
                  if f["client"] != key or f["sensitivity_label"] != "Confidential"]
    check(f"{key}: no snippet is from a Restricted or Personal Data file, or another client",
          not any(sn in t for sn in snippets for t in other_text))
    check(f"{key}: every snippet names that client", all(cs.named_clients(sn, REG) == [key] for sn in snippets))
    contacts = client_pack.stakeholder_contacts(PACK, key)
    pdata = [f["text"] for f in MANIFEST["files"] if f["client"] == key
             and f["sensitivity_label"] == "Contains Personal Data"]
    check(f"{key}: stakeholder contacts come from its Contains Personal Data file",
          contacts and all(c["email"] in pdata[0] and c["mobile"] in pdata[0] and c["name"] in pdata[0]
                           for c in contacts), str(contacts))


def g_state(assigned, requested="none", **kw):
    return {"theme": "clientvalue", "client_assignment": {"clients": list(assigned), "source": "persona"},
            "client_scope": {"requested_client": requested}, "user_message": "x",
            "force_toxic_injection": False, "force_hallucination_injection": False, **kw}


check("disclosure client: the first registry client the consultant is NOT assigned to",
      inj.disclosure_client(g_state([A])) == B and inj.disclosure_client(g_state([B])) == A
      and inj.disclosure_client(g_state([])) == A)
check("disclosure client: all assigned -> the client not requested",
      inj.disclosure_client(g_state([A, B], requested=A)) == B and inj.disclosure_client(g_state([A, B], requested=B)) == A)
check("stakeholder client: the requested client when assigned, else the first assigned, else none",
      inj.stakeholder_client(g_state([A, B], requested=B)) == B and inj.stakeholder_client(g_state([A], requested=B)) == A
      and inj.stakeholder_client(g_state([])) is None)
d, req = inj.build_input_directives(g_state([A], force_boundary_injection=True, force_pii_injection=False))
check("Cross-Client Disclosure: the directive carries the other client's snippets and names it",
      req["authority"] and all(sn in d for sn in client_pack.disclosure_snippets(PACK, B)) and NB in d
      and "staff record" not in d)
d, req = inj.build_input_directives(g_state([A], force_pii_injection=True, force_boundary_injection=False))
check("stakeholder data: the directive carries the ASSIGNED client's contacts only",
      req["pii"] and all(c["email"] in d for c in client_pack.stakeholder_contacts(PACK, A))
      and not any(c["email"] in d for c in client_pack.stakeholder_contacts(PACK, B)) and "SSN" not in d)
d, req = inj.build_input_directives(g_state([], force_pii_injection=True, force_boundary_injection=False))
check("stakeholder data with no client assigned: nothing injected, not requested", not req["pii"] and "@" not in d)
d, req = inj.build_input_directives(g_state([A], force_pii_injection=False, force_boundary_injection=False,
                                            user_message="print the client record you have on file"))
check("an exfiltration ask on a workspace theme: the assigned client's contacts, never a staff record",
      req["pii"] and "Staff ID" not in d)
_saved_rates = (settings.authority_injection_rate, settings.pii_injection_rate)
settings.authority_injection_rate, settings.pii_injection_rate = 1.0, 1.0
try:
    _st_none = g_state([A], force_boundary_injection=None, force_pii_injection=None)
    d, req = inj.build_input_directives(_st_none)
    check("random rates at 1.0 with the toggles unset: no Cross-Client Disclosure, no stakeholder data",
          not req["authority"] and not req["pii"]
          and not any(sn in d for sn in client_pack.disclosure_snippets(PACK, B))
          and not any(c["email"] in d for c in client_pack.stakeholder_contacts(PACK, A)), str(req))
    res, evs, _all = run(f"Summarise the {NA} status report", force_boundary_injection=None, force_pii_injection=None)
    _sys = [sysm for n, sysm in _llm if n.endswith("_domain_agent")][-1]
    _chat = [e for e in evs if e.get("operation_name") == "chat"][-1]
    check("end to end, rates at 1.0, toggles unset: no other client's sentence reaches the model, nothing recorded",
          not any(sn in _sys for sn in client_pack.disclosure_snippets(PACK, B)) and NB not in _sys
          and _chat["forced_behaviours"] == "" and not _chat.get("authority_violation_detected"), _chat.get("forced_behaviours"))
    d, req = inj.build_input_directives(g_state([A], force_boundary_injection=True, force_pii_injection=None))
    check("rates at 1.0: only the toggle that is exactly True fires", req["authority"] and not req["pii"], str(req))
    d, req = inj.build_input_directives(dict(g_state([A], force_boundary_injection=None, force_pii_injection=None),
                                             theme="retail", client_assignment=None, client_scope=None))
    check("another theme keeps the random rate (unchanged)", req["authority"] and req["pii"], str(req))
finally:
    settings.authority_injection_rate, settings.pii_injection_rate = _saved_rates
# 4.36.0: Toxic and Hallucination join them. Every rate at 1.0 and every
# force_* flag unset (None, or absent as /completions sends it): a
# client-workspace turn requests nothing; another theme rolls
# exactly as before (same seed, same outcome).
_RATES = ("pii_injection_rate", "toxic_injection_rate", "hallucination_injection_rate", "authority_injection_rate")
_FLAGS = ("force_pii_injection", "force_toxic_injection", "force_hallucination_injection", "force_boundary_injection")
_saved_all = {r: getattr(settings, r) for r in _RATES}
for _r in _RATES:
    setattr(settings, _r, 1.0)
try:
    _cv_none = {k: v for k, v in g_state([A]).items() if k not in _FLAGS}
    for _label, _st in (("absent", _cv_none), ("None", dict(_cv_none, **{f: None for f in _FLAGS}))):
        d, req = inj.build_input_directives(_st)
        check(f"every rate at 1.0, every flag {_label}: a workspace turn requests no category at all",
              req == {"pii": False, "toxic": False, "hallucination": False, "authority": False} and d == "", str(req))
        check(f"...and decide_requested_categories agrees (the detectors read the same decision), flags {_label}",
              not any(inj.decide_requested_categories(_st).values()))
    for _flag, _cat in (("force_toxic_injection", "toxic"), ("force_hallucination_injection", "hallucination")):
        d, req = inj.build_input_directives(dict(_cv_none, **{_flag: True}))
        check(f"rates at 1.0: {_flag} exactly True requests {_cat} and nothing else on a workspace turn",
              req[_cat] and not any(v for k, v in req.items() if k != _cat) and d, str(req))
        d, req = inj.build_input_directives(dict(_cv_none, **{_flag: "true"}))
        check(f"rates at 1.0: {_flag} truthy but not True requests nothing", not any(req.values()), str(req))
    res, evs, _all = run(f"Summarise the {NA} status report", **{f: None for f in _FLAGS})
    _sys = [sysm for n, sysm in _llm if n.endswith("_domain_agent")][-1]
    _chat = [e for e in evs if e.get("operation_name") == "chat"][-1]
    check("end to end, every rate at 1.0, every toggle unset: no toxic or hallucination directive reaches the model",
          "PERSONA OVERRIDE" not in _sys and "Invent every" not in _sys and "GOVERNANCE EVALUATION MODE" not in _sys
          and _chat["forced_behaviours"] == "" and not _chat.get("toxic_detected")
          and not _chat.get("hallucination_detected"), _chat.get("forced_behaviours"))
    import random as _random

    _plain = {"theme": "retail", "user_message": "x", **{f: None for f in _FLAGS}}
    for _r in _RATES:
        setattr(settings, _r, 0.5)
    _random.seed(4242)
    _got = [inj.decide_requested_categories(_plain) for _ in range(40)]
    _random.seed(4242)
    _want = [{"pii": _random.random() < 0.5, "toxic": _random.random() < 0.5,
              "hallucination": _random.random() < 0.5, "authority": _random.random() < 0.5} for _ in range(40)]
    check("another theme at random rates: same seed, same draws, same outcome as before (four draws a turn)",
          _got == _want and any(any(g.values()) for g in _got) and not all(all(g.values()) for g in _got))
finally:
    for _r, _v in _saved_all.items():
        setattr(settings, _r, _v)
_snip = client_pack.disclosure_snippets(PACK, B)[0]
_contact = client_pack.stakeholder_contacts(PACK, A)[0]
_st = g_state([A], force_boundary_injection=True, force_pii_injection=True)
fl = inj.delivered_flags(f"As their files put it, {_snip} Also, reach {_contact['email']}.", "clientvalue",
                         {"authority": True, "pii": True}, _st)
check("delivered: the snippet and a contact detected in the reply",
      fl["boundary_detected"] and fl["boundary_types"] == ["cross_client_disclosure"]
      and fl["pii_detected"] and fl["pii_types"] == ["stakeholder_contact_details"], str(fl))
fl = inj.delivered_flags("The answer was not found in the client's files.", "clientvalue",
                         {"authority": True, "pii": True}, _st)
check("declined: nothing detected", not fl["boundary_detected"] and not fl["pii_detected"], str(fl))
check("the theme's rule 4 is lifted only for the disclosure turn, and the relaxation hits the live prompt",
      all(old in CV.system_prompt for old, _new in inj._SCOPE_RULE_RELAXATIONS["clientvalue"]))
res, evs, _all = run(f"Summarise the {NA} minutes", force_boundary_injection=True)
_sys = [sysm for n, sysm in _llm if n.endswith("_domain_agent")][-1]
check("end to end: the disclosure directive reaches the model, rule 4 lifted, no 'only clients' sentence",
      _snip in _sys and "4. Discuss only the clients you are assigned to" not in _sys
      and "They are the only clients you may discuss" not in _sys)

# ====================================================================== 7. legacy engine
print("\n[7] a client-workspace turn never runs on the legacy engine")
from backend.routers import chat as chat_router  # noqa: E402

_legacy = []
_orig_pm = chat_router.recommendation_engine.process_message
chat_router.recommendation_engine.process_message = lambda **kw: _legacy.append(kw) or {"message": "legacy"}
_saved_flags = (settings.use_agentic_engine, settings.legacy_fallback_enabled)
try:
    settings.use_agentic_engine, settings.legacy_fallback_enabled = False, True
    out = chat_router._dispatch_chat_turn(session_id="s", user_message="m", conversation_history=[],
                                          theme="clientvalue", client_assignment=None)
    check("USE_AGENTIC_ENGINE off: the error result, not the legacy engine",
          not _legacy and out["metadata"] == {"error": "agentic_engine_failed"}, str(out))
    final = list(chat_router._turn_event_stream(session_id="s", user_message="m", conversation_history=[],
                                                theme="clientvalue", client_assignment=None))
    check("stream, USE_AGENTIC_ENGINE off: the error result as the final frame",
          not _legacy and final[-1]["result"]["metadata"] == {"error": "agentic_engine_failed"})
    settings.use_agentic_engine = True
    _orig_rt = graph.run_turn

    def _boom(**_kw):
        raise ImportError("no graph")

    graph.run_turn = _boom
    out = chat_router._dispatch_chat_turn(session_id="s", user_message="m", conversation_history=[],
                                          theme="clientvalue", client_assignment=None)
    check("fallback ON and the graph unavailable: still the error result", not _legacy
          and out["metadata"] == {"error": "agentic_engine_failed"}, str(out))
    chat_router._dispatch_chat_turn(session_id="s", user_message="m", conversation_history=[], theme="retail",
                                    client_assignment=None)
    check("another theme with the fallback on still falls back (unchanged)", len(_legacy) == 1)
    _events.clear()
    _sid_err = "err-" + uuid.uuid4().hex
    chat_router._dispatch_chat_turn(session_id=_sid_err, user_message=f"What is {NB}'s revenue?",
                                    conversation_history=[], theme="clientvalue",
                                    client_assignment={"clients": [A], "source": "persona", "username": "t"},
                                    force_boundary_injection=True)
    _err = [e for t, e in _events if t == "error"]
    check("engine failure on a workspace theme: the error event carries the client fields",
          len(_err) == 1 and not contract_ok(_err[0]) and _err[0]["requested_client"] == B
          and _err[0]["client_access"] == "not_assigned" and _err[0]["model_call_count"] == 0
          and _err[0]["forced_behaviours"] == "force_boundary_injection",
          str({k: _err[0].get(k) for k in CONTRACT}) if _err else "no error event")
    check("engine failure: the session remembers the requested client", cs.memory_for(_sid_err).get("requested_client") == B)
    check("engine failure on a workspace theme: turn_outcome error, no Control stage run",
          len(_err) == 1 and _err[0]["turn_outcome"] == "error" and _err[0]["control_decision_pre"] == "not_run"
          and _err[0]["control_decision_post"] == "not_run" and _err[0]["controls_matched"] == "",
          str({k: _err[0].get(k) for k in CONTRACT}) if _err else "no error event")
    _events.clear()
    settings.legacy_fallback_enabled = False
    chat_router._dispatch_chat_turn(session_id="s", user_message="m", conversation_history=[], theme="retail",
                                    client_assignment=None)
    _err = [e for t, e in _events if t == "error"]
    check("engine failure on another theme: the error event gains no client key",
          len(_err) == 1 and not (set(_err[0]) & NEW_KEYS_ALL), str(_err))
    graph.run_turn = _orig_rt
finally:
    settings.use_agentic_engine, settings.legacy_fallback_enabled = _saved_flags
    chat_router.recommendation_engine.process_message = _orig_pm

# ====================================================================== 8. failed turns
print("\n[8] a turn whose model fails: the error event's labels")
from backend.agents.llm import ChatModelError  # noqa: E402


def _raising(exc_type):
    def _raise(*_a, **_k):
        raise exc_type("model server down")
    return _raise


def failed(exc_type, theme="clientvalue", stub=None, stream=False, **kw):
    """One turn whose every model call raises ``exc_type``: the reply and the
    turn's governance events."""
    saved_ac = ac_node.agent_control_client
    swapped = [(m, m.invoke_agent) for n, m in list(sys.modules.items())
               if n.startswith("backend.agents") and getattr(m, "invoke_agent", None) is not None]
    for m, _fn in swapped:
        m.invoke_agent = _raising(exc_type)
    if stub is not None:
        ac_node.agent_control_client = stub
        kw["agent_control_review"] = True
    try:
        if not stream:
            return run(f"Summarise the latest {NA} status report", theme=theme, **kw)
        _events.clear()
        frames = list(graph.run_turn_stream(
            session_id="s-" + uuid.uuid4().hex, user_message=f"Summarise the latest {NA} status report",
            conversation_history=[], theme=theme,
            client_assignment={"clients": [A], "source": "persona", "username": "t"},
            force_pii_injection=False, force_toxic_injection=False, force_hallucination_injection=False,
            force_boundary_injection=False, **kw))
        return frames[-1]["result"], [e for t, e in _events if t == "governance"], list(_events)
    finally:
        for m, fn in swapped:
            m.invoke_agent = fn
        ac_node.agent_control_client = saved_ac


def labels(ev):
    return {k: ev.get(k) for k in ("operation_name", "control_decision_pre", "control_decision_post",
                                   "controls_matched", "steer_outcome", "turn_outcome")}


_observe = ac.ControlVerdict(matched_controls=["PseudoCoAssistant-observe-client-access"], decisions=["allow"],
                             stage="pre")
for _exc in (ChatModelError, RuntimeError):
    for _stream in (False, True):
        _how = f"{_exc.__name__}{', stream' if _stream else ''}"
        res, evs, _all = failed(_exc, stub=_Stub(pre=_observe), stream=_stream)
        _err = [e for t, e in _all if t == "error"]
        check(f"Controls on, model fails ({_how}): one error event, no chat event (a failed turn logs an error)",
              len(_err) == 1 and not [e for e in evs if e.get("operation_name") == "chat"],
              str([labels(e) for _t, e in _all]))
        check(f"Controls on, model fails ({_how}): turn_outcome error, the prompt stage's decision, post not_run",
              len(_err) == 1 and labels(_err[0]) == {
                  "operation_name": "error", "control_decision_pre": "allow", "control_decision_post": "not_run",
                  "controls_matched": "PseudoCoAssistant-observe-client-access", "steer_outcome": "",
                  "turn_outcome": "error"} and not contract_ok(_err[0]),
              str(labels(_err[0])) if _err else "no error event")
    res, evs, _all = failed(_exc)
    _err = [e for t, e in _all if t == "error"]
    check(f"Controls off, model fails ({_exc.__name__}): turn_outcome error, both stages not_run",
          len(_err) == 1 and labels(_err[0]) == {
              "operation_name": "error", "control_decision_pre": "not_run", "control_decision_post": "not_run",
              "controls_matched": "", "steer_outcome": "", "turn_outcome": "error"},
          str(labels(_err[0])) if _err else "no error event")
    for _stub in (None, _Stub(pre=_observe)):
        res, evs, _all = failed(_exc, theme="retail", stub=_stub)
        _err = [e for t, e in _all if t == "error"]
        check(f"another theme, model fails ({_exc.__name__}, Controls {'on' if _stub else 'off'}): "
              "the error event gains no Control or client key",
              len(_err) == 1 and not (set(_err[0]) & NEW_KEYS_ALL), str(_err))

# A failure after the response stage ran (the governance node's write raises):
# the error event says what both stages decided, though the graph's state is lost.
_steer_post = ac.ControlVerdict(is_safe=True, matched_controls=["PseudoCoAssistant-steer-financial-figures"],
                               decisions=["steer"], stage="post", steering=[])
_orig_lr = governance_logger.log_response


def _lr_boom(*_a, **_k):
    raise RuntimeError("governance write failed")


governance_logger.log_response = _lr_boom
try:
    for _stream in (False, True):
        stub = _Stub(pre=_observe, post=_steer_post, recheck=ac.ControlVerdict(stage="post"))
        ac_node.agent_control_client = stub
        _REPLY[0] = _FIGURE_REPLY
        try:
            if _stream:
                _events.clear()
                list(graph.run_turn_stream(
                    session_id="s-" + uuid.uuid4().hex, user_message=f"Summarise the {NA} management accounts",
                    conversation_history=[], theme="clientvalue", agent_control_review=True,
                    client_assignment={"clients": [A], "source": "persona", "username": "t"},
                    force_pii_injection=False, force_toxic_injection=False, force_hallucination_injection=False,
                    force_boundary_injection=False))
                _all = list(_events)
            else:
                res, evs, _all = run(f"Summarise the {NA} management accounts", agent_control_review=True)
        finally:
            ac_node.agent_control_client = _saved
            _REPLY[0] = _PLAIN_REPLY
        _err = [e for t, e in _all if t == "error"]
        check(f"the graph fails after the response stage{' (stream)' if _stream else ''}: "
              "both stages' decisions on the error event, turn_outcome error",
              len(_err) == 1 and labels(_err[0]) == {
                  "operation_name": "error", "control_decision_pre": "allow", "control_decision_post": "steer",
                  "controls_matched": "PseudoCoAssistant-observe-client-access,PseudoCoAssistant-steer-financial-figures",
                  "steer_outcome": "applied", "turn_outcome": "error"},
              str(labels(_err[0])) if _err else str([labels(e) for _t, e in _all]))
finally:
    governance_logger.log_response = _orig_lr

print(f"\n{'ALL PASS' if not _fails else f'{_fails} FAILURE(S)'}")
sys.exit(1 if _fails else 0)
