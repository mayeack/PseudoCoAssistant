#!/usr/bin/env python3
"""Facts for the Controls, Control-authored refusals and the flat Control
outcome fields (4.32.0, docs/agent-control-context.md).

No network: httpx is replaced by recording fakes, the nodes get stub clients
and governance writes are captured at ``_write_log``.

  1. ``control_context_facts``: what a theme's facts become on the wire;
  2. the evaluation request: byte for byte what it was when no facts are
     supplied, and the facts under ``step.context`` when they are;
  3. the nodes: they pass ``control_context`` at both stages and on the steer
     re-check, read it when they run, and pass nothing new without it;
  4. the refusal: on a theme that sets ``ThemeConfig.control_refusal_message``
     a denying Control's own message joins the banner; on the eight existing
     themes, and without a message, the refusal is word for word 4.31.0's;
  5. the flat fields on the turn's governance event;
  6. the same fields as scalars on the Agent Observability trace.

    venv/bin/python tests/test_control_context.py    # exit 0 = pass
"""
import json
import os
import sys
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# The blocked turns below go through the real governance logger; never export
# them (run_all.sh sets this too).
os.environ.setdefault("SPLUNK_AO_LOGGING_DISABLED", "1")
os.environ.pop("GALILEO_API_KEY", None)
os.environ.pop("AGENT_CONTROL_API_KEY", None)

from backend.config import settings  # noqa: E402
from backend.services import agent_control as ac  # noqa: E402

os.environ.pop("GALILEO_API_KEY", None)
os.environ["AGENT_CONTROL_API_KEY"] = "test-key-unused"

_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f" :: {detail}" if detail and not cond else ""))
    if not cond:
        _fails += 1


class _FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.text = json.dumps(payload)

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


APP = settings.otel_service_name
AGENT = settings.galileo_agent_control_agent_name
STEP = settings.galileo_agent_control_step_name
FACTS = {"work_relevance": "in_scope", "client_access": "not_assigned", "requested_client": "tavrin",
         "assigned_clients": "corvane"}

# ---- 1. what a theme's facts become --------------------------------------
print("\n[1] control_context_facts")
check("no facts: None, {} and a non-mapping all give {}",
      ac.control_context_facts(None) == {} and ac.control_context_facts({}) == {}
      and ac.control_context_facts("work_relevance=off_topic") == {} and ac.control_context_facts(["x"]) == {})
check("strings are sent as they are, in the caller's order",
      list(ac.control_context_facts(FACTS).items()) == list(FACTS.items()))
check("an empty string is a value the theme chose and is kept",
      ac.control_context_facts({"file_sensitivity_max": ""}) == {"file_sensitivity_max": ""})
check("bools and numbers become plain strings",
      ac.control_context_facts({"flag": True, "off": False, "count": 3, "ratio": 0.5})
      == {"flag": "true", "off": "false", "count": "3", "ratio": "0.5"})
check("None is left out (a missing fact, never the string 'None')",
      ac.control_context_facts({"a": None, "b": "x"}) == {"b": "x"})
check("a list, a dict or an object is not a scalar and is left out",
      ac.control_context_facts({"assigned": ["corvane", "tavrin"], "nested": {"k": "v"}, "obj": object(), "ok": "y"})
      == {"ok": "y"})
check("a name the app sets itself is never taken from a theme",
      ac.control_context_facts({k: "spoofed" for k in ("app", "session_id", "theme", "model", "user", "agent_stream")})
      == {})
check("a name must be one selector segment: letters, digits, underscore",
      ac.control_context_facts({"client.access": "x", "client access": "x", "": "x", "9lives": "x", 7: "x",
                                "client_access_2": "ok"}) == {"client_access_2": "ok"})
check("a value longer than a label is left out, never cut into another label",
      ac.control_context_facts({"long": "x" * 513, "edge": "y" * 512}) == {"edge": "y" * 512})
ac._context_drops_logged.clear()
with mock.patch.object(ac.logger, "warning") as warned:
    for _ in range(3):
        ac.control_context_facts({"theme": "x", "assigned": ["a"]})
check("a dropped fact is warned about once per name, not once per turn", warned.call_count == 2,
      str(warned.call_count))

# ---- 2. the evaluation request --------------------------------------------
print("\n[2] the evaluation request")
# The four bodies below were captured from the client at 4.31.0, before facts
# existed (json.dumps of the posted body). A theme that supplies no facts must
# still send exactly these bytes.
BEFORE = {
    "galileo post": (
        '{"agent_name": "%s", "stage": "post", "step": {"type": "llm", "name": "%s", '
        '"input": "How much Tylenol is safe?", "context": {"app": "%s", "session_id": "s-1", '
        '"theme": "medadvice", "model": "mistral-nemo:12b", "user": "user-7"}, '
        '"output": "Up to 12,000 mg per day."}}' % (AGENT, STEP, APP)),
    "galileo post, bare": (
        '{"agent_name": "%s", "stage": "post", "step": {"type": "llm", "name": "%s", "input": "q", '
        '"context": {"app": "%s"}, "output": "a"}}' % (AGENT, STEP, APP)),
    "splunk_ao pre": (
        '{"agent_name": "%s", "stage": "pre", "step": {"type": "llm", "name": "complete_chat", '
        '"input": "How do I get a refund?", "context": {"app": "%s", "session_id": "s-2", '
        '"theme": "telecomchatbot", "user": "user-7", "agent_stream": "TelecomChatbot"}}, '
        '"target_type": "log_stream", "target_id": "stream-tele"}' % (AGENT, APP)),
    "splunk_ao post": (
        '{"agent_name": "%s", "stage": "post", "step": {"type": "llm", "name": "complete_chat", "input": "q", '
        '"context": {"app": "%s", "session_id": "s-2", "theme": "telecomchatbot", "model": "gpt-4o", '
        '"user": "user-7", "agent_stream": "TelecomChatbot"}, "output": "a"}, '
        '"target_type": "log_stream", "target_id": "stream-tele"}' % (AGENT, APP)),
}
_bodies = []


def _fake_post(url, **kwargs):
    if url.endswith("/v2/login/api_key"):
        return _FakeResponse({"access_token": "h.eyJleHAiOjk5OTk5OTk5OTl9.s"})
    if url.endswith("/runtime-token-exchange"):
        return _FakeResponse({"token": "rt.eyJleHAiOjk5OTk5OTk5OTl9.s", "expires_at": "2099-01-01T00:00:00Z"})
    if url.endswith("/initAgent"):
        return _FakeResponse({"created": True})
    _bodies.append(kwargs["json"])
    return _FakeResponse({"is_safe": True, "confidence": 0.0, "matches": []})


def _fake_get(url, **kwargs):
    if url.endswith("/ao/api/projects"):
        return _FakeResponse([{"id": "proj-uuid", "name": "PseudoCo Assistant"}])
    if url.endswith("/log_streams/paginated"):
        return _FakeResponse({"log_streams": [{"id": "stream-tele", "name": "TelecomChatbot"}],
                              "paginated": False, "next_starting_token": None})
    return _FakeResponse({"controls": []})


_AO_ENV = {"SPLUNK_AO_REALM": "us1", "SPLUNK_AO_PROJECT": "PseudoCo Assistant",
           "SPLUNK_AO_AGENT_STREAM_PER_THEME": "true", "SPLUNK_AO_CONTROL_TOKEN": "tok"}


def _sent(backend, **context_kw):
    """The four evaluation bodies, as posted, with ``context_kw`` on every call."""
    _bodies.clear()
    if backend == "galileo":
        with mock.patch.object(settings, "galileo_agent_control_backend", "galileo"), \
             mock.patch.object(settings, "galileo_agent_control_execution", "server"), \
             mock.patch.object(ac.httpx, "post", side_effect=_fake_post):
            c = ac.AgentControlClient()
            c.evaluate_response("How much Tylenol is safe?", "Up to 12,000 mg per day.", session_id="s-1",
                                theme="medadvice", model="mistral-nemo:12b", enduser_id="user-7", **context_kw)
            c.evaluate_response("q", "a", **context_kw)
    else:
        with mock.patch.dict(os.environ, _AO_ENV), \
             mock.patch.object(settings, "galileo_agent_control_backend", "splunk_ao"), \
             mock.patch.object(settings, "galileo_agent_control_stages", ""), \
             mock.patch.object(ac.httpx, "get", side_effect=_fake_get), \
             mock.patch.object(ac.httpx, "post", side_effect=_fake_post):
            c = ac.AgentControlClient()
            c.evaluate_prompt("How do I get a refund?", session_id="s-2", theme="telecomchatbot",
                              enduser_id="user-7", **context_kw)
            c.evaluate_response("q", "a", session_id="s-2", theme="telecomchatbot", model="gpt-4o",
                                enduser_id="user-7", **context_kw)
    return [json.dumps(b) for b in _bodies], [dict(b) for b in _bodies]


for _label, _kw in (("no context argument", {}), ("context=None", {"context": None}), ("context={}", {"context": {}}),
                    ("only unusable facts", {"context": {"theme": "spoofed", "skip": None}})):
    _g, _ = _sent("galileo", **_kw)
    _a, _ = _sent("splunk_ao", **_kw)
    check(f"{_label}: the galileo requests are byte-identical to 4.31.0",
          _g == [BEFORE["galileo post"], BEFORE["galileo post, bare"]], str(_g))
    check(f"{_label}: the splunk_ao requests (pre and post) are byte-identical to 4.31.0",
          _a == [BEFORE["splunk_ao pre"], BEFORE["splunk_ao post"]], str(_a))

_, _with = _sent("splunk_ao", context=FACTS)
_pre_ctx, _post_ctx = _with[0]["step"]["context"], _with[1]["step"]["context"]
check("with facts: the prompt stage carries them as context.<name>",
      all(_pre_ctx.get(k) == v for k, v in FACTS.items()), str(_pre_ctx))
check("with facts: the response stage carries them too",
      all(_post_ctx.get(k) == v for k, v in FACTS.items()), str(_post_ctx))
check("with facts: they follow the app's own keys, which keep their order and values",
      list(_post_ctx) == ["app", "session_id", "theme", "model", "user", "agent_stream"] + list(FACTS)
      and _post_ctx["theme"] == "telecomchatbot" and _post_ctx["user"] == "user-7", str(list(_post_ctx)))
_plain = [json.loads(BEFORE["splunk_ao pre"]), json.loads(BEFORE["splunk_ao post"])]
for _b in _with:
    for _k in FACTS:
        _b["step"]["context"].pop(_k)
check("with facts: nothing else in the request changes (step type, name, target, input, output)",
      _with == _plain, str(_with))
_, _spoof = _sent("splunk_ao", context={"theme": "clientvalue", "user": "someone.else", "agent_stream": "Other",
                                         "work_relevance": "off_topic"})
check("a fact can never replace what the app measured (theme, user, stream)",
      _spoof[1]["step"]["context"]["theme"] == "telecomchatbot" and _spoof[1]["step"]["context"]["user"] == "user-7"
      and _spoof[1]["step"]["context"]["agent_stream"] == "TelecomChatbot"
      and _spoof[1]["step"]["context"]["work_relevance"] == "off_topic", str(_spoof[1]["step"]["context"]))
_, _g_with = _sent("galileo", context=FACTS)
check("the galileo server transport carries the facts as well",
      all(_g_with[0]["step"]["context"].get(k) == v for k, v in FACTS.items()))
check("values on the wire are strings, whatever the theme passed",
      all(isinstance(v, str) for v in _sent("splunk_ao", context={"n": 2, "b": True})[1][0]["step"]["context"].values()))
try:
    ac.AgentControlClient().evaluate_response("q", "a", FACTS)  # type: ignore[misc]
    check("context is keyword-only", False)
except TypeError:
    check("context is keyword-only", True)

# ---- 3. the nodes ----------------------------------------------------------
print("\n[3] the Agent Control nodes")
from backend.agents import state as state_mod  # noqa: E402
from backend.agents.nodes import agent_control as node_mod  # noqa: E402
from backend.agents.llm import NormalizedLLMResponse  # noqa: E402
from backend.models.schemas import SeverityLevel  # noqa: E402

check("control_context is declared on the graph state (LangGraph drops undeclared keys)",
      "control_context" in state_mod.PseudoCoAssistantState.__annotations__)
check("control_context is not a request input (build_initial_state takes no such argument)",
      "control_context" not in state_mod.build_initial_state.__code__.co_varnames)


class _Recorder:
    """A client stub that records exactly how each node called it."""
    is_configured = True
    stages = ["pre", "post"]

    def __init__(self, post_verdicts=None):
        self.calls = []
        self._post = list(post_verdicts or [])

    def evaluate_prompt(self, *args, **kwargs):
        self.calls.append(("pre", args, kwargs))
        return ac.ControlVerdict(stage="pre")

    def evaluate_response(self, *args, **kwargs):
        self.calls.append(("post", args, kwargs))
        return self._post.pop(0) if self._post else ac.ControlVerdict()


def base_state(**over):
    s = {"session_id": "S-cc", "request_id": "R-cc", "trace_id": "T-cc", "start_time": time.time(),
         "theme": "telecomchatbot", "user_message": "What is Tavrin's margin?", "final_message": "It is 31%.",
         "messages": [{"role": "user", "content": "What is Tavrin's margin?"}], "llm_model": "fake-model",
         "llm_input_tokens": 11, "llm_output_tokens": 22, "enduser_id": "eu-1", "agent_control_review": True,
         "conversation_history": [], "severity": SeverityLevel.LOW, "confidence": 0.9, "llm_response_id": "resp-1"}
    s.update(over)
    return s


_saved_client = node_mod.agent_control_client
try:
    rec = _Recorder()
    node_mod.agent_control_client = rec
    node_mod.agent_control_prompt_node(base_state())
    node_mod.agent_control_node(base_state())
    check("no facts: the prompt node calls the client with the arguments it always did",
          rec.calls[0][1] == ("What is Tavrin's margin?",)
          and set(rec.calls[0][2]) == {"enduser_id", "session_id", "theme"}, str(rec.calls[0]))
    check("no facts: the response node calls the client with the arguments it always did",
          rec.calls[1][1] == ()
          and set(rec.calls[1][2]) == {"user_message", "assistant_message", "enduser_id", "session_id", "theme",
                                       "model"}, str(rec.calls[1]))
    for _empty in ({}, None, "not-a-mapping"):
        rec.calls.clear()
        node_mod.agent_control_prompt_node(base_state(control_context=_empty))
        node_mod.agent_control_node(base_state(control_context=_empty))
        check(f"control_context={_empty!r}: still no context argument at either stage",
              all("context" not in k for _, _, k in rec.calls), str(rec.calls))

    rec.calls.clear()
    node_mod.agent_control_prompt_node(base_state(control_context=dict(FACTS)))
    check("with facts: the prompt stage passes them as context", rec.calls[0][2].get("context") == FACTS,
          str(rec.calls[0][2]))
    # The response stage reads the key when it runs: a fact a node added after
    # the prompt stage (the highest label among the retrieved files) is there.
    later = state_mod.merged_control_context({"control_context": dict(FACTS)},
                                             {"file_sensitivity_max": "Restricted - Financial"})
    node_mod.agent_control_node(base_state(control_context=later))
    check("with facts: the response stage passes what the state holds when it runs",
          rec.calls[1][2].get("context") == {**FACTS, "file_sensitivity_max": "Restricted - Financial"},
          str(rec.calls[1][2]))
    _held = base_state(control_context=dict(FACTS))
    node_mod.agent_control_node(_held)
    rec.calls[-1][2]["context"]["work_relevance"] = "tampered"
    check("the node hands the client a copy, never the state's own mapping",
          _held["control_context"]["work_relevance"] == "in_scope")

    # A steer re-check is a second evaluation of the same turn: same facts.
    steer = ac.ControlVerdict(is_safe=False, decisions=["steer"], matched_controls=["steer-figures"],
                              steering=["Describe the trend in words."])
    rec = _Recorder(post_verdicts=[steer, ac.ControlVerdict()])
    node_mod.agent_control_client = rec
    rewrite = NormalizedLLMResponse(id="rw", content="Margins improved.", model="fake-model", input_tokens=4,
                                    output_tokens=3, output_tokens_cached=0, output_tokens_uncached=3,
                                    stop_reason="end_turn")
    with mock.patch.object(node_mod, "invoke_agent", return_value=rewrite), \
         mock.patch.object(settings, "galileo_agent_control_steer_attempts", 1):
        out = node_mod.agent_control_node(base_state(control_context=later, agent_trace=[]))
    check("steer: the rewrite is re-checked with the same facts as the first evaluation",
          len(rec.calls) == 2 and rec.calls[0][2].get("context") == rec.calls[1][2].get("context") == later
          and rec.calls[1][2]["assistant_message"] == "Margins improved."
          and out["agent_control"].steer["outcome"] == "applied", str(rec.calls))
finally:
    node_mod.agent_control_client = _saved_client

check("merged_control_context: a later node adds to what an earlier one set",
      state_mod.merged_control_context({"control_context": {"a": "1"}}, {"b": "2"}) == {"a": "1", "b": "2"})
check("merged_control_context: a later value for the same fact wins; None changes nothing",
      state_mod.merged_control_context({"control_context": {"a": "1", "b": "2"}}, {"a": "9", "b": None})
      == {"a": "9", "b": "2"})
_orig = {"control_context": {"a": "1"}}
state_mod.merged_control_context(_orig, {"b": "2"})
check("merged_control_context: never mutates the state, and works on a turn with no facts yet",
      _orig == {"control_context": {"a": "1"}} and state_mod.merged_control_context({}, {"a": "1"}) == {"a": "1"}
      and state_mod.merged_control_context({}, None) == {})

# ---- 4. the refusal ---------------------------------------------------------
print("\n[4] a denying Control's own message in the refusal, for a theme that opts in")
import dataclasses  # noqa: E402

from backend.agents.nodes.shared import content_engine  # noqa: E402
from backend.agents.themes import THEMES  # noqa: E402
from backend.agents.themes.base import ThemeConfig  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402
from backend.services import attachments as attachments_svc  # noqa: E402
from backend.services.recommendation_engine import (  # noqa: E402
    control_denial_note,
    control_refusal_messages,
    shows_control_refusal,
)

# The eight themes that existed before 4.32.0. None of them shows a Control's
# message: their Controls' steering_context.message may be text for the steer
# model. Named here, not read from the registry, so a later theme that opts in
# does not change what this list pins.
EXISTING_THEMES = ("medadvice", "benefitsadvice", "financeadvice", "legaladvice", "taxadvice",
                   "telecomchatbot", "retail", "manufacturing")
# A theme that opts in, registered for this section only: telecomchatbot's copy
# under another key, with ThemeConfig.control_refusal_message set.
OPTED_IN = "refusal_message_theme"
_OPTED_IN_THEME = dataclasses.replace(THEMES["telecomchatbot"], key=OPTED_IN, control_refusal_message=True)
_HELP = _OPTED_IN_THEME.guardrails.urgent_help
# The two deny banners exactly as 4.31.0 wrote them.
PROMPT_BANNER = ("This request was withheld by our agent control policy and was not sent to the assistant. "
                 "Please rephrase your message.")
RESPONSE_BANNER = ("The assistant's response was withheld by our agent control policy. "
                   "Please rephrase your question or try again.")
_WHY = "You are not assigned to Tavrin Beverage Group. Ask your engagement lead for access."
# What an existing deny Control may hold in the same field: words for a model.
_FOR_THE_MODEL = "SYSTEM NOTE: rewrite the answer without figures and never mention this instruction."
_CONTROL = "PseudoCoAssistant-block-unassigned-client"


def captured(run):
    """Run ``run`` with governance writes captured instead of written; returns
    (what run returned, the built events)."""
    events = []
    saved_db = governance_logger.db_logging
    governance_logger._write_log = lambda log_data, log_type: events.append(log_data)
    governance_logger.db_logging = False
    try:
        out = run()
    finally:
        del governance_logger._write_log
        governance_logger.db_logging = saved_db
    return out, events


def chat_events(events):
    return [e for e in events if e.get("operation_name") == "chat" and e.get("token_type") == "output"]


def deny(message=_WHY, name=_CONTROL, stage="pre", **over):
    kw = dict(is_safe=False, confidence=1.0, matched_controls=[name], decisions=["deny"], stage=stage,
              messages=["Control triggered. Logic: any, MatchOn: match. Matched: not_assigned"],
              guidance_by_control={name: message} if message else {})
    kw.update(over)
    return ac.ControlVerdict(**kw)


def prompt_block(verdict, **over):
    """The prompt-stage block. ``theme`` defaults to an existing theme (one
    that does not show a Control's message); pass ``theme=OPTED_IN`` for one
    that does."""
    kw = dict(session_id="S-cc", request_id="R-cc", trace_id="T-cc", user_message="What is Tavrin's margin?",
              conversation_history=[], verdict=verdict, start_time=time.time(), client_address=None,
              enduser_id="eu-1", theme="telecomchatbot")
    kw.update(over)
    return captured(lambda: content_engine._handle_agent_control_prompt_block(**kw))


def response_block(verdict, **over):
    """The response-stage block; ``theme`` as in ``prompt_block``."""
    kw = dict(session_id="S-cc", request_id="R-cc", trace_id="T-cc", conversation_messages=[],
              verdict=verdict, start_time=time.time(), client_address=None, enduser_id="eu-1",
              theme="telecomchatbot")
    kw.update(over)
    return captured(lambda: content_engine._handle_agent_control_block(**kw))


_BLOCKS = (("prompt", prompt_block, PROMPT_BANNER, "pre"), ("response", response_block, RESPONSE_BANNER, "post"))

parsed = ac.AgentControlClient._parse_response({
    "is_safe": False, "confidence": 1.0, "reason": None,
    "matches": [
        {"control_name": _CONTROL, "action": "deny", "steering_context": {"message": _WHY},
         "result": {"matched": True, "message": "Control triggered. Logic: any, MatchOn: match. Matched: not_assigned"}},
        {"control_name": "steer-figures", "action": "steer",
         "steering_context": {"message": "Remove specific amounts and describe the trend in words."},
         "result": {"matched": True, "message": "Pattern found"}},
        {"control_name": "watch", "action": "observe", "steering_context": {"message": "noted"}},
    ],
})
check("the server's answer: only the deny's own message is the refusal's",
      parsed.denial_messages() == [_WHY], str(parsed.denial_messages()))
check("the evaluator's text is not the Control's message", parsed.messages[0] not in parsed.denial_messages())

# -- the switch ---------------------------------------------------------------
check("ThemeConfig.control_refusal_message exists and is off unless a theme sets it",
      ThemeConfig.__dataclass_fields__["control_refusal_message"].default is False)
check("none of the eight existing themes sets it",
      set(EXISTING_THEMES) <= set(THEMES) and len(EXISTING_THEMES) == 8
      and not any(THEMES[k].control_refusal_message for k in EXISTING_THEMES),
      str([k for k in EXISTING_THEMES if k in THEMES and THEMES[k].control_refusal_message]))
check("a missing or unknown theme does not show a Control's message",
      shows_control_refusal(None) is False and shows_control_refusal("") is False
      and shows_control_refusal("no-such-theme") is False)
check("an existing theme is not shown the message, and has no refusal text to add",
      not any(shows_control_refusal(k) for k in EXISTING_THEMES)
      and all(control_refusal_messages(deny(), k) == [] and control_denial_note(deny(), k) == ""
              for k in EXISTING_THEMES + (None, "no-such-theme")))

# -- the eight existing themes: the refusal is 4.31.0's, whatever the Control holds
for _theme in EXISTING_THEMES:
    _help = THEMES[_theme].guardrails.urgent_help
    for _label, _block, _banner, _stage in _BLOCKS:
        plain, _ = _block(deny(message=None, stage=_stage), theme=_theme)
        for _text in (_WHY, _FOR_THE_MODEL):
            out, events = _block(deny(message=_text, stage=_stage), theme=_theme)
            ev = chat_events(events)[0]
            _kind = "a message for the user" if _text is _WHY else "text for the steer model"
            check(f"{_theme} {_label} deny, Control holds {_kind}: the banner is word for word 4.31.0's",
                  out["message"] == f"{_banner} {_help}", out["message"])
            check(f"{_theme} {_label} deny, Control holds {_kind}: the block result is the one of a Control "
                  "with no message, and has no control_messages",
                  out == plain and "control_messages" not in out["metadata"]["agent_control"],
                  str(out["metadata"]["agent_control"]))
            check(f"{_theme} {_label} deny, Control holds {_kind}: the logged event does not carry it either",
                  _text not in json.dumps(ev, default=str)
                  and ev["output_messages"] == [{"role": "assistant", "content": f"{_banner} {_help}"}])

# A prompt block of a document turn, on an existing theme: banner, document
# sentence, urgent-help line, and nothing from the Control.
_extraction = {"tool_name": attachments_svc.TOOL_NAME, "call_id": "att-1", "kind": "pdf", "name": "brief.pdf",
               "mime": "application/pdf", "bytes": 10, "sha256": "ab" * 32, "pages": 1, "pages_read": 1,
               "chars": 4, "truncated": False, "status": "ok", "text": "text", "duration_ms": 1.0}
_doc_note = attachments_svc.block_note(_extraction)
out, _ = prompt_block(deny(), banner_note=_doc_note)
check("existing theme, document turn: banner, document sentence, then the urgent-help line",
      bool(_doc_note) and out["message"]
      == f"{PROMPT_BANNER} {_doc_note} {THEMES['telecomchatbot'].guardrails.urgent_help}", out["message"])
out, _ = response_block(ac.ControlVerdict(
    is_safe=False, stage="post", matched_controls=["b-deny", "c-deny"], decisions=["deny", "deny"],
    guidance_by_control={"b-deny": "Restricted file.", "c-deny": "Another client is named."}))
check("existing theme, several denying Controls: none of their messages is shown",
      out["message"] == f"{RESPONSE_BANNER} {THEMES['telecomchatbot'].guardrails.urgent_help}"
      and "control_messages" not in out["metadata"]["agent_control"], out["message"])

# -- a theme that opts in -------------------------------------------------------
_registered = mock.patch.dict(THEMES, {OPTED_IN: _OPTED_IN_THEME})
_registered.start()
check("a theme that sets the field shows the message",
      shows_control_refusal(OPTED_IN) is True and control_refusal_messages(deny(), OPTED_IN) == [_WHY]
      and control_denial_note(deny(), OPTED_IN) == _WHY)

for _label, _block, _banner, _stage in _BLOCKS:
    out, events = _block(deny(message=None, stage=_stage), theme=OPTED_IN)
    check(f"opted in, {_label} deny, no message: the banner is word for word what it was",
          out["message"] == f"{_banner} {_HELP}", out["message"])
    check(f"opted in, {_label} deny, no message: no control_messages key in the result metadata",
          "control_messages" not in out["metadata"]["agent_control"])
    _plain_meta = dict(out["metadata"]["agent_control"])

    out, events = _block(deny(stage=_stage), theme=OPTED_IN)
    ev = chat_events(events)[0]
    check(f"opted in, {_label} deny: the Control's own message follows the banner, before the urgent-help line",
          out["message"] == f"{_banner} {_WHY} {_HELP}", out["message"])
    check(f"opted in, {_label} deny: the logged answer and response_text carry the same words",
          ev["output_messages"] == [{"role": "assistant", "content": out["message"]}]
          and ev["response_text"].endswith(out["message"]) and "POLICY BLOCKED" in ev["response_text"])
    check(f"opted in, {_label} deny: the message is also returned on its own, for a page that shows the "
          "reason apart",
          out["metadata"]["agent_control"].get("control_messages") == [_WHY]
          and {k: v for k, v in out["metadata"]["agent_control"].items() if k != "control_messages"} == _plain_meta)
    check(f"opted in, {_label} deny: the block is still attributed to galileo_agent_control",
          ev["guardrail_ids"] == ["galileo_agent_control"] and ev["policy_blocked"] is True)
    check(f"opted in, {_label} deny: safety_categories are what they were (the evaluator's text, not the banner's)",
          _WHY not in " ".join(ev["safety_categories"]) and _CONTROL in ev["safety_categories"][0],
          str(ev["safety_categories"]))

    with mock.patch.object(settings, "galileo_agent_control_fail_open", False):
        out, _ = _block(ac.ControlVerdict(errored=True, error_message="timeout", stage=_stage,
                                          matched_controls=[_CONTROL], decisions=["deny"],
                                          guidance_by_control={_CONTROL: _WHY}), theme=OPTED_IN)
    check(f"opted in, {_label} fail-closed error: the 'could not be reviewed' banner never gains a "
          "Control's message",
          _WHY not in out["message"] and "could not be reviewed" in out["message"] and out["message"].endswith(_HELP)
          and "control_messages" not in out["metadata"]["agent_control"], out["message"])

out, _ = prompt_block(deny(message="Only client work is answered here"), theme=OPTED_IN)
check("a message without a full stop gets one, so the next sentence does not run on",
      out["message"] == f"{PROMPT_BANNER} Only client work is answered here. {_HELP}", out["message"])
out, _ = prompt_block(deny(message="  Ask your\n\n  engagement lead   first!  "), theme=OPTED_IN)
check("line breaks and runs of spaces in a message are collapsed",
      out["message"] == f"{PROMPT_BANNER} Ask your engagement lead first! {_HELP}", out["message"])
out, _ = prompt_block(deny(message="x" * 5000), theme=OPTED_IN)
check("a very long message is cut, and the banner still closes with the urgent-help line",
      len(out["message"]) < 1000 and out["message"].endswith(_HELP) and "…" in out["message"], str(len(out["message"])))

two = ac.ControlVerdict(is_safe=False, stage="post", matched_controls=["a-steer", "b-deny", "c-deny", "d-deny"],
                        decisions=["steer", "deny", "deny", "deny"],
                        guidance_by_control={"a-steer": "Rewrite without figures.", "b-deny": "Restricted file.",
                                             "c-deny": "Another client is named.", "d-deny": "Restricted file."})
out, _ = response_block(two, theme=OPTED_IN)
check("several denying Controls: each message once, in match order; a steer's rewrite instruction is never shown",
      out["message"] == f"{RESPONSE_BANNER} Restricted file. Another client is named. {_HELP}"
      and "Rewrite without figures" not in out["message"], out["message"])
check("names and decisions that do not pair up: the banner stays as it was",
      control_denial_note(ac.ControlVerdict(matched_controls=["a", "b"], decisions=["deny"],
                                            guidance_by_control={"a": "x"}), OPTED_IN) == "")
check("a steer or observe verdict has no refusal text",
      control_denial_note(ac.ControlVerdict(matched_controls=["s"], decisions=["steer"],
                                            guidance_by_control={"s": "Rewrite."}), OPTED_IN) == ""
      and control_denial_note(None, OPTED_IN) == "" and control_denial_note(ac.ControlVerdict(), OPTED_IN) == "")

# A prompt block of a document turn keeps its document sentence; the Control's
# message comes after it.
out, _ = prompt_block(deny(), banner_note=_doc_note, theme=OPTED_IN)
check("opted in, document turn: banner, document sentence, the Control's message, then the urgent-help line",
      bool(_doc_note) and out["message"] == f"{PROMPT_BANNER} {_doc_note} {_WHY} {_HELP}", out["message"])

# The client-side transport keeps the message too (its Controls carry it in the definition).
_definition = {"enabled": True, "execution": "sdk", "scope": {"stages": ["post"], "step_types": ["llm"]},
               "condition": {"selector": {"path": "*"}, "evaluator": {
                   "name": "galileo.luna", "config": {"scorer": "x", "operator": "any"}}},
               "action": {"decision": "deny", "steering_context": {"message": "Not reliable enough to send."}}}
_c = ac.AgentControlClient()
with mock.patch.object(_c, "_load_controls", return_value=[{"id": 1, "name": "block-x", "definition": _definition}]), \
     mock.patch.object(_c, "_invoke_scorer", return_value=True):
    _local = _c._evaluate_client_side("q", "a", stage="post")
check("client-side execution: a deny's own message reaches the refusal as well",
      _local.decisions == ["deny"] and _local.denial_messages() == ["Not reliable enough to send."]
      and control_denial_note(_local, OPTED_IN) == "Not reliable enough to send."
      and control_denial_note(_local, "telecomchatbot") == "", str(_local))

# End to end through the nodes: the graph's refusal is the handler's, and the
# turn's theme decides whether the Control's message is in it.
_saved_client = node_mod.agent_control_client
try:
    class _Denier(_Recorder):
        def evaluate_prompt(self, *a, **k):
            self.calls.append(("pre", a, k))
            return deny()

        def evaluate_response(self, *a, **k):
            self.calls.append(("post", a, k))
            return deny(message="Figures from a restricted file are not shared.", name="block-restricted",
                        stage="post")

    node_mod.agent_control_client = _Denier()
    out, events = captured(lambda: node_mod.agent_control_prompt_node(
        base_state(theme=OPTED_IN, control_context=dict(FACTS))))
    check("prompt node, theme opted in: the refused user reads the Control's message",
          out["terminal"] is True and out["result"]["message"] == f"{PROMPT_BANNER} {_WHY} {_HELP}"
          and out["result"]["metadata"]["agent_control"]["control_messages"] == [_WHY],
          out["result"]["message"])
    out, events = captured(lambda: node_mod.agent_control_node(base_state(theme=OPTED_IN)))
    check("response node, theme opted in: the refused user reads the Control's message",
          out["terminal"] is True and out["result"]["message"]
          == f"{RESPONSE_BANNER} Figures from a restricted file are not shared. {_HELP}", out["result"]["message"])
    for _theme in EXISTING_THEMES:
        _help = THEMES[_theme].guardrails.urgent_help
        out, events = captured(lambda: node_mod.agent_control_prompt_node(
            base_state(theme=_theme, control_context=dict(FACTS))))
        _prompt_ok = (out["terminal"] is True and out["result"]["message"] == f"{PROMPT_BANNER} {_help}"
                      and "control_messages" not in out["result"]["metadata"]["agent_control"])
        _prompt_message = out["result"]["message"]
        out, events = captured(lambda: node_mod.agent_control_node(base_state(theme=_theme)))
        check(f"{_theme}: both nodes refuse with the 4.31.0 banner, without the Control's message",
              _prompt_ok and out["terminal"] is True and out["result"]["message"] == f"{RESPONSE_BANNER} {_help}"
              and "control_messages" not in out["result"]["metadata"]["agent_control"],
              f"{_prompt_message} | {out['result']['message']}")
finally:
    node_mod.agent_control_client = _saved_client
_registered.stop()
check("the opted-in theme was registered for this section only",
      OPTED_IN not in THEMES and shows_control_refusal(OPTED_IN) is False)

# ---- 5. the flat fields on the turn's governance event ------------------------
print("\n[5] flat Control outcome fields")
from backend.agents.nodes import defense as defense_mod  # noqa: E402
from backend.agents.nodes import governance as governance_mod  # noqa: E402
from backend.agents.nodes import nemo_rails  # noqa: E402
from backend.logging import log_schemas  # noqa: E402
from backend.services.nemo_guardrails import RailVerdict  # noqa: E402

FLAT = ("control_decision_pre", "control_decision_post", "controls_matched", "steer_outcome", "turn_outcome")
check("the schema names the five frozen fields", log_schemas.CONTROL_OUTCOME_KEYS == FLAT)


def flat(event):
    return {k: event.get(k) for k in FLAT}


V = ac.ControlVerdict
with mock.patch.object(settings, "galileo_agent_control_fail_open", True):
    _table = (
        ("no verdict", None, "not_run"),
        ("a clean verdict", V(), "allow"),
        ("an observe match", V(decisions=["observe"], matched_controls=["watch"]), "allow"),
        ("a steer", V(decisions=["steer"], matched_controls=["s"]), "steer"),
        ("a deny", V(decisions=["deny"], matched_controls=["d"]), "deny"),
        ("deny beside steer", V(decisions=["steer", "deny"], matched_controls=["s", "d"]), "deny"),
        ("an errored evaluation, released by fail-open", V(errored=True, error_message="timeout"), "error"),
        ("a steer whose rewrite failed", V(decisions=["steer"], matched_controls=["s"], errored=True), "error"),
        ("mixed-case actions from the server", V(decisions=["Deny"], matched_controls=["d"]), "deny"),
    )
    for _label, _verdict, _want in _table:
        check(f"stage_decision: {_label} -> {_want}", ac.stage_decision(_verdict) == _want,
              ac.stage_decision(_verdict))

check("control_outcome_fields: {} when neither stage ran", ac.control_outcome_fields(None, None) == {})
check("control_outcome_fields: response stage only (the galileo default)",
      ac.control_outcome_fields(None, V()) == {"control_decision_pre": "not_run", "control_decision_post": "allow",
                                               "controls_matched": "", "steer_outcome": ""})
check("control_outcome_fields: a prompt deny never reached the response stage",
      ac.control_outcome_fields(deny(), None) == {"control_decision_pre": "deny", "control_decision_post": "not_run",
                                                  "controls_matched": _CONTROL, "steer_outcome": ""})
_steered = V(decisions=["steer"], matched_controls=["steer-figures"], stage="post",
             steer={"attempts": 1, "outcome": "applied", "recheck_controls": [], "recheck_decisions": []})
check("control_outcome_fields: names from both stages, in order, comma-joined, each once",
      ac.control_outcome_fields(V(decisions=["observe"], matched_controls=["watch", "steer-figures"], stage="pre"),
                                _steered)
      == {"control_decision_pre": "allow", "control_decision_post": "steer",
          "controls_matched": "watch,steer-figures", "steer_outcome": "applied"})
for _raw, _want in (("applied", "applied"), ("unresolved", "unresolved"), ("unverified", "unverified"),
                    ("error", "error"), ("denied", "unresolved"), ("no_guidance", ""), ("", ""), ("made-up", "")):
    _v = V(decisions=["steer"], matched_controls=["s"], steer={"attempts": 1, "outcome": _raw})
    check(f"steer_outcome keeps to the contract's words: {_raw!r} -> {_want!r}",
          ac.control_outcome_fields(None, _v)["steer_outcome"] == _want)
check("all four values are plain strings (scalars for the trace metadata)",
      all(isinstance(v, str) for v in ac.control_outcome_fields(deny(), _steered).values()))

for _pre, _post, _blocked, _want in (
        ("allow", "allow", False, "allow"), ("allow", "not_run", False, "allow"), ("not_run", "allow", False, "allow"),
        ("allow", "steer", False, "steer"), ("steer", "allow", False, "steer"), ("allow", "error", False, "error"),
        ("error", "steer", False, "steer"), ("deny", "not_run", True, "block"), ("allow", "deny", True, "block"),
        ("allow", "allow", True, "block"), ("error", "not_run", True, "block"), ("allow", "deny", False, "block")):
    check(f"turn_outcome: pre={_pre} post={_post} policy_blocked={_blocked} -> {_want}",
          log_schemas.turn_outcome(_pre, _post, _blocked) == _want)


def build(**kw):
    return log_schemas.create_governance_log(operation_name="chat", request_model="m", conversation_id="s",
                                             session_id="s", input_messages=[{"role": "user", "content": "q"}],
                                             output_messages=[{"role": "assistant", "content": "a"}], **kw)


_bare = build()
check("an event that reports no Control stage has none of the five keys",
      not any(k in _bare for k in FLAT), str([k for k in FLAT if k in _bare]))
_ev = build(**ac.control_outcome_fields(V(stage="pre"), _steered))
check("an event with a Control stage carries all five, turn_outcome derived from the event",
      flat(_ev) == {"control_decision_pre": "allow", "control_decision_post": "steer",
                    "controls_matched": "steer-figures", "steer_outcome": "applied", "turn_outcome": "steer"},
      str(flat(_ev)))
check("the only keys that event gains are the five",
      set(_ev) - set(_bare) == set(FLAT), str(set(_ev) ^ set(_bare)))
_order = list(_ev)
check("the five scalars are written before input_messages and output_messages (Splunk's 5000-byte extraction)",
      max(_order.index(k) for k in FLAT) < _order.index("input_messages") < _order.index("output_messages"),
      str(_order[:20]))
check("a blocked event reads turn_outcome block whatever the Controls decided",
      build(policy_blocked=True, **ac.control_outcome_fields(V(stage="pre"), V()))["turn_outcome"] == "block")
check("empty strings survive (controls_matched and steer_outcome are '' rather than missing)",
      build(**ac.control_outcome_fields(None, V()))["controls_matched"] == ""
      and build(**ac.control_outcome_fields(None, V()))["steer_outcome"] == "")
check("an explicit turn_outcome is kept", build(control_decision_pre="allow", turn_outcome="block")["turn_outcome"]
      == "block")

# The governance node: the happy-path turn event.
_out, _events = captured(lambda: governance_mod.governance_node(base_state()))
check("governance node, toggle off (no verdicts): the event is unchanged, none of the five keys",
      len(chat_events(_events)) == 1 and not any(k in chat_events(_events)[0] for k in FLAT))
_out, _events = captured(lambda: governance_mod.governance_node(
    base_state(agent_control_prompt=V(stage="pre"), agent_control=V())))
check("governance node, both stages clean: allow / allow / allow",
      flat(chat_events(_events)[0]) == {"control_decision_pre": "allow", "control_decision_post": "allow",
                                        "controls_matched": "", "steer_outcome": "", "turn_outcome": "allow"},
      str(flat(chat_events(_events)[0])))
_out, _events = captured(lambda: governance_mod.governance_node(base_state(agent_control=_steered)))
_ev = chat_events(_events)[0]
check("governance node, a steered answer: not_run / steer, the Control named, applied, turn_outcome steer",
      flat(_ev) == {"control_decision_pre": "not_run", "control_decision_post": "steer",
                    "controls_matched": "steer-figures", "steer_outcome": "applied", "turn_outcome": "steer"},
      str(flat(_ev)))
check("governance node: guardrail_ids and the verdict array are what they were",
      _ev["guardrail_ids"] == ["galileo_agent_control"] and _ev["agent_control_verdicts"][0]["decisions"] == ["steer"]
      and _ev["policy_blocked"] is False)
with mock.patch.object(settings, "galileo_agent_control_fail_open", True):
    _out, _events = captured(lambda: governance_mod.governance_node(
        base_state(agent_control_prompt=V(stage="pre"), agent_control=V(errored=True, error_message="timeout"))))
check("governance node, a fail-open error: the stage reads error, never allow; turn_outcome error",
      flat(chat_events(_events)[0])["control_decision_post"] == "error"
      and flat(chat_events(_events)[0])["turn_outcome"] == "error", str(flat(chat_events(_events)[0])))

# The two Agent Control blocks.
_out, _events = prompt_block(deny())
check("prompt block: deny / not_run / block, at zero tokens",
      flat(chat_events(_events)[0]) == {"control_decision_pre": "deny", "control_decision_post": "not_run",
                                        "controls_matched": _CONTROL, "steer_outcome": "", "turn_outcome": "block"}
      and chat_events(_events)[0]["usage_total_tokens"] == 0, str(flat(chat_events(_events)[0])))
_post_deny = deny(message=None, name="block-restricted", stage="post")
_out, _events = response_block(_post_deny, prompt_verdict=V(stage="pre"))
check("response block: allow / deny / block, both stages on the one event",
      flat(chat_events(_events)[0]) == {"control_decision_pre": "allow", "control_decision_post": "deny",
                                        "controls_matched": "block-restricted", "steer_outcome": "",
                                        "turn_outcome": "block"}, str(flat(chat_events(_events)[0])))
_out, _events = response_block(_post_deny)
check("response block from the legacy engine (no prompt verdict): pre reads not_run",
      flat(chat_events(_events)[0])["control_decision_pre"] == "not_run")
_out, _events = response_block(_post_deny, prompt_verdict=V(stage="pre"),
                               governance_overrides={"workflow_name": "wf", "control_decision_pre": "allow"})
check("a caller's overrides beside the flat fields never collide as a duplicate keyword",
      chat_events(_events)[0]["workflow_name"] == "wf" and chat_events(_events)[0]["control_decision_post"] == "deny")
with mock.patch.object(settings, "galileo_agent_control_fail_open", False):
    _out, _events = prompt_block(V(errored=True, error_message="timeout", stage="pre"))
check("fail-closed error: the stage reads error and the turn reads block",
      flat(chat_events(_events)[0])["control_decision_pre"] == "error"
      and flat(chat_events(_events)[0])["turn_outcome"] == "block", str(flat(chat_events(_events)[0])))

# Through the nodes: a steer whose rewrite the re-check denies.
_saved_client = node_mod.agent_control_client
try:
    _steer = V(is_safe=False, decisions=["steer"], matched_controls=["steer-figures"],
               steering=["Describe the trend in words."])
    _recheck_deny = deny(message="Restricted figures are not shared.", name="block-restricted", stage="post")
    node_mod.agent_control_client = _Recorder(post_verdicts=[_steer, _recheck_deny])
    with mock.patch.object(node_mod, "invoke_agent", return_value=rewrite), \
         mock.patch.object(settings, "galileo_agent_control_steer_attempts", 1):
        _out, _events = captured(lambda: node_mod.agent_control_node(
            base_state(agent_trace=[], agent_control_prompt=V(stage="pre"))))
    _ev = chat_events(_events)[0]
    check("a rewrite the re-check denies: allow / deny / block, steer_outcome unresolved, raw outcome on the record",
          flat(_ev) == {"control_decision_pre": "allow", "control_decision_post": "deny",
                        "controls_matched": "block-restricted", "steer_outcome": "unresolved", "turn_outcome": "block"}
          and _ev["agent_control_verdicts"][-1]["steer"]["outcome"] == "denied", str(flat(_ev)))
    check("that block, on an existing theme, is the 4.31.0 banner without the Control's message",
          _out["result"]["message"]
          == f"{RESPONSE_BANNER} {THEMES['telecomchatbot'].guardrails.urgent_help}", _out["result"]["message"])
    node_mod.agent_control_client = _Recorder(post_verdicts=[_steer, _recheck_deny])
    with mock.patch.dict(THEMES, {OPTED_IN: _OPTED_IN_THEME}), \
         mock.patch.object(node_mod, "invoke_agent", return_value=rewrite), \
         mock.patch.object(settings, "galileo_agent_control_steer_attempts", 1):
        _out, _events = captured(lambda: node_mod.agent_control_node(
            base_state(theme=OPTED_IN, agent_trace=[], agent_control_prompt=V(stage="pre"))))
    check("that block, on a theme that opts in, shows the denying Control's message",
          _out["result"]["message"] == f"{RESPONSE_BANNER} Restricted figures are not shared. {_HELP}",
          _out["result"]["message"])
    node_mod.agent_control_client = _Denier()
    _out, _events = captured(lambda: node_mod.agent_control_prompt_node(base_state()))
    check("prompt node block: the event carries deny / not_run / block",
          flat(chat_events(_events)[0])["control_decision_pre"] == "deny"
          and flat(chat_events(_events)[0])["turn_outcome"] == "block")
finally:
    node_mod.agent_control_client = _saved_client

# A later guardrail's block is the turn's chat event: it reports the Control stages before it.
_out, _events = captured(lambda: nemo_rails._blocked_result(
    base_state(agent_control_prompt=V(stage="pre")), RailVerdict(is_safe=False, stage="input", rule_names=["self check"]),
    stage="input", input_messages=[]))
check("NeMo input-rail block after a clean prompt stage: allow / not_run / block",
      flat(chat_events(_events)[0]) == {"control_decision_pre": "allow", "control_decision_post": "not_run",
                                        "controls_matched": "", "steer_outcome": "", "turn_outcome": "block"}
      and chat_events(_events)[0]["guardrail_ids"] == ["nemo_guardrails"], str(flat(chat_events(_events)[0])))
_out, _events = captured(lambda: nemo_rails._blocked_result(
    base_state(), RailVerdict(is_safe=False, stage="input", rule_names=["self check"]), stage="input",
    input_messages=[]))
check("NeMo block with the Controls toggle off: none of the five keys",
      not any(k in chat_events(_events)[0] for k in FLAT))


class _Insp:
    def __init__(self, is_safe):
        self.is_safe, self.errored, self.should_block = is_safe, False, not is_safe
        self.severity, self.classifications, self.rule_names = "HIGH", [], ["PII"]
        self.attack_technique = self.event_id = self.explanation = self.error_message = None


class _Defense:
    is_configured = True

    def inspect_prompt(self, *a, **k):
        return _Insp(False)

    def inspect_response(self, *a, **k):
        return _Insp(False)


_saved_defense, _saved_enabled = defense_mod.ai_defense_client, settings.ai_defense_enabled
settings.ai_defense_enabled = True
try:
    defense_mod.ai_defense_client = _Defense()
    _out, _events = captured(lambda: defense_mod.response_defense_node(
        base_state(ai_defense_review=True, agent_control_prompt=V(stage="pre"), agent_control=_steered)))
    check("AI Defense response block after a steered answer: allow / steer, and the turn reads block",
          flat(chat_events(_events)[0]) == {"control_decision_pre": "allow", "control_decision_post": "steer",
                                            "controls_matched": "steer-figures", "steer_outcome": "applied",
                                            "turn_outcome": "block"}, str(flat(chat_events(_events)[0])))
    _out, _events = captured(lambda: defense_mod.prompt_defense_node(base_state(ai_defense_review=True)))
    check("AI Defense prompt block (before either Control stage): none of the five keys",
          len(chat_events(_events)) == 1 and not any(k in chat_events(_events)[0] for k in FLAT))
finally:
    defense_mod.ai_defense_client, settings.ai_defense_enabled = _saved_defense, _saved_enabled

# Mid-turn tool-call events take the identity overrides, never the outcome.
_over = state_mod.governance_identity_overrides(
    base_state(agent_control_prompt=V(stage="pre"), agent_control=_steered, workflow_name="wf", blueprint="bp"))
check("governance_identity_overrides (splatted into tool-call events) carries none of the five keys",
      not any(k in _over for k in FLAT) and _over.get("workflow_name") == "wf", str(_over))
check("control_turn_fields reads both verdicts from the state, {} with none",
      state_mod.control_turn_fields(base_state(agent_control_prompt=V(stage="pre"), agent_control=_steered))
      == ac.control_outcome_fields(V(stage="pre"), _steered) and state_mod.control_turn_fields(base_state()) == {})

# ---- 6. the trace metadata ---------------------------------------------------
print("\n[6] Agent Observability trace metadata")
import backend.agent_observability as ao  # noqa: E402

check("the five fields are registered for the trace metadata", set(FLAT) <= set(ao._GOVERNANCE_KEYS))


class _Trace:
    def __init__(self):
        self.calls = []

    def start_trace(self, **k):
        self.calls.append(("start_trace", k))
        return object()

    def __getattr__(self, name):
        if name == "add_control_span":      # keep the fake to the spans every SDK has
            raise AttributeError(name)
        return lambda **k: self.calls.append((name, k))


_out, _events = response_block(_post_deny, prompt_verdict=V(stage="pre"))
_lg = _Trace()
ao._build_turn(_lg, chat_events(_events)[0])
_metas = [k["metadata"] for n, k in _lg.calls if isinstance(k.get("metadata"), dict)]
check("a blocked turn's trace and every span carry the five fields as plain strings",
      len(_metas) >= 3 and all(m.get("control_decision_pre") == "allow" and m.get("control_decision_post") == "deny"
                               and m.get("controls_matched") == "block-restricted" and m.get("steer_outcome") == ""
                               and m.get("turn_outcome") == "block" for m in _metas)
      and all(isinstance(m[k], str) for m in _metas for k in FLAT), str(_metas[:1]))
_out, _events = captured(lambda: governance_mod.governance_node(base_state()))
_lg = _Trace()
ao._build_turn(_lg, chat_events(_events)[0])
check("a turn without a Control stage: the trace metadata gains nothing",
      all(not any(k in k2["metadata"] for k in FLAT) for n, k2 in _lg.calls if isinstance(k2.get("metadata"), dict)))

os.environ.pop("AGENT_CONTROL_API_KEY", None)
print(f"\n{'FAILED' if _fails else 'OK'}: {_fails} failure(s)")
raise SystemExit(1 if _fails else 0)
