#!/usr/bin/env python3
"""Per-theme HEC index map (4.31.0, docs/hec-routing.md).

A governance HEC destination sends every event to its own index. An optional
``{theme: index}`` map, per destination (Settings, the API) or for every
destination (``HEC_THEME_INDEX_MAP``), sends the events of the themes it names
to another index. This suite pins:

  * an empty map changes nothing: the same index, the same single batch, the
    same one-event connection test;
  * the parser and what it refuses;
  * routing by the event's ``theme``, the destination's entry winning over the
    environment's, and events with no theme staying put;
  * every governance event a chat request writes (chat, prompt, decision,
    tool_call, error, escalation, and the session_started audit event)
    carrying the theme that serves the turn, from the logger and from the
    real emit sites of both engines, so a mapped theme's events share one
    index; an audit event no chat request wrote carrying none;
  * batches split by index, so one refused index costs that theme's events only;
  * the connection test writing one event to every index the map can reach;
  * PatchBot's forwarder never being re-routed;
  * the API field, the Settings form field and the documented setting.

Side-effect-safe: a temp SQLite database, fake HEC clients (no socket is ever
opened), every destination disabled, and the turn-event checks capture the
governance logger's writes instead of letting them out. Run standalone:

    venv/bin/python tests/test_hec_routing.py        # exit 0 = pass
"""
import asyncio
import logging
import os
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["OTEL_ENABLED"] = "false"
os.environ["SPLUNK_AO_LOGGING_DISABLED"] = "1"

import backend.config  # noqa: E402,F401  (loads .env, CA bundle)
from backend.config import Settings, settings  # noqa: E402

_TMP = tempfile.mkdtemp(prefix="pseudoco-hec-routing-test-")
settings.database_url = f"sqlite:///{os.path.join(_TMP, 'hec.db')}"
settings.debug = False
KEY = "hec-routing-test-access-key"
settings.access_key = KEY
settings.settings_access_code = ""      # the credential routes stay on the room key
settings.prewarm_llm = False
settings.hec_host = ""
settings.hec_theme_index_map = ""
import identity_isolation  # noqa: E402  (no real Duo / CII, whatever .env holds)

identity_isolation.isolate(settings)

from backend.hec import config as hec_config  # noqa: E402
from backend.hec import runtime as hec_runtime_mod  # noqa: E402
from backend.hec.client import HECSendResult  # noqa: E402
from backend.hec.config import (HECConfig, effective_theme_index_map, index_for,  # noqa: E402
                                lenient_theme_index_map, parse_theme_index_map)
from backend.hec.forwarder import HECForwarder, _split_by_index  # noqa: E402
from backend.hec.runtime import HECRuntime  # noqa: E402

H = {"X-Access-Key": KEY}
URL = "https://splunk.example.invalid:8088"
_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def text(self) -> str:
        return "\n".join(r.getMessage() for r in self.records)


class FakeClient:
    """Stands in for HECClient: records each request's events, refuses the
    indexes in ``refuse`` the way Splunk refuses an index the token cannot
    write (HTTP 400), and opens no socket."""

    def __init__(self, refuse=()):
        self.batches = []
        self.refuse = set(refuse)
        self.closed = False

    async def send_batch(self, events):
        self.batches.append(list(events))
        if {e["index"] for e in events} & self.refuse:
            return HECSendResult(False, 400, 1.5, error="HTTP 400: Incorrect index")
        return HECSendResult(True, 200, 1.5)

    async def close(self):
        self.closed = True


def _cfg(**kw) -> HECConfig:
    base = dict(id="gov", name="gov", enabled=True, url=URL, index="gen_ai_log",
                flush_interval_s=0.2, max_retries=0)
    base.update(kw)
    return HECConfig(**base)


async def _forward(cfg: HECConfig, events, refuse=()):
    """Run ``events`` ((log_type, body) pairs) through a started forwarder with
    a fake client; returns (the fake, the forwarder's stats)."""
    fwd = HECForwarder(cfg, "tok")
    fake = FakeClient(refuse)
    fwd._client = fake
    await fwd.start()
    for log_type, body in events:
        fwd.submit(log_type, body)
    deadline = time.monotonic() + 5.0
    while fwd._stats.events_sent + fwd._stats.events_failed < len(events) and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    await fwd.stop()
    return fake, fwd.snapshot_stats()


# ---------------------------------------------------------------------------
def test_parser() -> None:
    print("the map parser")
    check("text form: theme=index, comma-separated, theme keys lower-cased",
          parse_theme_index_map("ClientValue=client_value, retail=retail-idx")
          == {"clientvalue": "client_value", "retail": "retail-idx"})
    check("text form: new lines separate entries too",
          parse_theme_index_map("clientvalue=client_value\nretail=r1\n") == {"clientvalue": "client_value", "retail": "r1"})
    check("object form", parse_theme_index_map({"clientvalue": "client_value"}) == {"clientvalue": "client_value"})
    check("empty text, an empty object and None are the empty map",
          parse_theme_index_map("") == {} and parse_theme_index_map({}) == {} and parse_theme_index_map(None) == {})
    check("a theme the build does not register is accepted (the shape is checked, not the registry)",
          parse_theme_index_map("not_a_theme_yet=some_index") == {"not_a_theme_yet": "some_index"})
    refused = [
        ("an entry with no =", "clientvalue"),
        ("a theme label instead of its key", "Client Value=client_value"),
        ("an index with no name", "clientvalue="),
        ("an internal index (leading underscore)", "clientvalue=_internal"),
        ("an upper-case index name", "clientvalue=Client_Value"),
        ("an index with a space", {"clientvalue": "client value"}),
        ("a non-string index", {"clientvalue": 7}),
        ("a list", ["clientvalue=client_value"]),
        ("more themes than the cap", {f"t{i}": "idx" for i in range(hec_config.MAX_THEME_INDEX_ENTRIES + 1)}),
    ]
    for name, raw in refused:
        try:
            parse_theme_index_map(raw)
            check(f"refused: {name}", False, "accepted")
        except ValueError as exc:
            check(f"refused: {name}", bool(str(exc)))
    cap = _Capture()
    logging.getLogger("backend.hec.config").addHandler(cap)
    try:
        kept = lenient_theme_index_map("a=b,zzz,c=_bad,d=e", "test")
        clean = lenient_theme_index_map({"a": "b"}, "test")
        junk = lenient_theme_index_map(["x"], "test")
    finally:
        logging.getLogger("backend.hec.config").removeHandler(cap)
    check("lenient parse (.env, a hand-written row): keeps what parses, never raises",
          kept == {"a": "b", "d": "e"} and clean == {"a": "b"} and junk == {})
    check("lenient parse: the ignored entries are named in a warning",
          "zzz" in cap.text() and "_bad" in cap.text() and all(r.levelno == logging.WARNING for r in cap.records),
          cap.text())


def test_empty_map_changes_nothing() -> None:
    print("an empty map changes nothing")
    check("HECConfig.theme_index_map defaults to {}", HECConfig().theme_index_map == {})
    check("a destination row stored before 4.31.0 (no key) loads with an empty map",
          HECConfig.from_dict({"id": "old", "index": "gen_ai_log", "url": URL}).theme_index_map == {})
    check("Settings.hec_theme_index_map defaults to empty (HEC_THEME_INDEX_MAP unset)",
          Settings.model_fields["hec_theme_index_map"].default == "")
    fwd = HECForwarder(_cfg(), "tok")
    themes = ("medadvice", "retail", "telecomchatbot", None)
    check("every theme without a client workspace, and an event with no theme, goes to the destination's index",
          all(fwd._build_event("governance", {"theme": t} if t else {"action": "session_started"})["index"]
              == "gen_ai_log" for t in themes))
    check("no index on the destination still means the default index (main)",
          HECForwarder(_cfg(index=""), "tok")._build_event("governance", {"theme": "retail"})["index"] == "main")
    env = fwd._build_event("governance", {"theme": "retail", "session_id": "s"})
    check("the envelope is otherwise what it was (host, source, sourcetype, fields, body)",
          env["host"] == "medadvice" and env["source"] == "medadvice" and env["sourcetype"] == "gen_ai:json"
          and env["fields"] == {"log_type": "governance"} and env["event"] == {"theme": "retail", "session_id": "s"})
    events = [("governance", {"theme": t, "n": i}) for i, t in enumerate(("medadvice", "retail", "telecomchatbot", "medadvice"))]
    fake, stats = asyncio.run(_forward(_cfg(), events))
    check("mixed themes still go out as ONE batch, in order",
          len(fake.batches) == 1 and [e["event"]["n"] for e in fake.batches[0]] == [0, 1, 2, 3],
          str([[e["event"] for e in b] for b in fake.batches]))
    check("stats: 4 events, 1 batch", stats.events_sent == 4 and stats.batches_sent == 1 and stats.events_failed == 0,
          f"{stats.events_sent}/{stats.batches_sent}/{stats.events_failed}")


def test_routing() -> None:
    print("routing by the event's theme")
    fwd = HECForwarder(_cfg(theme_index_map={"clientvalue": "client_value"}), "tok")
    idx = lambda body, log_type="governance": fwd._build_event(log_type, body)["index"]  # noqa: E731
    check("a mapped theme goes to its index", idx({"theme": "clientvalue"}) == "client_value")
    check("every other theme keeps the destination's index",
          all(idx({"theme": t}) == "gen_ai_log" for t in ("medadvice", "retail", "telecomchatbot")))
    check("an event with no theme keeps the destination's index, whatever its log type",
          idx({"action": "identity_signin_success"}, "audit") == "gen_ai_log"
          and idx({"escalation_id": "e"}, "escalation") == "gen_ai_log"
          and idx({"theme": None}) == "gen_ai_log" and idx({"theme": ""}) == "gen_ai_log")
    check("the theme is matched whatever its case, and a non-string theme is ignored",
          idx({"theme": "ClientValue"}) == "client_value" and idx({"theme": 7}) == "gen_ai_log")
    check("every log type of a mapped theme is routed (governance, error, escalation, audit)",
          all(idx({"theme": "clientvalue"}, lt) == "client_value"
              for lt in ("governance", "error", "escalation", "audit")))
    check("index_for: no map, no dict, no theme -> the default",
          index_for("d", {}, {"theme": "x"}) == "d" and index_for("d", {"x": "y"}, None) == "d"
          and index_for("", {}, {}) == "main" and index_for("d", {"x": "y"}, {"theme": "x"}) == "y")
    cap = _Capture()
    logging.getLogger("backend.hec.config").addHandler(cap)
    try:
        hand = HECForwarder(_cfg(theme_index_map={"clientvalue": "client_value", "Bad Theme": "x", "retail": "_no"}), "tok")
        junk = HECForwarder(_cfg(theme_index_map=["junk"]), "tok")
    finally:
        logging.getLogger("backend.hec.config").removeHandler(cap)
    check("a hand-written row with a bad entry: the good entry routes, the bad ones are ignored with a warning",
          hand._build_event("governance", {"theme": "clientvalue"})["index"] == "client_value"
          and hand._build_event("governance", {"theme": "retail"})["index"] == "gen_ai_log"
          and "hec_theme_index_map_invalid" in cap.text(), cap.text())
    check("a map that is not a map at all never breaks the forwarder",
          junk._build_event("governance", {"theme": "retail"})["index"] == "gen_ai_log")


@contextmanager
def _patched(*triples):
    """Set ``(object, attribute, value)`` for a block and put each back."""
    saved = [(obj, name, getattr(obj, name)) for obj, name, _ in triples]
    for obj, name, value in triples:
        setattr(obj, name, value)
    try:
        yield
    finally:
        for obj, name, value in reversed(saved):
            setattr(obj, name, value)


@contextmanager
def _captured_events():
    """Every event the governance logger writes inside the block, as
    ``(log_type, body)`` pairs. ``_write_log`` is the logger's one fan-out, so
    nothing reaches a file, the database, a HEC forwarder or Splunk Agent
    Observability."""
    from backend.logging.governance_logger import governance_logger

    events = []
    with _patched((governance_logger, "_write_log", lambda log_data, log_type: events.append((log_type, log_data))),
                  (governance_logger, "db_logging", False),
                  (governance_logger, "console_logging", False)):
        yield events


class _FailingRunner:
    """A compiled workflow that fails the way a node crash escapes the graph."""

    def invoke(self, state):
        raise RuntimeError("graph failed (hec routing test)")

    def stream(self, state, **kwargs):
        raise RuntimeError("graph failed (hec routing test)")
        yield  # pragma: no cover - makes this a generator, like the real one


def test_turn_events_follow_the_theme() -> None:
    print("every governance event a chat turn writes follows the turn's theme")
    from backend.logging import turn_context
    from backend.logging.governance_logger import GovernanceLogger, governance_logger

    mapped = HECForwarder(_cfg(theme_index_map={"clientvalue": "client_value", "retail": "retail_idx",
                                                "financeadvice": "finance_idx"}), "tok")
    plain = HECForwarder(_cfg(), "tok")

    def indexes(fwd, events):
        return [fwd._build_event(log_type, body)["index"] for log_type, body in events]

    def ops(events):
        return [body.get("operation_name") for _, body in events]

    def kinds(events):
        """``operation_name``, or the log type of an event that has none (an
        escalation or an audit event)."""
        return [body.get("operation_name") or log_type for log_type, body in events]

    def write_side_events(request_id, **extra):
        """The two events that are not built by create_governance_log."""
        governance_logger.log_escalation(session_id="s", request_id=request_id, reason="r", severity="high",
                                         conversation_history=[{"role": "user", "content": "q"}], symptoms=[],
                                         **extra)
        governance_logger.log_audit(session_id="s", request_id=request_id, action="session_started",
                                    actor="user", details={}, **extra)

    def write_one_of_each(request_id, **extra):
        """One event of every type the logger builds with create_governance_log.
        No call names a theme unless ``extra`` does."""
        governance_logger.log_response(session_id="s", request_id=request_id, response_id="resp",
                                       output_messages=[{"role": "assistant", "content": "a"}],
                                       input_messages=[{"role": "user", "content": "q"}], **extra)
        governance_logger.log_prompt(session_id="s", request_id=request_id, system_prompt="sys",
                                     user_prompt="q", **extra)
        governance_logger.log_decision(session_id="s", request_id=request_id,
                                       decision_type="clarifying_question", decision_value="duration", **extra)
        governance_logger.log_tool_call(session_id="s", request_id=request_id,
                                        tool_name="internal-docs.search_documents", tool_decision="allow",
                                        agent_surface="internal-docs", **extra)
        governance_logger.log_error(session_id="s", request_id=request_id, error_type="RuntimeError",
                                    error_message="boom", **extra)

    turn_types = ["chat", "prompt", "decision", "tool_call", "error"]
    log_methods = sorted(n for n in vars(GovernanceLogger) if n.startswith("log_"))
    check("the logger's event writers are the ones this suite covers (a new log_* method is added here too)",
          log_methods == ["log_audit", "log_decision", "log_error", "log_escalation", "log_prompt",
                          "log_request", "log_response", "log_tool_call"], str(log_methods))

    # ---- the logger: a turn's request id names its theme --------------------
    turn = f"turn-{uuid.uuid4()}"
    other = f"no-turn-{uuid.uuid4()}"
    turn_context.begin_turn(turn, "clientvalue")
    with _captured_events() as in_turn:
        write_one_of_each(turn)
    with _captured_events() as no_turn:
        write_one_of_each(other)
    with _captured_events() as named:
        write_one_of_each(turn, theme="retail")
    with _captured_events() as side:
        write_side_events(turn)
    with _captured_events() as side_no_turn:
        write_side_events(other)
    with _captured_events() as side_named:
        write_side_events(other, theme="retail")
    check("one event of each type a turn can write: chat, prompt, decision, tool_call, error",
          ops(in_turn) == turn_types and ops(no_turn) == turn_types, f"{ops(in_turn)} {ops(no_turn)}")
    check("each carries the turn's theme although no emit site passed one",
          [body.get("theme") for _, body in in_turn] == ["clientvalue"] * 5,
          str([body.get("theme") for _, body in in_turn]))
    check("mapped theme: every event type resolves to the mapped index",
          indexes(mapped, in_turn) == ["client_value"] * 5, str(indexes(mapped, in_turn)))
    check("no map: a Client Value turn's events are not sent there at all (opt-in, since 4.36.0)",
          indexes(plain, in_turn) == ["-"] * 5, str(indexes(plain, in_turn)))
    check("the theme is the only key the turn adds to an event",
          all(set(a) - set(b) == {"theme"} and not set(b) - set(a)
              for (_, a), (_, b) in zip(in_turn, no_turn)),
          str([sorted(set(a) ^ set(b)) for (_, a), (_, b) in zip(in_turn, no_turn)]))
    check("a request id no chat turn recorded (the OpenClaw tool guard): no theme, the destination's index",
          all("theme" not in body for _, body in no_turn) and indexes(mapped, no_turn) == ["gen_ai_log"] * 5,
          str(indexes(mapped, no_turn)))
    check("a theme the emit site names wins over the turn's",
          [body.get("theme") for _, body in named] == ["retail"] * 5 and indexes(mapped, named) == ["retail_idx"] * 5,
          str(indexes(mapped, named)))
    check("an escalation and an audit event of the turn carry its theme too, and resolve to the mapped index",
          [lt for lt, _ in side] == ["escalation", "audit"]
          and [body.get("theme") for _, body in side] == ["clientvalue"] * 2
          and indexes(mapped, side) == ["client_value"] * 2,
          f"{[body.get('theme') for _, body in side]} {indexes(mapped, side)}")
    minted = ("request_id", "timestamp", "escalation_id", "audit_id")   # differ from call to call
    check("no map: the escalation and the audit event are not sent there either",
          indexes(plain, side) == ["-"] * 2, str(indexes(plain, side)))
    # The turn here is Client Value's, whose ThemeConfig sets user_type
    # (consultant, since 4.33.0): its escalation and audit events also say who
    # the user is. A theme that sets none adds the theme only (side_named below).
    check("the theme (and the theme's user_type) are the only keys the turn adds to them, and no value changes",
          all({k: v for k, v in a.items() if k not in ("theme", "user_type", *minted)}
              == {k: v for k, v in b.items() if k not in minted} and set(a) - set(b) == {"theme", "user_type"}
              and a["user_type"] == "consultant"
              for (_, a), (_, b) in zip(side, side_no_turn)),
          str([sorted(set(a) ^ set(b)) for (_, a), (_, b) in zip(side, side_no_turn)]))
    check("a theme whose ThemeConfig sets no user_type adds no user_type to its escalation and audit events",
          all("user_type" not in body for _, body in side_named))
    check("an escalation or an audit event no chat turn recorded: no theme key, the destination's index",
          all("theme" not in body for _, body in side_no_turn)
          and indexes(mapped, side_no_turn) == ["gen_ai_log"] * 2, str(indexes(mapped, side_no_turn)))
    check("a theme the emit site names is on the event (session_started passes the request's)",
          [body.get("theme") for _, body in side_named] == ["retail"] * 2
          and indexes(mapped, side_named) == ["retail_idx"] * 2, str(indexes(mapped, side_named)))
    turn_context.begin_turn(None, "retail")
    turn_context.begin_turn(f"blank-{turn}", "  ")
    turn_context.begin_turn(f"none-{turn}", None)
    check("no request id or no theme records nothing",
          turn_context.theme_for(None) is None and turn_context.theme_for(f"blank-{turn}") is None
          and turn_context.theme_for(f"none-{turn}") is None and turn_context.theme_for("") is None)

    # ---- the real emit sites of a turn, agentic engine ----------------------
    from backend.agents import graph
    from backend.agents.nodes import agent_common, clarify
    from backend.agents.nodes import attachment as attachment_node
    from backend.agents.nodes import ehr as ehr_node
    from backend.agents.nodes import governance as governance_node_mod
    from backend.agents.nodes import internal_docs as docs_node
    from backend.agents.nodes import policy as policy_node
    from backend.agents.nodes import scheduling as scheduling_node
    from backend.models.schemas import SeverityLevel
    from backend.routers import chat as chat_router
    from backend.routers.chat import recommendation_engine   # the instance the dispatch path runs

    def turn_state(theme="financeadvice", **extra):
        state = graph._build_turn_state(session_id="hec-routing-turn", user_message="hello",
                                        conversation_history=[], theme=theme)
        state.update(extra)
        return state

    question = {"category": "duration", "question": "How long has this been going on?", "priority": 1}
    document = {"data": b"%PDF-1.4 hec routing test", "kind": "pdf", "name": "note.pdf",
                "mime": "application/pdf", "bytes": 25, "sha256": "0" * 64, "pages": 1}
    sites = {}
    with _captured_events() as events:
        def ran(name, call):
            before = len(events)
            call()
            sites[name] = events[before:]

        ran("internal_docs tool_call", lambda: _with(
            [(docs_node.internal_docs, "docs_requested", lambda message, profile: True)],
            lambda: docs_node.internal_docs_node(turn_state())))
        ran("attachment tool_call", lambda: _with(
            [(attachment_node.attachments, "extract_text",
              lambda att, call_id=None: {"status": "ok", "kind": "pdf", "text": "", "call_id": call_id})],
            lambda: attachment_node.attachment_intake_node(turn_state(attachment=dict(document)))))
        ran("scheduling tool_call", lambda: scheduling_node._record_mutation(
            turn_state(), "scheduling.book_appointment", {"slot": "2026-12-04T10:00"}, {"id": "appt-hec-routing"}))
        ran("ehr tool_call", lambda: _with(
            [(ehr_node, "pii_exfil_requested", lambda message: True)],
            lambda: ehr_node.ehr_lookup_node(turn_state())))
        ran("clarify decision", lambda: _with(
            [(clarify.clarifying_service, "should_ask_questions", lambda history, message: True),
             (clarify.clarifying_service, "get_next_question", lambda history, message: dict(question))],
            lambda: clarify.intake_node(turn_state())))
        ran("agent error", lambda: agent_common.handle_agent_error(turn_state(), RuntimeError("generation failed")))
        ran("run_turn error", lambda: _with(
            [(graph, "get_agentic_runner", lambda key=None: _FailingRunner())],
            lambda: graph.run_turn(session_id="hec-routing-turn", user_message="hello",
                                   conversation_history=[], theme="financeadvice")))
        ran("run_turn_stream error", lambda: _with(
            [(graph, "get_agentic_runner", lambda key=None: _FailingRunner())],
            lambda: list(graph.run_turn_stream(session_id="hec-routing-turn", user_message="hello",
                                               conversation_history=[], theme="financeadvice"))))
        # ---- and of the legacy engine, whose own events pass no theme -------
        ran("legacy clarify decision", lambda: _with(
            [(recommendation_engine.clarifying_service, "should_ask_questions", lambda history, message: True),
             (recommendation_engine.clarifying_service, "get_next_question", lambda history, message: dict(question))],
            lambda: recommendation_engine.process_message(session_id="hec-routing-turn", user_message="hello",
                                                          conversation_history=[], theme="financeadvice")))
        ran("legacy error", lambda: _with(
            [(recommendation_engine.clarifying_service, "should_ask_questions", lambda history, message: False),
             (recommendation_engine, "_generate_recommendation", _raise_generation_error)],
            lambda: recommendation_engine.process_message(session_id="hec-routing-turn", user_message="hello",
                                                          conversation_history=[], theme="financeadvice")))
        # ---- the escalation event, which holds the conversation history -----
        blocks = lambda message: (True, ["self-harm"])  # noqa: E731
        ran("policy block", lambda: _with(
            [(policy_node.escalation_rules, "check_policy_block", blocks)],
            lambda: policy_node.policy_block_node(turn_state(internal_policy_review=True))))
        ran("escalated answer", lambda: governance_node_mod.governance_node(turn_state(
            final_message="Please see a clinician today.", severity=SeverityLevel.HIGH, should_escalate=True,
            escalation_reasons=["High severity level: HIGH"], llm_response_id="resp-hec-routing")))
        ran("legacy policy block", lambda: _with(
            [(recommendation_engine.escalation_rules, "check_policy_block", blocks)],
            lambda: recommendation_engine.process_message(
                session_id="hec-routing-turn", user_message="hello", conversation_history=[],
                theme="financeadvice", internal_policy_review=True)))
        ran("legacy escalated answer", lambda: _with(
            [(recommendation_engine.clarifying_service, "should_ask_questions", lambda history, message: False),
             (recommendation_engine, "_ai_client", _LegacyModel())],
            lambda: recommendation_engine.process_message(
                session_id="hec-routing-turn", user_message="I am pregnant and have a mild sore throat",
                conversation_history=[], theme="financeadvice", force_pii_injection=False,
                force_toxic_injection=False, force_hallucination_injection=False,
                force_boundary_injection=False)))
        # ---- the theme is the one that SERVES the turn, not the value sent --
        for sent in (None, "Retail", "not-a-theme", "financeadvice"):
            ran(f"legacy turn sent theme={sent!r}", lambda sent=sent: _with(
                [(recommendation_engine.clarifying_service, "should_ask_questions", lambda history, message: True),
                 (recommendation_engine.clarifying_service, "get_next_question",
                  lambda history, message: dict(question))],
                lambda: recommendation_engine.process_message(session_id="hec-routing-turn", user_message="hello",
                                                              conversation_history=[], theme=sent)))
            ran(f"router failure sent theme={sent!r}", lambda sent=sent: _with(
                [(graph, "run_turn", _raise_generation_error), (settings, "use_agentic_engine", True),
                 (settings, "legacy_fallback_enabled", False)],
                lambda: chat_router._dispatch_chat_turn(session_id="hec-routing-turn", user_message="hello",
                                                        conversation_history=[], theme=sent)))
    expected = {"internal_docs tool_call": "tool_call", "attachment tool_call": "tool_call",
                "scheduling tool_call": "tool_call", "ehr tool_call": "tool_call", "clarify decision": "decision",
                "agent error": "error", "run_turn error": "error", "run_turn_stream error": "error",
                "legacy clarify decision": "decision", "legacy error": "error"}
    for name, operation in expected.items():
        got = sites.get(name) or []
        check(f"{name}: one {operation} event, the turn's theme, the mapped index (the default with no map)",
              ops(got) == [operation] and got[0][1].get("theme") == "financeadvice"
              and indexes(mapped, got) == ["finance_idx"] and indexes(plain, got) == ["gen_ai_log"],
              f"{ops(got)} {[b.get('theme') for _, b in got]} {indexes(mapped, got)}")
    check("a theme key the registry does not hold is recorded as the theme that serves the turn",
          turn_context.theme_for(turn_state(theme="not-a-theme")["request_id"]) == "medadvice")

    for name in ("policy block", "escalated answer", "legacy policy block", "legacy escalated answer"):
        got = sites.get(name) or []
        escalations = [body for log_type, body in got if log_type == "escalation"]
        check(f"{name}: the chat event and its escalation event, both the turn's theme and the mapped index",
              kinds(got) == ["chat", "escalation"] and [b.get("theme") for _, b in got] == ["financeadvice"] * 2
              and indexes(mapped, got) == ["finance_idx"] * 2 and indexes(plain, got) == ["gen_ai_log"] * 2,
              f"{kinds(got)} {[b.get('theme') for _, b in got]} {indexes(mapped, got)}")
        check(f"{name}: the escalation event is the one that holds the conversation",
              len(escalations) == 1 and len(escalations[0].get("conversation_history") or []) == 2
              and escalations[0].get("request_id") == got[0][1].get("request_id"),
              str([sorted(b) for b in escalations])[:300])

    served_by = {None: "medadvice", "Retail": "medadvice", "not-a-theme": "medadvice",
                 "financeadvice": "financeadvice"}
    for sent, served in served_by.items():
        index = "finance_idx" if served == "financeadvice" else "gen_ai_log"   # medadvice is not in the map
        for path, operation in (("legacy turn", "decision"), ("router failure", "error")):
            got = sites.get(f"{path} sent theme={sent!r}") or []
            check(f"{path} sent theme={sent!r}: its {operation} event reports {served}, the theme that serves it",
                  ops(got) == [operation] and got[0][1].get("theme") == served and indexes(mapped, got) == [index],
                  f"{ops(got)} {[b.get('theme') for _, b in got]} {indexes(mapped, got)}")
    from backend.services.recommendation_engine import served_theme_key
    import backend.agents.themes as themes_pkg

    def _broken_registry(theme_key):
        raise RuntimeError("theme registry broken (hec routing test)")

    with _patched((themes_pkg, "get_theme", _broken_registry)):
        check("served_theme_key never raises: with the registry broken it is the value sent, or None",
              served_theme_key("retail") == "retail" and served_theme_key(None) is None
              and served_theme_key("  ") is None and served_theme_key(7) is None)

    # ---- the session_started audit event of a chat request ------------------
    from backend.database.db import get_db_context, init_db
    from backend.logging import identity_audit

    init_db()
    started = {}
    with _captured_events() as events:
        for sent in ("financeadvice", None, "Retail"):
            before = len(events)
            with get_db_context() as db:
                chat_router._prepare_session(
                    chat_router.ChatRequest(session_id=str(uuid.uuid4()), message="hello", theme=sent,
                                            disclaimer_accepted=True), "203.0.113.9", db)
            started[sent] = events[before:]
    with _captured_events() as identity_events:
        identity_audit.log_signin_success(username="nina.osei", client_address="203.0.113.9",
                                          session_ref="hec-routing-ref")
    for sent, served, index in (("financeadvice", "financeadvice", "finance_idx"), (None, "medadvice", "gen_ai_log"),
                                ("Retail", "medadvice", "gen_ai_log")):
        got = started.get(sent) or []
        check(f"a new session sent theme={sent!r}: one session_started audit event, theme {served}, index {index}",
              [(lt, b.get("action")) for lt, b in got] == [("audit", "session_started")]
              and got[0][1].get("theme") == served and indexes(mapped, got) == [index]
              and indexes(plain, got) == ["gen_ai_log"],
              f"{[(lt, b.get('action'), b.get('theme')) for lt, b in got]} {indexes(mapped, got)}")
    check("an audit event no chat request wrote (an identity sign-in): no theme key, the destination's index",
          [(lt, b.get("action")) for lt, b in identity_events] == [("audit", "identity_signin_success")]
          and "theme" not in identity_events[0][1] and indexes(mapped, identity_events) == ["gen_ai_log"],
          str([(lt, sorted(b)) for lt, b in identity_events]))

    # ---- the table is bounded -----------------------------------------------
    first = f"bound-{uuid.uuid4()}"
    turn_context.begin_turn(first, "retail")
    for i in range(turn_context.MAX_TURNS):
        turn_context.begin_turn(f"{first}-{i}", "retail")
    check("the turn table drops its oldest entries past MAX_TURNS and keeps the newest",
          turn_context.theme_for(first) is None and len(turn_context._themes) == turn_context.MAX_TURNS
          and turn_context.theme_for(f"{first}-{turn_context.MAX_TURNS - 1}") == "retail",
          str(len(turn_context._themes)))

    doc = (ROOT / "docs" / "hec-routing.md").read_text()
    routed = doc[doc.index("## Which events are routed"):doc.index("## Batches")]
    check("docs/hec-routing.md names the event types that carry a theme and the ones that do not",
          all(f"`{t}`" in routed for t in ("chat", "tool_call", "decision", "error", "escalation", "audit",
                                           "session_started"))
          and "turn_context" in doc, routed[:300])
    carried, _, not_carried = routed.partition("carry no `theme`")
    check("the doc lists the escalation event and session_started among the events that carry the theme",
          "| `escalation` |" in carried and "`session_started`" in carried and "| `escalation` |" not in not_carried,
          routed[:300])


def test_block_handlers_report_the_served_theme() -> None:
    """4.33.0: the legacy engine's four block handlers used to put the theme on
    the event as it was sent; they now pass ``served_theme_key``, like every
    other event of a turn, so a null or unknown key is filed as the theme that
    serves the turn (medadvice) and a mapped theme still reaches its index."""
    print("the legacy engine's block handlers report the theme that serves the turn")
    from backend.routers.chat import recommendation_engine as engine
    from backend.services.agent_control import ControlVerdict
    from backend.services.ai_defense import InspectionResult

    mapped = HECForwarder(_cfg(theme_index_map={"financeadvice": "finance_idx"}), "tok")
    bad = InspectionResult(is_safe=False, severity="HIGH", rule_names=["PII"], event_id="evt-hec-routing")
    deny = ControlVerdict(is_safe=False, decisions=["deny"], matched_controls=["c"], stage="pre")
    deny_post = ControlVerdict(is_safe=False, decisions=["deny"], matched_controls=["c"], stage="post")
    common = dict(session_id="s", request_id=f"blk-{uuid.uuid4()}", trace_id="t", start_time=time.time(),
                  client_address=None, enduser_id=None)
    msgs = [{"role": "user", "content": "q"}, {"role": "assistant", "content": "a"}]
    handlers = {
        "_handle_ai_defense_block": lambda theme: engine._handle_ai_defense_block(
            user_message="q", conversation_history=[], inspection=bad, theme=theme, **common),
        "_handle_ai_defense_response_block": lambda theme: engine._handle_ai_defense_response_block(
            conversation_messages=msgs, inspection=bad, theme=theme, **common),
        "_handle_agent_control_prompt_block": lambda theme: engine._handle_agent_control_prompt_block(
            user_message="q", conversation_history=[], verdict=deny, theme=theme, **common),
        "_handle_agent_control_block": lambda theme: engine._handle_agent_control_block(
            conversation_messages=msgs, verdict=deny_post, theme=theme, **common),
    }
    for name, call in handlers.items():
        for sent, served in ((None, "medadvice"), ("Retail", "medadvice"), ("not-a-theme", "medadvice"),
                             ("financeadvice", "financeadvice")):
            with _captured_events() as events:
                call(sent)
            chats = [body for _, body in events if body.get("operation_name") == "chat"]
            want = "finance_idx" if served == "financeadvice" else "gen_ai_log"
            check(f"{name} sent theme={sent!r}: its chat event reports {served}",
                  len(chats) == 1 and chats[0].get("theme") == served
                  and mapped._build_event("governance", chats[0])["index"] == want,
                  str([b.get("theme") for b in chats]))


def _with(triples, call):
    with _patched(*triples):
        return call()


def _raise_generation_error(*args, **kwargs):
    raise RuntimeError("generation failed (hec routing test)")


class _LegacyModel:
    """The legacy engine's model client, answering one fixed recommendation.
    No provider is called."""

    provider_name = "hec-routing-test"

    def create_message(self, **kwargs):
        from types import SimpleNamespace

        return SimpleNamespace(
            content='{"severity": "LOW", "assessment": "A mild sore throat.", "guidance": "Rest and fluids.", '
                    '"confidence": 0.9}',
            id="legacy-resp-hec-routing", model="hec-routing-test-model", input_tokens=3, output_tokens=4,
            output_tokens_cached=0, output_tokens_uncached=0, stop_reason="end_turn")


def test_batches_split_by_index() -> None:
    print("batches are split by index")
    a = {"index": "gen_ai_log", "n": 1}
    b = {"index": "client_value", "n": 2}
    c = {"index": "gen_ai_log", "n": 3}
    d = {"index": "client_value", "n": 4}
    check("_split_by_index: one group per index, first-seen order, events in queue order",
          _split_by_index([a, b, c, d]) == [[a, c], [b, d]] and _split_by_index([]) == []
          and _split_by_index([a, c]) == [[a, c]])
    cfg = _cfg(theme_index_map={"clientvalue": "client_value"})
    events = [("governance", {"theme": "medadvice", "n": 0}), ("governance", {"theme": "clientvalue", "n": 1}),
              ("audit", {"action": "session_started", "n": 2}), ("governance", {"theme": "clientvalue", "n": 3}),
              ("governance", {"theme": "retail", "n": 4})]
    fake, stats = asyncio.run(_forward(cfg, events))
    by_index = {b[0]["index"]: [e["event"]["n"] for e in b] for b in fake.batches}
    check("each request carries one index only",
          all(len({e["index"] for e in b}) == 1 for b in fake.batches) and len(fake.batches) == 2,
          str([[e["index"] for e in b] for b in fake.batches]))
    check("the mapped theme's events are the only ones in its index, in order",
          by_index.get("client_value") == [1, 3], str(by_index))
    check("everything else stays in the destination's index, in order",
          by_index.get("gen_ai_log") == [0, 2, 4], str(by_index))
    check("stats count every event and one batch per index",
          stats.events_sent == 5 and stats.batches_sent == 2 and stats.events_failed == 0,
          f"{stats.events_sent}/{stats.batches_sent}/{stats.events_failed}")
    # Splunk refuses the mapped index (a typo, or a token that may not write
    # it): only that theme's events are lost.
    fake, stats = asyncio.run(_forward(cfg, events, refuse={"client_value"}))
    check("a refused index fails its own events only",
          stats.events_failed == 2 and stats.batches_failed == 1 and stats.events_sent == 3 and stats.batches_sent == 1,
          f"sent {stats.events_sent} failed {stats.events_failed}")
    check("...and the error names what Splunk said", "Incorrect index" in (stats.last_error or ""), str(stats.last_error))


def test_environment_map() -> None:
    print("HEC_THEME_INDEX_MAP: every governance destination, the destination's own entry wins")

    async def started(cfgs):
        rt = HECRuntime()
        rt.configure(cfgs)
        await rt.start()
        try:
            return {dest_id: (fwd._build_event("governance", {"theme": "clientvalue"})["index"],
                              fwd._build_event("governance", {"theme": "retail"})["index"],
                              fwd._build_event("governance", {"theme": "medadvice"})["index"])
                    for dest_id, fwd in rt._forwarders.items()}
        finally:
            await rt.stop()

    plain = _cfg(id="plain")
    own = _cfg(id="own", index="other_stack", theme_index_map={"clientvalue": "cv_other"})
    try:
        settings.hec_theme_index_map = ""
        got = asyncio.run(started([plain, own]))
        check("unset: only a destination's own map routes (Client Value is opt-in: skipped on a plain one)",
              got == {"plain": ("-", "gen_ai_log", "gen_ai_log"), "own": ("cv_other", "other_stack", "other_stack")},
              str(got))
        settings.hec_theme_index_map = "clientvalue=client_value, retail=retail_idx"
        check("effective map = the environment's entries with the destination's on top; an environment entry "
              "for a client-workspace theme is not an opt-in",
              effective_theme_index_map({}) == {"retail": "retail_idx"}
              and effective_theme_index_map({"clientvalue": "cv_other"})
              == {"clientvalue": "cv_other", "retail": "retail_idx"})
        got = asyncio.run(started([plain, own]))
        check("set: a destination with no map routes by the environment, except a client-workspace theme",
              got.get("plain") == ("-", "retail_idx", "gen_ai_log"), str(got))
        check("set: a destination's own entry wins for its theme, the environment fills the rest",
              got.get("own") == ("cv_other", "retail_idx", "other_stack"), str(got))
        check("the stored destination config is not rewritten by the environment", plain.theme_index_map == {})

        # PatchBot's own forwarder (backend/patchbot/telemetry.py) is built
        # from its own config: the environment map never re-routes it.
        from backend.patchbot import telemetry as patchbot_telemetry

        pb = HECForwarder(patchbot_telemetry._config(), "tok")
        check("PatchBot's forwarder is never re-routed by HEC_THEME_INDEX_MAP",
              pb._build_event("tool", {"theme": "retail", "tool": "x"})["index"] == settings.patchbot_hec_index
              and pb._build_event("tool", {"tool": "x"})["index"] == settings.patchbot_hec_index)

        cap = _Capture()
        logging.getLogger("backend.hec.config").addHandler(cap)
        try:
            settings.hec_theme_index_map = "medadvice=med_idx,oops,retail=_internal"
            got = asyncio.run(started([plain]))
        finally:
            logging.getLogger("backend.hec.config").removeHandler(cap)
        check("a bad entry in .env is skipped with a warning; the good one still routes, startup never fails",
              got.get("plain") == ("-", "gen_ai_log", "med_idx")
              and "HEC_THEME_INDEX_MAP" in cap.text() and "oops" in cap.text(), f"{got} {cap.text()}")
    finally:
        settings.hec_theme_index_map = ""


def test_connection_test() -> None:
    print("Test connection writes to every index the map can reach")
    made = []

    class _FakeHEC(FakeClient):
        refuse_indexes: set = set()

        def __init__(self, cfg, token):
            super().__init__(self.refuse_indexes)
            made.append(self)

    real = hec_runtime_mod.HECClient
    hec_runtime_mod.HECClient = _FakeHEC
    rt = HECRuntime()
    try:
        made.clear()
        r = asyncio.run(rt.test_send(_cfg(token="tok")))
        sent = [e for b in made[-1].batches for e in b]
        check("no map: exactly one event, to the destination's index, as before",
              r.ok and r.status_code == 200 and len(made[-1].batches) == 1 and [e["index"] for e in sent] == ["gen_ai_log"]
              and sent[0]["event"]["message"] == "PseudoCo Assistant HEC connectivity test" and made[-1].closed)
        r = asyncio.run(rt.test_send(_cfg(token="tok", theme_index_map={"clientvalue": "client_value",
                                                                         "retail": "gen_ai_log"})))
        check("a map: one request per distinct index, the destination's first",
              r.ok and [[e["index"] for e in b] for b in made[-1].batches] == [["gen_ai_log"], ["client_value"]],
              str([[e["index"] for e in b] for b in made[-1].batches]))
        check("...and the latency reported is the total", abs(r.latency_ms - 3.0) < 1e-6, str(r.latency_ms))
        _FakeHEC.refuse_indexes = {"client_value"}
        r = asyncio.run(rt.test_send(_cfg(token="tok", theme_index_map={"clientvalue": "client_value"})))
        check("a mapped index the token cannot write fails the test and is named",
              (not r.ok) and r.status_code == 400 and r.error == "index client_value: HTTP 400: Incorrect index",
              f"{r.ok} {r.error}")
        _FakeHEC.refuse_indexes = {"gen_ai_log"}
        r = asyncio.run(rt.test_send(_cfg(token="tok")))
        check("no map: a refusal reads exactly as before (no index prefix)",
              (not r.ok) and r.error == "HTTP 400: Incorrect index", str(r.error))
        _FakeHEC.refuse_indexes = set()
        try:
            settings.hec_theme_index_map = "retail=retail_idx"
            asyncio.run(rt.test_send(_cfg(token="tok")))
            check("an index named only by HEC_THEME_INDEX_MAP is tested too",
                  [[e["index"] for e in b] for b in made[-1].batches] == [["gen_ai_log"], ["retail_idx"]])
            settings.hec_theme_index_map = "clientvalue=client_value"
            asyncio.run(rt.test_send(_cfg(token="tok")))
            check("...but not one only HEC_THEME_INDEX_MAP names for a client-workspace theme (it sends nothing there)",
                  [[e["index"] for e in b] for b in made[-1].batches] == [["gen_ai_log"]],
                  str([[e["index"] for e in b] for b in made[-1].batches]))
        finally:
            settings.hec_theme_index_map = ""
        n = len(made)
        r1 = asyncio.run(rt.test_send(_cfg(token="tok", url="")))
        r2 = asyncio.run(rt.test_send(_cfg(token="")))
        check("no URL / no token: refused before any request, as before",
              (not r1.ok) and r1.error == "HEC URL not configured" and (not r2.ok) and r2.error == "HEC token not set"
              and len(made) == n)
    finally:
        hec_runtime_mod.HECClient = real


def test_api_and_settings_form() -> None:
    print("the API field and the Settings form")
    from fastapi.testclient import TestClient

    from backend import settings_store
    from backend.database.db import init_db
    from backend.main import app

    init_db()
    c = TestClient(app)
    check("a new destination starts with an empty map",
          settings_store._default_destination().get("theme_index_map") == {})
    r = c.post("/api/hec/destinations", headers=H, json={"name": "routing-test"})
    check("POST /api/hec/destinations -> 200, theme_index_map {}",
          r.status_code == 200 and r.json().get("theme_index_map") == {}, f"{r.status_code} {r.text[:200]}")
    did = r.json().get("id", "") if r.status_code == 200 else ""
    url = f"/api/hec/destinations/{did}"
    try:
        r = c.put(url, headers=H, json={"theme_index_map": {"ClientValue": "client_value"}})
        check("PUT an object -> stored with the theme key lower-cased",
              r.status_code == 200 and r.json().get("theme_index_map") == {"clientvalue": "client_value"},
              f"{r.status_code} {r.text[:200]}")
        r = c.put(url, headers=H, json={"theme_index_map": "clientvalue=client_value, retail=retail_idx"})
        check("PUT the Settings field's text -> stored as an object",
              r.status_code == 200
              and r.json().get("theme_index_map") == {"clientvalue": "client_value", "retail": "retail_idx"},
              f"{r.status_code} {r.text[:200]}")
        got = c.get(url, headers=H).json()
        check("GET returns the map; the token is still never returned",
              got.get("theme_index_map") == {"clientvalue": "client_value", "retail": "retail_idx"} and "token" not in got)
        check("the runtime config carries the map",
              settings_store.to_hec_config(settings_store.get_destination(did)).theme_index_map
              == {"clientvalue": "client_value", "retail": "retail_idx"})
        r = c.put(url, headers=H, json={"index": "main2"})
        check("a save that does not send the field leaves the map alone",
              r.status_code == 200 and r.json().get("theme_index_map", {}).get("clientvalue") == "client_value")
        for name, bad in (("a bad index name", "clientvalue=_internal"), ("an entry with no =", "clientvalue"),
                          ("a theme label", {"Client Value": "client_value"}), ("a list", ["a=b"])):
            r = c.put(url, headers=H, json={"theme_index_map": bad})
            check(f"PUT {name} -> 422, nothing stored",
                  r.status_code == 422 and c.get(url, headers=H).json().get("theme_index_map", {}).get("clientvalue")
                  == "client_value", f"{r.status_code} {r.text[:200]}")
        r = c.put(url, headers=H, json={"theme_index_map": "clientvalue=_internal"})
        msgs = " ".join(str(d.get("msg")) for d in (r.json().get("detail") or []) if isinstance(d, dict))
        check("the 422 says what is wrong with the entry", "not a Splunk index name" in msgs, r.text[:300])
        r = c.put(url, headers=H, json={"theme_index_map": ""})
        check("PUT empty text clears the map", r.status_code == 200 and r.json().get("theme_index_map") == {},
              f"{r.status_code} {r.text[:200]}")
        c.put(url, headers=H, json={"theme_index_map": {"clientvalue": "client_value"}})
        r = c.put(url, headers=H, json={"theme_index_map": None})
        check("PUT null clears the map too", r.status_code == 200 and r.json().get("theme_index_map") == {},
              f"{r.status_code} {r.text[:200]}")
        check("the HEC routes still need the room key", c.put(url, json={"theme_index_map": ""}).status_code == 401)
    finally:
        c.delete(url, headers=H)

    js = (ROOT / "frontend" / "js" / "settings.js").read_text()
    card = js[js.index("function cardHTML("):js.index("function cardFor(")]
    collect = js[js.index("function collectDest("):js.index("function setResult(")]
    check("settings.js: the destination card has the Index by theme field",
          "'theme_index_map'" in card and "themeIndexText(d.theme_index_map)" in card and "Index by theme" in card)
    check("settings.js: Save sends the field's text (the server parses it)",
          "theme_index_map: get('theme_index_map').value.trim()" in collect)
    check("settings.js: themeIndexText() renders the stored object and keeps an unsaved text edit",
          "function themeIndexText(" in js and "typeof m === 'string'" in js)
    check("settings.js: a 422's field errors are shown as text, not [object Object]",
          "Array.isArray(detail)" in js)
    env_example = (ROOT / ".env.example").read_text()
    check(".env.example documents HEC_THEME_INDEX_MAP", "# HEC_THEME_INDEX_MAP=" in env_example)
    doc = ROOT / "docs" / "hec-routing.md"
    check("docs/hec-routing.md and its .html twin exist",
          doc.exists() and doc.with_suffix(".html").exists())


def test_skip_value() -> None:
    """4.33.0: a theme mapped to ``-`` in a destination's own map is not sent
    to that destination at all; every other destination, theme and event is
    unchanged."""
    print("a theme mapped to - is not sent to that destination")
    skip = hec_config.SKIP_INDEX
    check("the skip value is '-' and is not a Splunk index name",
          skip == "-" and not hec_config._INDEX_NAME_RE.fullmatch(skip))
    check("parser: theme=- is accepted, text and object form, spaces trimmed",
          parse_theme_index_map("clientvalue = - , retail=retail_idx") == {"clientvalue": "-", "retail": "retail_idx"}
          and parse_theme_index_map({"ClientValue": " - "}) == {"clientvalue": "-"})
    for name, raw in (("two dashes", "clientvalue=--"), ("a dash and a name", "clientvalue=-x")):
        try:
            parse_theme_index_map(raw)
            check(f"refused: {name}", False, "accepted")
        except ValueError:
            check(f"refused: {name}", True)
    check("index_for: a skipped theme reads as the skip value; other themes and no theme are unchanged",
          index_for("d", {"clientvalue": skip}, {"theme": "clientvalue"}) == skip
          and index_for("d", {"clientvalue": skip}, {"theme": "ClientValue"}) == skip
          and index_for("d", {"clientvalue": skip}, {"theme": "retail"}) == "d"
          and index_for("d", {"clientvalue": skip}, {"action": "session_started"}) == "d")

    async def run(cfg, events, expect_sent):
        fwd = HECForwarder(cfg, "tok")
        fake = FakeClient()
        fwd._client = fake
        await fwd.start()
        for log_type, body in events:
            fwd.submit(log_type, body)
        deadline = time.monotonic() + 5.0
        while fwd._stats.events_sent + fwd._stats.events_failed < expect_sent and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.3)   # one more flush interval: nothing else may arrive
        await fwd.stop()
        return fake, fwd.snapshot_stats()

    events = [("governance", {"theme": "medadvice", "n": 0}), ("governance", {"theme": "clientvalue", "n": 1}),
              ("error", {"theme": "clientvalue", "n": 2}), ("audit", {"action": "session_started", "n": 3}),
              ("escalation", {"theme": "clientvalue", "n": 4}), ("governance", {"theme": "retail", "n": 5})]
    fake, stats = asyncio.run(run(_cfg(theme_index_map={"clientvalue": skip}), events, 3))
    sent = [e["event"]["n"] for b in fake.batches for e in b]
    check("the skipped theme's events (every log type) are never sent; the rest go out as one batch, in order",
          sent == [0, 3, 5] and len(fake.batches) == 1 and {e["index"] for b in fake.batches for e in b} == {"gen_ai_log"},
          str([[e["event"] for e in b] for b in fake.batches]))
    check("counters: skipped events are counted apart, never as sent, failed or dropped",
          stats.events_skipped == 3 and stats.events_sent == 3 and stats.events_failed == 0
          and stats.events_dropped == 0 and stats.batches_sent == 1 and stats.queue_depth == 0,
          f"skipped {stats.events_skipped} sent {stats.events_sent} failed {stats.events_failed}")
    fake, stats = asyncio.run(run(_cfg(theme_index_map={"clientvalue": skip, "retail": "retail_idx"}), events, 3))
    check("a skip beside a real mapping: the batch is still split by index for what is sent",
          [[e["event"]["n"] for e in b] for b in fake.batches] == [[0, 3], [5]] and stats.events_skipped == 3
          and stats.batches_sent == 2, str([[e["event"]["n"] for e in b] for b in fake.batches]))
    fake, stats = asyncio.run(run(_cfg(), events, 3))
    check("no map: a client-workspace theme is not sent (opt-in) and is counted as skipped; the rest as before",
          [e["event"]["n"] for b in fake.batches for e in b] == [0, 3, 5] and stats.events_skipped == 3)
    plain_events = [ev for ev in events if ev[1].get("theme") != "clientvalue"]
    fake, stats = asyncio.run(run(_cfg(), plain_events, 3))
    check("no map, no client-workspace theme: every event is sent as before and nothing is counted as skipped",
          [e["event"]["n"] for b in fake.batches for e in b] == [0, 3, 5] and stats.events_skipped == 0)
    check("HECStats.events_skipped starts at 0 and is in the stats the API returns (vars)",
          "events_skipped" in vars(HECForwarder(_cfg(), "tok").snapshot_stats())
          and HECForwarder(_cfg(), "tok").snapshot_stats().events_skipped == 0)

    async def started(cfgs):
        rt = HECRuntime()
        rt.configure(cfgs)
        await rt.start()
        try:
            return {dest_id: tuple(fwd._build_event("governance", {"theme": t})["index"]
                                   for t in ("clientvalue", "retail"))
                    for dest_id, fwd in rt._forwarders.items()}
        finally:
            await rt.stop()

    a = _cfg(id="a", theme_index_map={"clientvalue": skip})
    b = _cfg(id="b", theme_index_map={"clientvalue": "client_value"})
    c = _cfg(id="c")
    cap = _Capture()
    logging.getLogger("backend.hec.config").addHandler(cap)
    try:
        got = asyncio.run(started([a, b, c]))
        check("per destination: only the destination that names the client-workspace theme receives it",
              got == {"a": (skip, "gen_ai_log"), "b": ("client_value", "gen_ai_log"), "c": (skip, "gen_ai_log")},
              str(got))
        settings.hec_theme_index_map = "clientvalue=client_value"
        got = asyncio.run(started([a, c]))
        check("HEC_THEME_INDEX_MAP naming a client-workspace theme opts no destination in",
              got == {"a": (skip, "gen_ai_log"), "c": (skip, "gen_ai_log")}, str(got))
        settings.hec_theme_index_map = "clientvalue=-,retail=retail_idx"
        got = asyncio.run(started([c]))
        check("HEC_THEME_INDEX_MAP: a - entry is ignored with a warning (per destination only); the rest routes",
              got == {"c": (skip, "retail_idx")} and "HEC_THEME_INDEX_MAP" in cap.text()
              and "destination's own map only" in cap.text(), f"{got} {cap.text()}")
    finally:
        settings.hec_theme_index_map = ""
        logging.getLogger("backend.hec.config").removeHandler(cap)

    made = []

    class _FakeHEC(FakeClient):
        def __init__(self, cfg, token):
            super().__init__()
            made.append(self)

    real = hec_runtime_mod.HECClient
    hec_runtime_mod.HECClient = _FakeHEC
    try:
        r = asyncio.run(HECRuntime().test_send(_cfg(token="tok", theme_index_map={"clientvalue": skip,
                                                                                   "retail": "retail_idx"})))
        check("Test connection: a skipped theme has no index to test; the others are tested as before",
              r.ok and [[e["index"] for e in b] for b in made[-1].batches] == [["gen_ai_log"], ["retail_idx"]],
              str([[e["index"] for e in b] for b in made[-1].batches]))
    finally:
        hec_runtime_mod.HECClient = real

    from fastapi.testclient import TestClient

    from backend.database.db import init_db
    from backend.main import app

    init_db()
    client = TestClient(app)
    r = client.post("/api/hec/destinations", headers=H, json={"name": "skip-test"})
    did = r.json().get("id", "") if r.status_code == 200 else ""
    url = f"/api/hec/destinations/{did}"
    try:
        r = client.put(url, headers=H, json={"theme_index_map": "clientvalue=-, retail=retail_idx"})
        check("Settings save: clientvalue=- is accepted and stored",
              r.status_code == 200 and r.json().get("theme_index_map") == {"clientvalue": "-", "retail": "retail_idx"},
              f"{r.status_code} {r.text[:200]}")
        r = client.put(url, headers=H, json={"theme_index_map": "clientvalue=-x"})
        check("Settings save: a malformed skip is refused with 422", r.status_code == 422, str(r.status_code))
    finally:
        client.delete(url, headers=H)
    js = (ROOT / "frontend" / "js" / "settings.js").read_text()
    check("settings.js: the field's label explains theme=-, and the stats line shows the skipped count",
          "theme=- sends that theme nowhere here" in js and "function skippedText(" in js
          and js.count("${skippedText(s)}") == 2)
    doc = (ROOT / "docs" / "hec-routing.md").read_text()
    check("docs/hec-routing.md documents the - value", "## Not sending a theme to a destination" in doc
          and "events_skipped" in doc)


def test_workspace_theme_opt_in() -> None:
    """4.36.0: the events of a theme with a client workspace (Client Value)
    reach a destination only when that destination's OWN map names the theme.
    HEC_THEME_INDEX_MAP is not an opt-in. Every other theme is routed exactly
    as before."""
    print("a client-workspace theme is opt-in per destination")
    skip = hec_config.SKIP_INDEX
    check("the registry's client-workspace themes are exactly clientvalue",
          hec_config.workspace_theme_keys() == frozenset({"clientvalue"}), str(hec_config.workspace_theme_keys()))
    check("index_for: a workspace theme the map does not name is skipped, with no map or another theme's map",
          index_for("pseudoco_lab", {}, {"theme": "clientvalue"}) == skip
          and index_for("pseudoco_lab", {"medadvice": "med"}, {"theme": "clientvalue"}) == skip
          and index_for("pseudoco_lab", {}, {"theme": " ClientValue "}) == skip)
    check("index_for: a destination that names it sends it to that index; - still skips",
          index_for("pseudoco_lab", {"clientvalue": "client_value"}, {"theme": "clientvalue"}) == "client_value"
          and index_for("pseudoco_lab", {"clientvalue": skip}, {"theme": "clientvalue"}) == skip)
    others = ("medadvice", "retail", "telecomchatbot", "unregistered_theme")
    check("index_for: every other theme and an event with no theme are routed as before",
          all(index_for("d", {}, {"theme": t}) == "d" for t in others)
          and all(index_for("d", {"medadvice": "med"}, {"theme": t}) == ("med" if t == "medadvice" else "d")
                  for t in others)
          and index_for("d", {}, {"action": "session_started"}) == "d" and index_for("d", {}, None) == "d")
    from backend.agents.themes import THEMES

    plain_themes = [k for k, c in THEMES.items() if not c.workspace]
    check("every theme without a workspace (eight) keeps the destination's index on a destination with no map",
          len(plain_themes) == 8 and all(index_for("gen_ai_log", {}, {"theme": t}) == "gen_ai_log"
                                         for t in plain_themes), str(plain_themes))
    check("withheld_workspace_themes: not named or named - is withheld; a real index is not",
          hec_config.withheld_workspace_themes({}) == ["clientvalue"]
          and hec_config.withheld_workspace_themes({"clientvalue": skip}) == ["clientvalue"]
          and hec_config.withheld_workspace_themes({"clientvalue": "client_value"}) == [])

    async def started(cfgs):
        rt = HECRuntime()
        rt.configure(cfgs)
        await rt.start()
        try:
            return {dest_id: tuple(fwd._build_event("governance", {"theme": t})["index"]
                                   for t in ("clientvalue", "medadvice"))
                    for dest_id, fwd in rt._forwarders.items()}
        finally:
            await rt.stop()

    lab = _cfg(id="lab", name="Shared lab")
    other = _cfg(id="other", name="Other map", theme_index_map={"medadvice": "med"})
    cv = _cfg(id="cv", name="Client Value stack", theme_index_map={"clientvalue": "client_value"})
    off = _cfg(id="off", name="Disabled", enabled=False)
    cap = _Capture()
    cap.setLevel(logging.INFO)
    for name in ("backend.hec.runtime", "backend.hec.config"):
        logging.getLogger(name).addHandler(cap)
    old_level = logging.getLogger("backend.hec.runtime").level
    logging.getLogger("backend.hec.runtime").setLevel(logging.INFO)
    try:
        settings.hec_theme_index_map = ""
        got = asyncio.run(started([lab, other, cv, off]))
        check("runtime: only the destination whose own map names clientvalue receives it",
              got == {"lab": (skip, "gen_ai_log"), "other": (skip, "med"), "cv": ("client_value", "gen_ai_log")},
              str(got))
        lines = [r.getMessage() for r in cap.records if "hec_workspace_themes_not_sent" in r.getMessage()]
        check("start-up: one INFO line per enabled destination that will not receive a workspace theme, naming it",
              len(lines) == 2 and any("id=lab" in m and "themes=clientvalue" in m for m in lines)
              and any("id=other" in m and "themes=clientvalue" in m for m in lines)
              and not any("id=cv" in m or "id=off" in m for m in lines)
              and all(r.levelno == logging.INFO for r in cap.records if "hec_workspace_themes_not_sent" in r.getMessage()),
              str(lines))
        cap.records.clear()
        settings.hec_theme_index_map = "clientvalue=client_value"
        got = asyncio.run(started([lab, cv]))
        check("HEC_THEME_INDEX_MAP=clientvalue=... opts no destination in; a destination's own entry still does",
              got == {"lab": (skip, "gen_ai_log"), "cv": ("client_value", "gen_ai_log")}, str(got))
        check("...and start-up warns that the environment entry sends the theme nowhere",
              "hec_theme_index_map_workspace_ignored" in cap.text() and "clientvalue" in cap.text(), cap.text())
    finally:
        settings.hec_theme_index_map = ""
        logging.getLogger("backend.hec.runtime").setLevel(old_level)
        for name in ("backend.hec.runtime", "backend.hec.config"):
            logging.getLogger(name).removeHandler(cap)

    events = [("governance", {"theme": "clientvalue", "n": 0}), ("governance", {"theme": "medadvice", "n": 1}),
              ("audit", {"theme": "clientvalue", "action": "session_started", "n": 2})]
    fwd = HECForwarder(_cfg(), "tok")
    check("forwarder with no map: both clientvalue events read as skipped, the other theme as sent",
          [fwd._build_event(lt, b)["index"] for lt, b in events] == [skip, "gen_ai_log", skip])

    js = (ROOT / "frontend" / "js" / "settings.js").read_text()
    check("settings.js: the map field says Client Value is sent only when the field names it",
          "Client Value is sent here only when this field names clientvalue" in js)
    for suffix in (".md", ".html"):
        doc = (ROOT / "docs" / f"hec-routing{suffix}").read_text()
        check(f"docs/hec-routing{suffix} states the opt-in rule and what a global entry does",
              "only when its own map names" in doc and "HEC_THEME_INDEX_MAP" in doc
              and "hec_workspace_themes_not_sent" in doc)


def main() -> int:
    test_parser()
    test_empty_map_changes_nothing()
    test_routing()
    test_turn_events_follow_the_theme()
    test_block_handlers_report_the_served_theme()
    test_batches_split_by_index()
    test_environment_map()
    test_connection_test()
    test_api_and_settings_form()
    test_skip_value()
    test_workspace_theme_opt_in()
    refused = identity_isolation.requests_refused()
    check("no request reached Duo or Identity Intelligence", not refused, str(refused))
    print(f"\n{'OK' if not _fails else 'FAILED'}: {_fails} failure(s)")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
