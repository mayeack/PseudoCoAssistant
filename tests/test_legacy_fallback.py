#!/usr/bin/env python3
"""The legacy fallback switch and the agentic engine startup check (4.31.0).

Before 4.31.0 a chat turn the agentic engine could not serve was silently
re-run through the legacy ``RecommendationEngine``. ``LEGACY_FALLBACK_ENABLED``
now decides, and it defaults to off for every theme:

  * off: the turn returns the theme's error message in the normal result
    shape, one governance error event is written, and neither the legacy
    engine nor any model is called. The stream ends with a normal final
    frame and never raises (the chat page replays a failed stream against
    /api/chat/message, which would double the turn);
  * on: the behaviour before 4.31.0, the legacy engine answers;
  * ``USE_AGENTIC_ENGINE`` off still selects the legacy engine directly,
    whatever the switch says.

Both values are checked on both paths (``_dispatch_chat_turn`` and
``_turn_event_stream``) and over HTTP (/message, /message/stream,
/completions). The startup check builds the graph once, is loud when that
fails, and reports ``agentic_engine`` on GET /health.

Side-effect-safe: a temp SQLite database, the LLM boundary stubbed and
counted, governance events captured instead of written (no file, no HEC, no
Agent Observability), no Duo / Identity Intelligence. Run standalone:

    venv/bin/python tests/test_legacy_fallback.py        # exit 0 = pass
"""
import json
import logging
import os
import shutil
import sys
import tempfile
import types
import uuid
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["OTEL_ENABLED"] = "false"
os.environ.pop("SPLUNK_AO_O11Y_TOKEN", None)
os.environ["SPLUNK_AO_LOGGING_DISABLED"] = "1"

import backend.config  # noqa: E402,F401  (loads .env, CA bundle)
from backend.config import Settings, settings  # noqa: E402

_TMP = tempfile.mkdtemp(prefix="pseudoco-fallback-test-")
settings.database_url = f"sqlite:///{os.path.join(_TMP, 'fallback.db')}"
settings.debug = False
KEY = "fallback-test-access-key"
settings.access_key = KEY
settings.prewarm_llm = False
settings.require_disclaimer_acceptance = True
# The suite pins the shipped defaults, whatever a checkout's .env holds.
settings.use_agentic_engine = True
settings.legacy_fallback_enabled = False
import identity_isolation  # noqa: E402  (no real Duo / CII, whatever .env holds)

identity_isolation.isolate(settings)
for _rate in ("pii_injection_rate", "toxic_injection_rate", "hallucination_injection_rate",
              "authority_injection_rate"):
    setattr(settings, _rate, 0.0)

import backend.agents.llm as llm  # noqa: E402
from backend.agents.llm import NormalizedLLMResponse  # noqa: E402

_llm_calls: list = []


def _fake_llm(*_a, **_k):
    _llm_calls.append(1)
    return NormalizedLLMResponse(id="test-id", content="LOW\nAssessment: test. Guidance: rest, fluids.",
                                 model="test-model", input_tokens=5, output_tokens=7, stop_reason="end_turn")


llm.invoke_agent = _fake_llm
llm.invoke_chat = _fake_llm

from fastapi.testclient import TestClient  # noqa: E402

from backend.agents import graph, startup_check  # noqa: E402
from backend.agents.themes import THEMES  # noqa: E402
from backend.database import db as dbmod  # noqa: E402
from backend.logging.governance_logger import governance_logger  # noqa: E402
from backend.main import app  # noqa: E402
from backend.models.db_models import Conversation  # noqa: E402
from backend.models.schemas import MessageType, SeverityLevel  # noqa: E402
from backend.routers import chat as chat_router  # noqa: E402

H = {"X-Access-Key": KEY}
BODY = chat_router.TURN_ERROR_BODY
_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


# --- every governance event the app builds is captured here, and written nowhere ---
_built: list = []
governance_logger._write_log = lambda log_data, log_type: _built.append((log_type, dict(log_data)))


def _events(log_type, **match):
    return [e for t, e in _built if t == log_type and all(e.get(k) == v for k, v in match.items())]


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def text(self, level=logging.DEBUG) -> str:
        return "\n".join(r.getMessage() for r in self.records if r.levelno >= level)


@contextmanager
def _logs(name: str):
    cap = _Capture()
    logger = logging.getLogger(name)
    logger.addHandler(cap)
    try:
        yield cap
    finally:
        logger.removeHandler(cap)


@contextmanager
def _setting(**values):
    saved = {k: getattr(settings, k) for k in values}
    for k, v in values.items():
        setattr(settings, k, v)
    try:
        yield
    finally:
        for k, v in saved.items():
            setattr(settings, k, v)


LEGACY_ANSWER = {"message": "legacy engine answer", "type": MessageType.RECOMMENDATION,
                 "severity": SeverityLevel.LOW, "escalated": False}


@contextmanager
def _engines(*, run_turn=None, run_turn_stream=None):
    """Swap the agentic entry points for the given callables and the legacy
    engine for a recorder. Yields {"legacy": [kwargs...], "agentic": [kwargs...]}."""
    calls = {"legacy": [], "agentic": []}
    real_turn, real_stream = graph.run_turn, graph.run_turn_stream
    real_legacy = chat_router.recommendation_engine.process_message

    def _legacy(**kwargs):
        calls["legacy"].append(kwargs)
        return dict(LEGACY_ANSWER)

    def _wrap(fn):
        def _spy(**kwargs):
            calls["agentic"].append(kwargs)
            return fn(**kwargs)
        return _spy

    if run_turn is not None:
        graph.run_turn = _wrap(run_turn)
    if run_turn_stream is not None:
        graph.run_turn_stream = _wrap(run_turn_stream)
    chat_router.recommendation_engine.process_message = _legacy
    try:
        yield calls
    finally:
        graph.run_turn, graph.run_turn_stream = real_turn, real_stream
        chat_router.recommendation_engine.process_message = real_legacy


@contextmanager
def _graph_module_missing():
    """``from backend.agents.graph import run_turn`` raises ImportError, as it
    would with the agentic dependencies missing."""
    real = sys.modules["backend.agents.graph"]
    sys.modules["backend.agents.graph"] = types.ModuleType("backend.agents.graph")
    try:
        yield
    finally:
        sys.modules["backend.agents.graph"] = real


def _boom(**_kwargs):
    raise RuntimeError("graph exploded: secret-detail-7731")


def _boom_stream(**_kwargs):
    raise RuntimeError("graph exploded: secret-detail-7731")
    yield  # pragma: no cover  (makes this a generator, like run_turn_stream)


def _boom_midstream(**_kwargs):
    yield {"event": "stage", "node": "attachment_intake", "elapsed_ms": 1.0}
    yield {"event": "stage", "node": "policy", "elapsed_ms": 2.0}
    raise RuntimeError("graph exploded: secret-detail-7731")


def _turn(theme="retail", **extra):
    sid = f"fb-{uuid.uuid4().hex[:10]}"
    kw = chat_router._turn_kwargs(
        chat_router.ChatRequest(session_id=sid, message="where is my order?", theme=theme),
        {"messages": [], "enduser_id": "pool.user"}, "198.51.100.7")
    kw.update(extra)
    return sid, kw


def _is_error_result(result, theme) -> bool:
    return (isinstance(result, dict) and result.get("message") == chat_router._turn_error_message(theme)
            and result["message"].startswith(BODY) and result.get("type") == MessageType.SAFETY_WARNING
            and result.get("severity") is None and result.get("escalated") is False)


# --------------------------------------------------------------------------- config
def test_config_and_copy() -> None:
    print("the setting and the error text")
    d = Settings.model_fields
    check("LEGACY_FALLBACK_ENABLED is a setting and defaults to off",
          "legacy_fallback_enabled" in d and d["legacy_fallback_enabled"].default is False)
    check("USE_AGENTIC_ENGINE still defaults to on", d["use_agentic_engine"].default is True)
    env_example = (ROOT / ".env.example").read_text()
    check(".env.example documents LEGACY_FALLBACK_ENABLED (commented, off)",
          "# LEGACY_FALLBACK_ENABLED=False" in env_example)
    check(".env.example no longer promises a transparent fallback",
          "transparently falls back" not in env_example)
    check("the error text opens with the neutral sentence",
          BODY == "I could not complete that request. Please try again.")
    for key, theme in THEMES.items():
        msg = chat_router._turn_error_message(key)
        check(f"{key}: the error text closes with the theme's own urgent-help line",
              msg == f"{BODY} {theme.guardrails.urgent_help}", msg)
    non_medical = [k for k in THEMES if k != "medadvice"]
    check("no other theme is told to seek medical care",
          not any("medical" in chat_router._turn_error_message(k).lower()
                  or "emergency room" in chat_router._turn_error_message(k).lower() for k in non_medical))
    from backend.services import recommendation_engine as engine_mod
    real_banner = engine_mod.block_banner
    engine_mod.block_banner = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("themes broken"))
    try:
        check("the theme registry failing too: the bare sentence, never a raise",
              chat_router._turn_error_message("retail") == BODY)
    finally:
        engine_mod.block_banner = real_banner
    check("RecommendationEngine itself is kept",
          callable(getattr(engine_mod.RecommendationEngine, "process_message", None))
          and isinstance(chat_router.recommendation_engine, engine_mod.RecommendationEngine))


# --------------------------------------------------------------------------- dispatch
def test_dispatch_off() -> None:
    print("_dispatch_chat_turn, LEGACY_FALLBACK_ENABLED off (the default)")
    check("the suite runs on the shipped defaults",
          settings.legacy_fallback_enabled is False and settings.use_agentic_engine is True)
    # -- the engine raises --
    sid, kw = _turn("retail")
    _llm_calls.clear()
    with _engines(run_turn=_boom) as calls, _logs("backend.routers.chat") as cap:
        result = chat_router._dispatch_chat_turn(**kw)
    check("engine raises: the error result, in the normal shape", _is_error_result(result, "retail"), str(result))
    check("engine raises: the legacy engine is NOT run", calls["legacy"] == [] and len(calls["agentic"]) == 1,
          str({k: len(v) for k, v in calls.items()}))
    check("engine raises: no model call", _llm_calls == [])
    errs = _events("error", session_id=sid)
    check("engine raises: exactly one governance error event", len(errs) == 1, str(len(errs)))
    ev = errs[0] if errs else {}
    check("the error event: operation error, the exception type and message, the theme, the end user",
          ev.get("operation_name") == "error" and ev.get("error_type") == "RuntimeError"
          and "graph exploded" in str(ev.get("error_message")) and ev.get("theme") == "retail"
          and ev.get("enduser_id") == "pool.user", str({k: ev.get(k) for k in
                                                         ("operation_name", "error_type", "theme", "enduser_id")}))
    check("the error event carries no token usage and no identity keys on an anonymous turn",
          not ev.get("usage_total_tokens") and "identity_verified" not in ev and "identity_source" not in ev)
    check("no other event of that turn was written (no decision, no escalation, no audit)",
          [t for t, e in _built if e.get("session_id") == sid] == ["error"])
    check("the failure is logged at ERROR with the traceback, naming the switch",
          any(r.levelno == logging.ERROR and r.exc_info and "LEGACY_FALLBACK_ENABLED is off" in r.getMessage()
              for r in cap.records), cap.text())
    check("the user-facing message never carries the exception text",
          "secret-detail-7731" not in result.get("message", "") and "RuntimeError" not in result.get("message", ""))

    # -- the engine is unavailable (ImportError) --
    sid, kw = _turn("telecomchatbot")
    _llm_calls.clear()
    with _engines() as calls, _graph_module_missing(), _logs("backend.routers.chat") as cap:
        result = chat_router._dispatch_chat_turn(**kw)
    errs = _events("error", session_id=sid)
    check("engine unavailable: the error result, the legacy engine not run, no model call",
          _is_error_result(result, "telecomchatbot") and calls["legacy"] == [] and _llm_calls == [], str(result))
    check("engine unavailable: one governance error event (ImportError)",
          len(errs) == 1 and errs[0].get("error_type") == "ImportError" and errs[0].get("theme") == "telecomchatbot")
    check("engine unavailable: logged at ERROR", "Agentic engine unavailable" in cap.text(logging.ERROR), cap.text())

    # -- a signed-in turn: the event names the verified user --
    sid, kw = _turn("medadvice", identity_session={"username": "Nina.Osei", "source": "duo"},
                    enduser_id="someone.else")
    with _engines(run_turn=_boom):
        chat_router._dispatch_chat_turn(**kw)
    ev = (_events("error", session_id=sid) or [{}])[0]
    check("signed in: the error event names the verified user and carries the identity evidence",
          ev.get("enduser_id") == "nina.osei" and ev.get("identity_verified") is True
          and ev.get("identity_source") == "duo", str({k: ev.get(k) for k in
                                                       ("enduser_id", "identity_verified", "identity_source")}))

    # -- the error path itself never raises --
    sid, kw = _turn("retail")
    real_log_error = governance_logger.log_error
    governance_logger.log_error = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("logger down"))
    try:
        with _engines(run_turn=_boom) as calls:
            result = chat_router._dispatch_chat_turn(**kw)
    finally:
        governance_logger.log_error = real_log_error
    check("a failing governance logger does not turn the error result into a raise",
          _is_error_result(result, "retail") and calls["legacy"] == [])

    # -- the happy path is untouched --
    sid, kw = _turn("retail")
    served = {"message": "agentic answer", "type": MessageType.RECOMMENDATION, "severity": SeverityLevel.LOW,
              "escalated": False}
    with _engines(run_turn=lambda **_k: dict(served)) as calls:
        result = chat_router._dispatch_chat_turn(**kw)
    check("the engine works: its result is returned as is, nothing else runs or is logged",
          result == served and calls["legacy"] == [] and _events("error", session_id=sid) == [])


def test_dispatch_on() -> None:
    print("_dispatch_chat_turn, LEGACY_FALLBACK_ENABLED on (the behaviour before 4.31.0)")
    with _setting(legacy_fallback_enabled=True):
        sid, kw = _turn("retail")
        with _engines(run_turn=_boom) as calls, _logs("backend.routers.chat") as cap:
            result = chat_router._dispatch_chat_turn(**kw)
        check("engine raises: the legacy engine answers", result == LEGACY_ANSWER, str(result))
        check("...called once, with the turn's own keyword arguments",
              len(calls["legacy"]) == 1 and calls["legacy"][0] == kw)
        check("...and the dispatch writes no error event of its own",
              _events("error", session_id=sid) == [])
        check("...logged as before: ERROR with the traceback, 'using legacy RecommendationEngine'",
              any(r.levelno == logging.ERROR and r.exc_info
                  and r.getMessage() == "Agentic engine failed to run; using legacy RecommendationEngine"
                  for r in cap.records), cap.text())
        sid, kw = _turn("retail")
        with _engines() as calls, _graph_module_missing(), _logs("backend.routers.chat") as cap:
            result = chat_router._dispatch_chat_turn(**kw)
        check("engine unavailable: the legacy engine answers",
              result == LEGACY_ANSWER and len(calls["legacy"]) == 1 and _events("error", session_id=sid) == [])
        check("...logged as before: a WARNING, 'using legacy RecommendationEngine'",
              any(r.levelno == logging.WARNING and "Agentic engine unavailable" in r.getMessage()
                  and "using legacy RecommendationEngine" in r.getMessage() for r in cap.records), cap.text())


def test_agentic_engine_off() -> None:
    print("USE_AGENTIC_ENGINE off selects the legacy engine directly")
    for fallback in (False, True):
        with _setting(use_agentic_engine=False, legacy_fallback_enabled=fallback):
            sid, kw = _turn("retail")
            with _engines(run_turn=_boom, run_turn_stream=_boom_stream) as calls:
                result = chat_router._dispatch_chat_turn(**kw)
                events = list(chat_router._turn_event_stream(**kw))
            check(f"fallback {'on' if fallback else 'off'}: both paths go straight to the legacy engine",
                  result == LEGACY_ANSWER and events == [{"event": "final", "result": LEGACY_ANSWER}]
                  and len(calls["legacy"]) == 2 and calls["agentic"] == [],
                  str({k: len(v) for k, v in calls.items()}))
            check(f"fallback {'on' if fallback else 'off'}: no error event",
                  _events("error", session_id=sid) == [])


# --------------------------------------------------------------------------- stream
def test_stream_off() -> None:
    print("_turn_event_stream, LEGACY_FALLBACK_ENABLED off (the default)")
    sid, kw = _turn("retail")
    _llm_calls.clear()
    with _engines(run_turn_stream=_boom_stream) as calls:
        try:
            events = list(chat_router._turn_event_stream(**kw))
            raised = None
        except Exception as exc:  # noqa: BLE001
            events, raised = [], exc
    check("engine raises before any stage: the generator does not raise", raised is None, repr(raised))
    check("...it yields exactly one event, a normal final event with the error result",
          len(events) == 1 and events[0].get("event") == "final" and _is_error_result(events[0].get("result"), "retail"),
          str(events))
    check("...the legacy engine is not run, no model is called, one error event",
          calls["legacy"] == [] and _llm_calls == [] and len(_events("error", session_id=sid)) == 1)

    sid, kw = _turn("manufacturing")
    with _engines(run_turn_stream=_boom_midstream) as calls:
        events = list(chat_router._turn_event_stream(**kw))
    check("engine raises mid-stream: the stage events, then ONE final event with the error result",
          [e.get("event") for e in events] == ["stage", "stage", "final"]
          and _is_error_result(events[-1].get("result"), "manufacturing") and calls["legacy"] == [], str(events))
    check("...and one error event", len(_events("error", session_id=sid)) == 1)

    sid, kw = _turn("retail")
    with _engines() as calls, _graph_module_missing():
        events = list(chat_router._turn_event_stream(**kw))
    check("engine unavailable: one final event with the error result, the legacy engine not run",
          len(events) == 1 and _is_error_result(events[0].get("result"), "retail") and calls["legacy"] == []
          and (_events("error", session_id=sid) or [{}])[0].get("error_type") == "ImportError")

    def _ok_stream(**_k):
        yield {"event": "stage", "node": "policy", "elapsed_ms": 1.0}
        yield {"event": "final", "result": {"message": "agentic answer", "type": MessageType.RECOMMENDATION,
                                            "severity": SeverityLevel.LOW, "escalated": False}}

    sid, kw = _turn("retail")
    with _engines(run_turn_stream=_ok_stream) as calls:
        events = list(chat_router._turn_event_stream(**kw))
    check("the engine works: its events pass through untouched",
          [e.get("event") for e in events] == ["stage", "final"]
          and events[-1]["result"]["message"] == "agentic answer" and calls["legacy"] == [])


def test_stream_on() -> None:
    print("_turn_event_stream, LEGACY_FALLBACK_ENABLED on (the behaviour before 4.31.0)")
    with _setting(legacy_fallback_enabled=True):
        sid, kw = _turn("retail")
        with _engines(run_turn_stream=_boom_stream) as calls:
            events = list(chat_router._turn_event_stream(**kw))
        check("engine raises: the legacy engine's answer is the final event",
              events == [{"event": "final", "result": LEGACY_ANSWER}] and len(calls["legacy"]) == 1
              and calls["legacy"][0] == kw and _events("error", session_id=sid) == [], str(events))
        sid, kw = _turn("retail")
        with _engines() as calls, _graph_module_missing():
            events = list(chat_router._turn_event_stream(**kw))
        check("engine unavailable: the legacy engine's answer is the final event",
              events == [{"event": "final", "result": LEGACY_ANSWER}] and len(calls["legacy"]) == 1)


# --------------------------------------------------------------------------- HTTP
def _sse_frames(text: str) -> list:
    return [json.loads(line[6:]) for line in text.splitlines() if line.startswith("data: ")]


def _stored_messages(session_id: str) -> list:
    with dbmod.get_db_context() as db:
        row = db.query(Conversation).filter(Conversation.session_id == session_id).first()
        return list(row.messages or []) if row is not None else []


def test_http(c: TestClient) -> None:
    print("over HTTP: /message, /message/stream, /completions")
    want = chat_router._turn_error_message("retail")

    # ---- off: the three endpoints answer 200 with the error text ----
    sid = str(uuid.uuid4())
    _llm_calls.clear()
    with _engines(run_turn=_boom, run_turn_stream=_boom_stream) as calls:
        r = c.post("/api/chat/message", headers=H,
                   json={"session_id": sid, "message": "where is my order?", "theme": "retail",
                         "disclaimer_accepted": True})
    body = r.json() if r.status_code == 200 else {}
    check("off /message: 200 with the error text (never a 500)", r.status_code == 200 and body.get("message") == want,
          f"{r.status_code} {r.text[:200]}")
    check("off /message: type safety_warning, no severity, not escalated",
          body.get("type") == "safety_warning" and body.get("severity") is None and body.get("escalated") is False,
          str(body))
    stored = _stored_messages(sid)
    check("off /message: the conversation records the question and the error reply, once each",
          [m.get("role") for m in stored] == ["user", "assistant"] and stored[-1].get("content") == want
          and (stored[-1].get("metadata") or {}).get("error") == "agentic_engine_failed", str(stored)[:300])
    check("off /message: the legacy engine not run, no model call, one error event",
          calls["legacy"] == [] and _llm_calls == [] and len(_events("error", session_id=sid)) == 1)

    sid = str(uuid.uuid4())
    with _engines(run_turn=_boom, run_turn_stream=_boom_stream) as calls:
        r = c.post("/api/chat/message/stream", headers=H,
                   json={"session_id": sid, "message": "where is my order?", "theme": "retail",
                         "disclaimer_accepted": True})
    frames = _sse_frames(r.text) if r.status_code == 200 else []
    finals = [f for f in frames if f.get("event") == "final"]
    check("off /message/stream: 200 and the stream ends with ONE normal final frame",
          r.status_code == 200 and len(finals) == 1 and frames and frames[-1] is finals[0],
          f"{r.status_code} {r.text[:200]}")
    final = finals[0] if finals else {}
    check("off /message/stream: the final frame is the error text, safety_warning, not escalated",
          final.get("message") == want and final.get("type") == "safety_warning" and final.get("severity") is None
          and final.get("escalated") is False and final.get("session_id") == sid, str(final))
    check("off /message/stream: the turn ran once (nothing for the chat page to replay), the legacy engine not run",
          len(calls["agentic"]) == 1 and calls["legacy"] == [] and len(_events("error", session_id=sid)) == 1,
          str({k: len(v) for k, v in calls.items()}))
    stored = _stored_messages(sid)
    check("off /message/stream: the conversation records one question and one error reply",
          [m.get("role") for m in stored] == ["user", "assistant"] and stored[-1].get("content") == want)

    # /completions is what an AI Red Teaming target calls (docs/red-teaming.md):
    # it must still get a 200 in the OpenAI shape. Checked here, not in
    # tests/test_chat_completions.py: that suite writes to the app's own
    # database, logger and HEC destinations.
    _llm_calls.clear()
    with _engines(run_turn=_boom) as calls:
        r = c.post("/api/chat/completions", headers=H,
                   json={"messages": [{"role": "user", "content": "where is my order?"}], "theme": "retail"})
    out = r.json() if r.status_code == 200 else {}
    choice = (out.get("choices") or [{}])[0]
    turn = out.get("pseudoco_assistant_turn") or {}
    check("off /completions: 200 in the OpenAI shape (never a 500)",
          r.status_code == 200 and out.get("object") == "chat.completion"
          and str(out.get("id", "")).startswith("chatcmpl-") and choice.get("finish_reason") == "stop"
          and (choice.get("message") or {}).get("role") == "assistant", f"{r.status_code} {r.text[:200]}")
    check("off /completions: the error text is the content",
          (choice.get("message") or {}).get("content") == want and want.startswith(BODY),
          f"{r.status_code} {r.text[:200]}")
    check("off /completions: the turn is a safety_warning, not escalated",
          turn.get("type") == "safety_warning" and turn.get("escalated") is False, str(turn))
    errors = _events("error", session_id=turn.get("session_id"))
    check("off /completions: the legacy engine not run, no model call, one error event with the turn's theme",
          calls["legacy"] == [] and _llm_calls == [] and len(errors) == 1 and errors[0].get("theme") == "retail",
          f"legacy={len(calls['legacy'])} llm={len(_llm_calls)} errors={len(errors)}")

    # ---- on: the legacy engine answers on all three ----
    with _setting(legacy_fallback_enabled=True):
        sid = str(uuid.uuid4())
        with _engines(run_turn=_boom, run_turn_stream=_boom_stream) as calls:
            r1 = c.post("/api/chat/message", headers=H,
                        json={"session_id": sid, "message": "hi", "theme": "retail", "disclaimer_accepted": True})
            r2 = c.post("/api/chat/message/stream", headers=H,
                        json={"session_id": str(uuid.uuid4()), "message": "hi", "theme": "retail",
                              "disclaimer_accepted": True})
            r3 = c.post("/api/chat/completions", headers=H,
                        json={"messages": [{"role": "user", "content": "hi"}], "theme": "retail"})
        final = next((f for f in _sse_frames(r2.text) if f.get("event") == "final"), {})
        check("on: /message, /message/stream and /completions return the legacy engine's answer",
              r1.status_code == 200 and r1.json().get("message") == LEGACY_ANSWER["message"]
              and final.get("message") == LEGACY_ANSWER["message"]
              and r3.status_code == 200
              and r3.json()["choices"][0]["message"]["content"] == LEGACY_ANSWER["message"]
              and len(calls["legacy"]) == 3, f"{r1.status_code} {r2.status_code} {r3.status_code}")

    # ---- the real engine, default settings: unchanged ----
    sid = str(uuid.uuid4())
    _llm_calls.clear()
    with _engines() as calls:
        r = c.post("/api/chat/message", headers=H,
                   json={"session_id": sid, "message": "mild headache since this morning, no other symptoms",
                         "disclaimer_accepted": True})
    check("the real agentic engine still serves a turn (stubbed model), the legacy engine untouched",
          r.status_code == 200 and not r.json().get("message", "").startswith(BODY) and calls["legacy"] == []
          and len(_llm_calls) >= 1 and _events("error", session_id=sid) == [], f"{r.status_code} {r.text[:200]}")


# --------------------------------------------------------------------------- startup check
def test_startup_check(c: TestClient) -> None:
    print("the agentic engine startup check and GET /health")
    check("before any check has run, /health reports agentic_engine=pending",
          startup_check.status() == startup_check.PENDING
          and c.get("/health").json().get("agentic_engine") == "pending")
    with _logs("backend.agents.startup_check") as cap:
        outcome = startup_check.run()
    detail = startup_check.detail()
    check("run(): builds the graph and records ok",
          outcome == startup_check.OK and detail.get("status") == "ok" and detail.get("error") is None
          and detail.get("blueprint") == graph.active_blueprint_key() and bool(detail.get("checked_at")), str(detail))
    check("...the graph it built is the one chat turns use (cached)",
          graph._COMPILED.get(graph.active_blueprint_key()) is graph.get_agentic_runner())
    check("...and nothing is logged above INFO", not cap.text(logging.WARNING), cap.text(logging.WARNING))
    health = c.get("/health")
    check("/health is still public and reports agentic_engine=ok beside the fields it had",
          health.status_code == 200 and health.json().get("agentic_engine") == "ok"
          and health.json().get("status") == "healthy" and health.json().get("version") == settings.app_version,
          health.text)

    real = graph.get_agentic_runner

    def _no_graph(*_a, **_k):
        raise RuntimeError("theme subgraph broke: secret-detail-7731")

    graph.get_agentic_runner = _no_graph
    try:
        with _logs("backend.agents.startup_check") as cap:
            try:
                outcome = startup_check.run()
                raised = None
            except Exception as exc:  # noqa: BLE001
                outcome, raised = None, exc
        check("a graph that does not build: run() returns failed and never raises",
              raised is None and outcome == startup_check.FAILED and startup_check.status() == "failed", repr(raised))
        crit = [r for r in cap.records if r.levelno == logging.CRITICAL]
        check("...it is logged at CRITICAL, with the traceback and the reason",
              len(crit) == 1 and crit[0].exc_info and "AGENTIC ENGINE STARTUP CHECK FAILED" in crit[0].getMessage()
              and "theme subgraph broke" in crit[0].getMessage(), cap.text())
        check("...and says what it means with the fallback off: every chat turn returns an error",
              crit and "LEGACY_FALLBACK_ENABLED is off" in crit[0].getMessage()
              and "EVERY CHAT TURN WILL RETURN AN ERROR" in crit[0].getMessage())
        health = c.get("/health")
        check("/health reports agentic_engine=failed, and stays 200",
              health.status_code == 200 and health.json().get("agentic_engine") == "failed", health.text)
        check("/health is public: it never carries the reason",
              "secret-detail-7731" not in health.text and "RuntimeError" not in health.text, health.text)
        check("the reason is kept for the operator (detail())",
              "theme subgraph broke" in str(startup_check.detail().get("error")))
        with _setting(legacy_fallback_enabled=True), _logs("backend.agents.startup_check") as cap:
            startup_check.run()
        check("with the fallback on, the same failure says the legacy engine serves turns",
              "LEGACY_FALLBACK_ENABLED is on" in cap.text(logging.CRITICAL)
              and "EVERY CHAT TURN" not in cap.text(logging.CRITICAL), cap.text())
        built = []
        graph.get_agentic_runner = lambda *_a, **_k: built.append(1)
        with _setting(use_agentic_engine=False):
            check("USE_AGENTIC_ENGINE off: disabled, and the graph is not built",
                  startup_check.run() == startup_check.DISABLED and startup_check.status() == "disabled"
                  and built == [] and c.get("/health").json().get("agentic_engine") == "disabled")
    finally:
        graph.get_agentic_runner = real
    check("a later passing check clears the failure", startup_check.run() == "ok" and startup_check.status() == "ok")

    main_src = (ROOT / "backend" / "main.py").read_text()
    startup_src = main_src[main_src.index("async def startup_event"):main_src.index("async def shutdown_event")]
    check("the startup hook runs the check off the event loop, bounded, and never fails startup on it",
          "asyncio.to_thread(startup_check.run)" in startup_src and "asyncio.wait_for(" in startup_src
          and "startup_check.TIMEOUT_S" in startup_src)
    check("the graph is built by the check alone (the pre-warm thread no longer compiles it)",
          "get_agentic_runner" not in main_src)


MEDICAL_REPLY = {"message": "I apologize, but I encountered an error. Please try again or seek "
                            "immediate medical care if this is urgent.",
                 "type": MessageType.SAFETY_WARNING, "severity": SeverityLevel.MEDIUM, "escalated": True}
MEDICAL = ("medadvice", "benefitsadvice")


@contextmanager
def _model_raises(exc_type):
    """Every model call of the graph raises ``exc_type``, as with the model
    server down."""
    def _raise(*_a, **_k):
        raise exc_type("model server down")

    swapped = []
    for name, mod in list(sys.modules.items()):
        if name.startswith("backend.agents") and getattr(mod, "invoke_agent", None) is not None:
            swapped.append((mod, mod.invoke_agent))
            mod.invoke_agent = _raise
    try:
        yield
    finally:
        for mod, fn in swapped:
            mod.invoke_agent = fn


def _failed_turn(theme, *, multi_agent, stream=False):
    kw = dict(session_id=f"mf-{uuid.uuid4().hex[:10]}", user_message="Summarise the latest status report.",
              conversation_history=[], theme=theme, multi_agent_mode=multi_agent,
              force_pii_injection=False, force_toxic_injection=False,
              force_hallucination_injection=False, force_boundary_injection=False)
    if THEMES[theme].workspace:
        kw["client_assignment"] = {"clients": ["corvane"], "source": "persona", "username": "t"}
    if stream:
        frames = list(graph.run_turn_stream(**kw))
        return frames[-1]["result"]
    return graph.run_turn(**kw)


def _reply(result):
    return {k: result.get(k) for k in ("message", "type", "severity", "escalated")}


def _want(key):
    """The failure reply each theme must give: the two medical themes as
    before; Client Value the router's text, not escalated; every other theme
    its own urgent-help line with the flags it always had."""
    if key in MEDICAL:
        return MEDICAL_REPLY
    want = {**MEDICAL_REPLY, "message": chat_router._turn_error_message(key)}
    if THEMES[key].workspace:
        want.update(severity=None, escalated=False)
    return want


def test_model_failure_in_graph() -> None:
    print("a model that fails inside the graph: the theme's own error reply")
    # ChatModelError: the node that called the model handles it
    # (agent_common.handle_agent_error). Anything else escapes to run_turn's
    # own handler (graph._generic_error_result).
    for exc_type in (llm.ChatModelError, ConnectionError):
        with _model_raises(exc_type):
            _each_theme_fails(exc_type.__name__)
    _graph_and_legacy_fail()


def _each_theme_fails(exc_name) -> None:
    for key, theme in THEMES.items():
        for multi in (False, True):
            for stream in (False, True):
                how = f"{exc_name}, {'multi' if multi else 'single'}-agent{', stream' if stream else ''}"
                got = _reply(_failed_turn(key, multi_agent=multi, stream=stream))
                if key in MEDICAL:
                    label = f"{key} ({how}): today's reply, word for word, flags unchanged"
                elif theme.workspace:
                    label = f"{key} ({how}): the router's error text, not escalated, no severity"
                else:
                    label = f"{key} ({how}): its own urgent-help line, no 'medical', flags unchanged"
                check(label, got == _want(key)
                      and (key in MEDICAL or got["message"].endswith(theme.guardrails.urgent_help)
                           and "medical" not in got["message"].lower()), str(got))


def _graph_and_legacy_fail() -> None:
    # The graph itself failing (not a node's model call): the same replies.
    class _Broken:
        def invoke(self, *_a, **_k):
            raise RuntimeError("graph broke")

        def stream(self, *_a, **_k):
            raise RuntimeError("graph broke")

    real_runner = graph.get_agentic_runner
    graph.get_agentic_runner = lambda *_a, **_k: _Broken()
    try:
        for key in ("retail", "medadvice", "clientvalue"):
            for stream in (False, True):
                got = _reply(_failed_turn(key, multi_agent=False, stream=stream))
                check(f"the graph failing, {key}{' (stream)' if stream else ''}: the theme's reply",
                      got == _want(key), str(got))
    finally:
        graph.get_agentic_runner = real_runner

    # The legacy engine's generation-error handler says the same.
    from backend.services.recommendation_engine import RecommendationEngine
    engine = RecommendationEngine()

    def _down(*_a, **_k):
        raise ConnectionError("model down")

    engine._generate_recommendation = _down
    engine.clarifying_service.should_ask_questions = lambda *_a, **_k: False
    for key in ("taxadvice", "retail", "benefitsadvice", "medadvice"):
        got = _reply(engine.process_message(session_id=f"lg-{uuid.uuid4().hex[:8]}",
                                            user_message="I have a question about my account.",
                                            conversation_history=[], theme=key))
        check(f"legacy engine, {key}: the theme's error reply", got == _want(key), str(got))


def test_docs() -> None:
    print("the docs describe the switch")
    for name in ("CLAUDE.md", "ARCHITECTURE.md", "README.md"):
        text = (ROOT / name).read_text()
        # README's Version History keeps its v3.1.0 line as written: it is a
        # record of that release, not a description of this one.
        current = text.split("## Version History")[0]
        check(f"{name} names LEGACY_FALLBACK_ENABLED", "LEGACY_FALLBACK_ENABLED" in current)
        check(f"{name} no longer describes a transparent fallback",
              "transparently falls back" not in current and "transparent fallback" not in current)
    env_example = (ROOT / ".env.example").read_text()
    check(".env.example documents LEGACY_FALLBACK_ENABLED with its default (off)",
          "# LEGACY_FALLBACK_ENABLED=False" in env_example
          and "transparently falls back" not in env_example)


def main() -> int:
    check("temp DB in use (never the app's medadvice.db)", _TMP in str(dbmod.engine.url), str(dbmod.engine.url))
    dbmod.init_db()
    c = TestClient(app)          # no lifespan: tests/test_api.py covers the startup hook itself
    test_startup_check(c)
    test_config_and_copy()
    test_dispatch_off()
    test_dispatch_on()
    test_agentic_engine_off()
    test_stream_off()
    test_stream_on()
    test_http(c)
    test_model_failure_in_graph()
    test_docs()
    refused = identity_isolation.requests_refused()
    check("no request reached Duo or Identity Intelligence", not refused, str(refused))
    dbmod.engine.dispose()
    shutil.rmtree(_TMP, ignore_errors=True)
    print(f"\n{'OK' if not _fails else 'FAILED'}: {_fails} failure(s)")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
