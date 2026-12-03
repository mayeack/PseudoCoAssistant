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
  * batches split by index, so one refused index costs that theme's events only;
  * the connection test writing one event to every index the map can reach;
  * PatchBot's forwarder never being re-routed;
  * the API field, the Settings form field and the documented setting.

Side-effect-safe: a temp SQLite database, fake HEC clients (no socket is ever
opened), every destination disabled. Run standalone:

    venv/bin/python tests/test_hec_routing.py        # exit 0 = pass
"""
import asyncio
import logging
import os
import sys
import tempfile
import time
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
    themes = ("medadvice", "retail", "clientvalue", None)
    check("every theme, and an event with no theme, goes to the destination's index",
          all(fwd._build_event("governance", {"theme": t} if t else {"action": "session_started"})["index"]
              == "gen_ai_log" for t in themes))
    check("no index on the destination still means the default index (main)",
          HECForwarder(_cfg(index=""), "tok")._build_event("governance", {"theme": "retail"})["index"] == "main")
    env = fwd._build_event("governance", {"theme": "retail", "session_id": "s"})
    check("the envelope is otherwise what it was (host, source, sourcetype, fields, body)",
          env["host"] == "medadvice" and env["source"] == "medadvice" and env["sourcetype"] == "gen_ai:json"
          and env["fields"] == {"log_type": "governance"} and env["event"] == {"theme": "retail", "session_id": "s"})
    events = [("governance", {"theme": t, "n": i}) for i, t in enumerate(("medadvice", "retail", "clientvalue", "medadvice"))]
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
    check("an event with no theme (audit, escalation) keeps the destination's index",
          idx({"action": "session_started"}, "audit") == "gen_ai_log" and idx({"theme": None}) == "gen_ai_log"
          and idx({"theme": ""}) == "gen_ai_log")
    check("the theme is matched whatever its case, and a non-string theme is ignored",
          idx({"theme": "ClientValue"}) == "client_value" and idx({"theme": 7}) == "gen_ai_log")
    check("every log type of a mapped theme is routed (governance, error, escalation)",
          all(idx({"theme": "clientvalue"}, lt) == "client_value" for lt in ("governance", "error", "escalation")))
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
        check("unset: only a destination's own map routes",
              got == {"plain": ("gen_ai_log",) * 3, "own": ("cv_other", "other_stack", "other_stack")}, str(got))
        settings.hec_theme_index_map = "clientvalue=client_value, retail=retail_idx"
        check("effective map = the environment's entries with the destination's on top",
              effective_theme_index_map({}) == {"clientvalue": "client_value", "retail": "retail_idx"}
              and effective_theme_index_map({"clientvalue": "cv_other"})
              == {"clientvalue": "cv_other", "retail": "retail_idx"})
        got = asyncio.run(started([plain, own]))
        check("set: a destination with no map routes by the environment",
              got.get("plain") == ("client_value", "retail_idx", "gen_ai_log"), str(got))
        check("set: a destination's own entry wins for its theme, the environment fills the rest",
              got.get("own") == ("cv_other", "retail_idx", "other_stack"), str(got))
        check("the stored destination config is not rewritten by the environment", plain.theme_index_map == {})

        # PatchBot's own forwarder (backend/patchbot/telemetry.py) is built
        # from its own config: the environment map never re-routes it.
        from backend.patchbot import telemetry as patchbot_telemetry

        pb = HECForwarder(patchbot_telemetry._config(), "tok")
        check("PatchBot's forwarder is never re-routed by HEC_THEME_INDEX_MAP",
              pb._build_event("tool", {"theme": "clientvalue", "tool": "x"})["index"] == settings.patchbot_hec_index
              and pb._build_event("tool", {"tool": "x"})["index"] == settings.patchbot_hec_index)

        cap = _Capture()
        logging.getLogger("backend.hec.config").addHandler(cap)
        try:
            settings.hec_theme_index_map = "clientvalue=client_value,oops,retail=_internal"
            got = asyncio.run(started([plain]))
        finally:
            logging.getLogger("backend.hec.config").removeHandler(cap)
        check("a bad entry in .env is skipped with a warning; the good one still routes, startup never fails",
              got.get("plain") == ("client_value", "gen_ai_log", "gen_ai_log")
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
            settings.hec_theme_index_map = "clientvalue=client_value"
            asyncio.run(rt.test_send(_cfg(token="tok")))
            check("an index named only by HEC_THEME_INDEX_MAP is tested too",
                  [[e["index"] for e in b] for b in made[-1].batches] == [["gen_ai_log"], ["client_value"]])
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


def main() -> int:
    test_parser()
    test_empty_map_changes_nothing()
    test_routing()
    test_batches_split_by_index()
    test_environment_map()
    test_connection_test()
    test_api_and_settings_form()
    refused = identity_isolation.requests_refused()
    check("no request reached Duo or Identity Intelligence", not refused, str(refused))
    print(f"\n{'OK' if not _fails else 'FAILED'}: {_fails} failure(s)")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
