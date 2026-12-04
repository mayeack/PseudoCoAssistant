"""AI Trust Console regression suite (docs/trust-console.md).

Covers the guard (the Settings code, 4.26.0), the engine (registry state, argv built only from
the registry, the run lifecycle with prompts and Stop, the passcode and
workshop-code paths that must never be logged), the API through a TestClient,
and the picker entry.

Standalone (no pytest required):
    venv/bin/python tests/test_trust_console.py

Side-effect-safe: the console runs over a temp folder with fake tools
(tests/trust_console_fakes.py). It never reads ~/.pseudoco-lab5, and it sends
nothing to Duo.
"""
import json
import logging
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))
os.environ["OTEL_ENABLED"] = "false"
os.environ.pop("SPLUNK_AO_O11Y_TOKEN", None)
os.environ["SPLUNK_AO_LOGGING_DISABLED"] = "1"
for _var in ("LAB5_CONSOLE_PYTHON", "LAB5_CONSOLE_REGISTRY", "LAB5_CONSOLE_SCRIPTS", "LAB5_CONSOLE_RUNS",
             "LAB5_CONSOLE_WT", "WORKSHOP_CODE_STATE"):
    os.environ.pop(_var, None)
# A credential the app would hold: no console tool may inherit it.
os.environ["ANTHROPIC_API_KEY"] = "sk-test-must-not-reach-a-console-tool"

import backend.config  # noqa: F401,E402
from backend.config import settings  # noqa: E402

import trust_console_fakes as fakes  # noqa: E402

_tmp = Path(tempfile.mkdtemp(prefix="pseudoco-assistant-trustconsole-"))
HOME = _tmp / "lab5"
WORKTREE = fakes.build(HOME)
settings.trust_console_home = str(HOME)
settings.trust_console_enabled = True
settings.prewarm_llm = False
settings.duo_enabled = False
settings.access_key = ""
# The Settings code is the console's gate. No built-in one: the suite sets its own.
SETTINGS_CODE = "TEST-SETT-INGS-CODE-0001"
settings.settings_access_code = SETTINGS_CODE

import identity_isolation  # noqa: E402  (no real Duo / CII, whatever .env holds)

identity_isolation.isolate(settings)

from backend.trust_console import engine, guard  # noqa: E402

_failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ok  {name}")
    else:
        print(f"  FAIL {name} {detail}")
        _failures.append(name)


def raises(kind, fn, *args):
    try:
        fn(*args)
    except kind as exc:
        return str(exc) or kind.__name__
    except Exception as exc:  # noqa: BLE001
        return ""
    return ""


def wait_for(cond, seconds=15.0):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def console():
    return engine.Console(HOME, python=sys.executable, worktree=WORKTREE)


def index_statuses(path):
    """Each run's statuses in index.jsonl, in the order they were written."""
    out = {}
    for line in path.read_text().splitlines() if path.is_file() else []:
        row = json.loads(line)
        out.setdefault(row.get("id"), []).append(row.get("status"))
    return out


def index_settled(path):
    """Every run in the index has its end row. A run's status is published
    before its end row is appended (engine._pump, and _stop for a stopped
    run), so a check that reads the file waits on the file, not the status."""
    return all(statuses[-1] != "running" for statuses in index_statuses(path).values())


# ------------------------------------------------------------------- the guard
print("Guard: the page's own Origin only")
check("Origin: none (a same-origin GET) is fine", guard.origin_ok(None, "localhost:8001") and guard.origin_ok("", "x"))
check("Origin: the host serving the page, local or public",
      guard.origin_ok("http://localhost:8001", "localhost:8001")
      and guard.origin_ok("https://pseudocoassistant.com", "pseudocoassistant.com")
      and guard.origin_ok("https://PseudoCoAssistant.com", "pseudocoassistant.com"))
check("Origin: another site, another port, null or no Host is refused",
      not guard.origin_ok("https://evil.example", "pseudocoassistant.com")
      and not guard.origin_ok("http://localhost:9000", "localhost:8001")
      and not guard.origin_ok("https://pseudocoassistant.com.evil.example", "pseudocoassistant.com")
      and not guard.origin_ok("null", "localhost:8001")
      and not guard.origin_ok("file://localhost:8001", "localhost:8001")
      and not guard.origin_ok("http://localhost:8001", None))
check("no local-only rule is left (4.26.0: the Settings code is the gate)",
      not any(hasattr(guard, n) for n in ("is_local", "PROXY_HEADERS", "LOOPBACK", "allowed_hosts")))
check("the token is per process and long", len(guard.token()) >= 24 and guard.token() == guard.token())

# ------------------------------------------------------------------- the engine
print("Engine: registry state")
c = console()
check("a host without the folder has no console",
      "not installed" in engine.Console(_tmp / "nowhere", python=sys.executable).unavailable_reason())
check("a host without the Lab 5 interpreter has no console",
      "not installed" in engine.Console(HOME, python=str(_tmp / "no-python")).unavailable_reason())
check("the fake home is a console", c.unavailable_reason() == "")
st = c.state()
t1 = st["batches"][0]
check("the batch is discovered with its arms from the script", t1["id"] == "T1" and [a["id"] for a in t1["arms"]] == ["A1", "A2", "B1", "Z9"])
check("arm notes come from the registry", next(a for a in t1["arms"] if a["id"] == "B1")["enabled"] is False)
scen = {s["id"]: s for s in st["scenarios"]}
check("scenario arms are resolved as BATCH:ARM", scen["scen-a"]["arms"] == [{"batch": "T1", "arm": "A1"}, {"batch": "T1", "arm": "A2"}])
check("a name the script no longer has is reported", scen["scen-gone"]["missing"] == ["T1:NOPE"])
check("an arm no scenario lists is shown as unmapped", scen["unmapped"]["arms"] == [{"batch": "T1", "arm": "Z9"}])
cmds = {x["id"]: x for x in st["commands"]}
check("{wt} resolves to the checkout", cmds["cmd-ok"]["script"] == str(WORKTREE / "tool.py") and cmds["cmd-ok"]["enabled"])
check("a disabled or missing command is not enabled", not cmds["cmd-off"]["enabled"] and not cmds["cmd-missing"]["enabled"])
check("the roster and the workshop code are in the state",
      [p["username"] for p in st["personas"]["personas"]] == ["pat.fake", "lee.fake"] and st["workshop_code"]["available"] is True)
check("state carries no active run and a clock", st["active"] is None and st["now"].endswith("Z"))
_calls = []
_real_tool = c._tool
c._tool = lambda args, **kw: (_calls.append(args[:1]), _real_tool(args, **kw))[1]
c.state(); c.state()
check("unchanged scripts are not re-read on every state request", _calls == [], str(_calls))
c._tool = _real_tool

print("Engine: argv comes from the registry, never from the page")
PY = [sys.executable, "-I", "-u", "-X", "utf8"]
SCRIPT = str(HOME / "scripts" / "spike_batch_t1.py")
argv, kind, title = c.build({"type": "action", "batch": "T1", "action": "plan"}, {})
check("an action runs its registry argv", argv == PY + [SCRIPT, "plan"] and kind == "read" and title == "T1 Plan")
argv, _, _ = c.build({"type": "action", "batch": "T1", "action": "run_all", "argv": ["--evil"], "extra": "; rm -rf /"},
                     {"again": True, "window": True, "--evil": True, "nope": True})
check("only an option the action lists is added; page text never reaches argv", argv == PY + [SCRIPT, "run", "--again"], str(argv))
check("an option must be exactly true", c.build({"type": "action", "batch": "T1", "action": "run_all"}, {"again": "yes"})[0] == PY + [SCRIPT, "run"])
argv, kind, _ = c.build({"type": "arm", "batch": "T1", "arm": "A1"}, {})
check("an arm runs the batch's arm_argv", argv == PY + [SCRIPT, "run", "--only", "A1"] and kind == "live")
check("a disabled arm is refused", "disabled" in raises(ValueError, c.build, {"type": "arm", "batch": "T1", "arm": "B1"}, {}))
for _bad in ({"type": "action", "batch": "NOPE", "action": "plan"}, {"type": "action", "batch": "T1", "action": "nope"},
             {"type": "action", "batch": "T1", "action": ["plan"]}, {"type": "arm", "batch": "T1", "arm": "A1; id"},
             {"type": "command", "id": "nope"}, {"type": "scenario", "id": "nope"}, {"type": "shell", "cmd": "id"}, {}):
    check(f"refused: {json.dumps(_bad)}", bool(raises(ValueError, c.build, _bad, {})))
check("a disabled command is refused", "disabled" in raises(ValueError, c.build, {"type": "command", "id": "cmd-off"}, {}))
argv, kind, _ = c.build({"type": "command", "id": "cmd-ok"}, {"quiet": True, "loud": True})
check("a command runs its registry argv and listed options", argv == PY + [str(WORKTREE / "tool.py"), "selfcheck", "--quiet"])
argv, kind, title = c.build({"type": "scenario", "id": "scen-a", "mode": "live"}, {"again": True})
check("a tile runs every runnable arm in one --only", argv == PY + [SCRIPT, "run", "--only", "A1,A2", "--again"] and kind == "live", str(argv))
argv, kind, title = c.build({"type": "scenario", "id": "scen-a", "mode": "dry"}, {"again": True})
check("a tile's dry run adds dry_extra and no live option",
      argv == PY + [SCRIPT, "run", "--only", "A1,A2", "--dry-run", "--allow-window"] and kind == "dry" and title.endswith("dry run"))
check("a tile with no runnable arm is refused", "none of its arms" in raises(ValueError, c.build, {"type": "scenario", "id": "scen-b"}, {}))
check("the unmapped tile is refused", bool(raises(ValueError, c.build, {"type": "scenario", "id": "unmapped"}, {})))

print("Engine: runs")
run = c.start_run({"type": "action", "batch": "T1", "action": "env"}, {})
check("a read action finishes ok", wait_for(lambda: run.status == "ok"), run.status)
_env_line = next((ln for ln in run.text.splitlines() if ln.startswith("ENV ")), "")
check("a tool inherits no app credential", "ANTHROPIC_API_KEY" not in _env_line and "HOME" in _env_line, _env_line)
check("a tool is told where the workshop-code state is", "WORKSHOP_CODE_STATE" in _env_line)
_log = HOME / "console" / "runs" / f"{run.id}.log"
check("the run log is private", _log.is_file() and stat.S_IMODE(_log.stat().st_mode) == 0o600)
_index = HOME / "console" / "runs" / "index.jsonl"
wait_for(lambda: index_statuses(_index).get(run.id) == ["running", "ok"])
check("the index is private and has the start and the end",
      stat.S_IMODE(_index.stat().st_mode) == 0o600 and [json.loads(x)["status"] for x in _index.read_text().splitlines()] == ["running", "ok"])
check("history lists it", c.history()[0]["id"] == run.id and c.history()[0]["status"] == "ok")
check("a finished run reads back from its log", "ARGS env" in engine.Console(HOME, python=sys.executable).run_view(run.id, 0)["text"])
check("an unknown or malformed run id is no run", c.run_view("nope", 0) is None and c.run_view("../registry", 0) is None)

live = c.start_run({"type": "arm", "batch": "T1", "arm": "A1"}, {})
check("a second run is refused while one is going",
      "still running" in raises(RuntimeError, c.start_run, {"type": "action", "batch": "T1", "action": "plan"}, {}))
check("the page is told when the script waits", wait_for(lambda: live.view(0)["waiting"] and live.view(0)["prompt_known"]),
      repr(live.view(0)))
check("state shows the live run", c.state()["active"]["id"] == live.id)
check("input must be one short line",
      bool(raises(ValueError, c.send_input, live, "x" * 65)) and bool(raises(ValueError, c.send_input, live, "a\nb")))
c.send_input(live, "")
check("after Enter it asks for yes", wait_for(lambda: "Type yes" in live.text))
c.send_input(live, "yes")
check("the run ends ok after yes", wait_for(lambda: live.status == "ok") and "SENT" in live.text, live.status)
check("the answers are in the log", "[console sent Enter]" in live.text and "[console sent 'yes']" in live.text)
check("input to a finished run is refused", bool(raises(RuntimeError, c.send_input, live, "")))

slow = c.start_run({"type": "action", "batch": "T1", "action": "slow"}, {})
wait_for(lambda: "ARGS slow" in slow.text)
c.stop_run(slow)
check("Stop interrupts the run", wait_for(lambda: slow.status == "stopped" and slow.rc is not None), f"{slow.status} rc={slow.rc}")
check("a stopped run frees the console", c.start_run({"type": "action", "batch": "T1", "action": "plan"}, {}) is not None)
wait_for(lambda: c.state()["active"] is None)
slow2 = c.start_run({"type": "action", "batch": "T1", "action": "slow"}, {})
c.shutdown()
check("app shutdown stops a run still going", wait_for(lambda: slow2.status == "stopped"), slow2.status)

print("Engine: a passcode and the workshop code are never logged")
RUNS = HOME / "console" / "runs"


def in_runs(needle):
    return any(needle in p.read_text(errors="replace") for p in RUNS.iterdir() if p.is_file())


wait_for(lambda: index_settled(_index))
_before = len(_index.read_text().splitlines())
got = c.issue_passcode("pat.fake")
check("a passcode is issued for a roster identity", got == {"user": "pat.fake", "name": "Pat Fake", "counter": 1, "code": fakes.PASSCODE})
check("each issue reserves the next counter", c.issue_passcode("pat.fake")["counter"] == 2)
check("an unknown identity is refused", bool(raises(ValueError, c.issue_passcode, "mallory")) and bool(raises(ValueError, c.issue_passcode, "")))
check("a passcode makes no run and no index row", len(_index.read_text().splitlines()) == _before and not in_runs(fakes.PASSCODE))

FUTURE = int(time.time()) + 7200
for _name, _body in (("no identity", {"users": [], "code": fakes.WORKSHOP_CODE, "until": FUTURE}),
                     ("an identity that is not eligible", {"users": ["lee.fake"], "code": fakes.WORKSHOP_CODE, "until": FUTURE}),
                     ("a username that is not one", {"users": ["pat.fake --evil"], "code": fakes.WORKSHOP_CODE, "until": FUTURE}),
                     ("a code that is not 9 digits", {"users": ["pat.fake"], "code": "12345678", "until": FUTURE}),
                     ("no expiry", {"users": ["pat.fake"], "code": fakes.WORKSHOP_CODE, "until": None}),
                     ("a boolean expiry", {"users": ["pat.fake"], "code": fakes.WORKSHOP_CODE, "until": True})):
    check(f"workshop code: {_name} is refused", bool(raises(ValueError, c.workshop_code_action, "set", _body)))
check("workshop code: an unknown action is refused", bool(raises(ValueError, c.workshop_code_action, "dump", {})))
check("workshop code: the tool's own refusal comes back in its words",
      "in the past" in raises(ValueError, c.workshop_code_action, "set", {"users": ["pat.fake"], "code": fakes.WORKSHOP_CODE, "until": 5}))
done = c.workshop_code_action("set", {"users": ["pat.fake"], "code": fakes.WORKSHOP_CODE, "until": FUTURE})
check("workshop code: set answers without the code", done["ok"] and fakes.WORKSHOP_CODE not in json.dumps(done))
check("workshop code: the state shows it active, without the code",
      c.state()["workshop_code"]["current"]["phase"] == "active" and fakes.WORKSHOP_CODE not in json.dumps(c.state()))
check("workshop code: the state file holds no code", fakes.WORKSHOP_CODE not in (HOME / "console" / "workshop-code.json").read_text())
check("workshop code: show returns it", c.workshop_code_action("show", {})["code"] == fakes.WORKSHOP_CODE)
check("workshop code: check asks Duo", c.workshop_code_action("check", {})["live"] is True)
check("workshop code: nothing in the run logs or the index", not in_runs(fakes.WORKSHOP_CODE))
check("workshop code: revoke", c.workshop_code_action("revoke", {})["current"]["status"] == "revoked")

# ------------------------------------------------------------------- the API
print("API: behind the Settings code, on this computer and through the public URL alike")
os.environ["LAB5_CONSOLE_PYTHON"] = sys.executable
os.environ["LAB5_CONSOLE_WT"] = str(WORKTREE)
engine.reset()

from fastapi.testclient import TestClient  # noqa: E402
from backend.main import app  # noqa: E402

TOKEN = {"X-Console-Token": guard.token()}
STATE = "/api/trust-console/state"
LOGIN_NEXT = "/settings-login?next=%2Ftrust-console-ui"
# What cloudflared adds to every request it forwards.
TUNNEL_HEADERS = {"Cf-Connecting-Ip": "203.0.113.9", "X-Forwarded-For": "203.0.113.9",
                  "X-Forwarded-Proto": "https", "Cdn-Loop": "cloudflare"}


def browser(base_url="http://localhost:8001", peer="127.0.0.1", headers=None):
    return TestClient(app, base_url=base_url, client=(peer, 50123), headers=headers or {})


def unlock(client, code=SETTINGS_CODE):
    return client.post("/settings-login", data={"access_code": code, "next": "/trust-console-ui"},
                       follow_redirects=False)


def passcode_from(client, extra=None):
    return client.post("/api/trust-console/passcode", json={"user": "pat.fake"}, headers={**TOKEN, **(extra or {})})


for _name, _client in (("this computer's browser, Settings locked", browser()),
                       ("an attendee's browser", TestClient(app)),
                       ("the public URL, Settings locked",
                        browser("https://pseudocoassistant.com", headers=TUNNEL_HEADERS))):
    page_r = _client.get("/trust-console-ui", follow_redirects=False)
    api_r = _client.get(STATE, headers=TOKEN)
    post_r = passcode_from(_client)
    check(f"{_name}: the page sends it to the Settings login",
          page_r.status_code == 303 and page_r.headers.get("location") == LOGIN_NEXT,
          f"{page_r.status_code} {page_r.headers.get('location')}")
    check(f"{_name}: the state and a passcode are 403, Settings locked",
          (api_r.status_code, post_r.status_code) == (403, 403) and fakes.PASSCODE not in post_r.text
          and api_r.json()["detail"] == guard.SETTINGS_LOCKED, f"{api_r.status_code} {post_r.status_code}")
    check(f"{_name}: server-info says no console", _client.get("/api/server-info").json()["trust_console"] is False)

room = TestClient(app)                                                    # an attendee
wrong = unlock(room, "WRONG-CODE-0000-0000-0000")
check("a wrong Settings code unlocks nothing",
      "md_settings" not in wrong.cookies and room.get(STATE, headers=TOKEN).status_code == 403
      and "error=1" in wrong.headers.get("location", ""))
forged = browser(headers={"Cookie": "md_settings=" + "0" * 64})
check("a made-up Settings cookie unlocks nothing", forged.get(STATE, headers=TOKEN).status_code == 403)

local = browser()                                                         # this computer, Settings unlocked
tunnel = browser("https://pseudocoassistant.com", headers=TUNNEL_HEADERS)  # the public URL, Settings unlocked
r = unlock(tunnel)
check("unlocking Settings on the public URL goes on to the console",
      r.status_code == 303 and r.headers.get("location") == "/trust-console-ui" and "md_settings" in r.cookies,
      f"{r.status_code} {r.headers.get('location')}")
check("the cookie is derived from the code, never the code itself", SETTINGS_CODE not in str(r.cookies.get("md_settings")))
unlock(local)
for _name, _client, _origin in (("this computer's browser", local, "http://localhost:8001"),
                                ("the public URL", tunnel, "https://pseudocoassistant.com")):
    page = _client.get("/trust-console-ui")
    check(f"{_name}, Settings unlocked: the page", page.status_code == 200 and "<title>AI Trust Console" in page.text,
          f"{page.status_code}")
    check(f"{_name}: server-info offers the console", _client.get("/api/server-info").json()["trust_console"] is True)
    ok = _client.get(STATE, headers={**TOKEN, "Origin": _origin})
    check(f"{_name}: the token and the page's own Origin open the state",
          ok.status_code == 200 and ok.json()["batches"][0]["id"] == "T1" and ok.headers["cache-control"] == "no-store",
          f"{ok.status_code}")
    check(f"{_name}: another site's Origin is refused",
          _client.get(STATE, headers={**TOKEN, "Origin": "https://evil.example"}).status_code == 403)
check("the public URL's Origin is refused on this computer's host, and the reverse",
      local.get(STATE, headers={**TOKEN, "Origin": "https://pseudocoassistant.com"}).status_code == 403
      and tunnel.get(STATE, headers={**TOKEN, "Origin": "http://localhost:8001"}).status_code == 403)

page = local.get("/trust-console-ui")
check("the page carries the token, not the placeholder", guard.token() in page.text and "__CONSOLE_TOKEN__" not in page.text)
check("the page is never cached and cannot be framed",
      page.headers["cache-control"] == "no-store" and "frame-ancestors 'none'" in page.headers["content-security-policy"]
      and "connect-src 'self'" in page.headers["content-security-policy"])
check("no token: 403, told to reload", local.get(STATE).status_code == 403 and "reload" in local.get(STATE).json()["detail"])
check("a wrong token: 403", local.get(STATE, headers={"X-Console-Token": "x" * 32}).status_code == 403)

relock = browser()
unlock(relock)
check("Lock Settings closes the console again",
      relock.get(STATE, headers=TOKEN).status_code == 200
      and relock.get("/settings-logout", follow_redirects=False).status_code in (302, 303)
      and relock.get(STATE, headers=TOKEN).status_code == 403
      and relock.get("/trust-console-ui", follow_redirects=False).status_code == 303)
settings.settings_access_code = "TEST-SETT-INGS-CODE-0002"
check("a new Settings code locks out every browser unlocked with the old one",
      local.get(STATE, headers=TOKEN).status_code == 403 and tunnel.get(STATE, headers=TOKEN).status_code == 403
      and local.get("/trust-console-ui", follow_redirects=False).status_code == 303
      and local.get("/api/server-info").json()["trust_console"] is False)
settings.settings_access_code = ""
check("no Settings code on the host: the login refuses, and nothing opens the console",
      "error=unset" in unlock(browser()).headers.get("location", "")
      and 'data-unset="1"' in browser().get("/settings-login").text
      and local.get(STATE, headers=TOKEN).status_code == 403)
settings.settings_access_code = SETTINGS_CODE
check("...and the code back: the old cookies work again", local.get(STATE, headers=TOKEN).status_code == 200
      and 'data-unset' not in browser().get("/settings-login").text)

settings.trust_console_enabled = False
check("the switch off: 404 even with Settings unlocked, and server-info says no console",
      local.get("/trust-console-ui").status_code == 404 and local.get(STATE, headers=TOKEN).status_code == 404
      and local.get("/api/server-info").json()["trust_console"] is False)
settings.trust_console_enabled = True
settings.trust_console_home = str(_tmp / "nowhere")
engine.reset()
check("a host without the folder: 404 even with Settings unlocked, and server-info says no console",
      local.get("/trust-console-ui").status_code == 404 and local.get(STATE, headers=TOKEN).status_code == 404
      and local.get("/api/server-info").json()["trust_console"] is False)
settings.trust_console_home = str(HOME)
engine.reset()

settings.access_key = "room-key"
check("the room access key is still the outer gate",
      local.get("/trust-console-ui").status_code == 401 and local.get(STATE, headers=TOKEN).status_code == 401
      and local.get(STATE, headers={**TOKEN, "X-Access-Key": "room-key"}).status_code == 200)
check("the room key alone never opens the console",
      room.get(STATE, headers={**TOKEN, "X-Access-Key": "room-key"}).status_code == 403
      and room.get("/trust-console-ui", headers={"X-Access-Key": "room-key"}, follow_redirects=False).status_code == 303)
settings.access_key = ""

print("API: runs, prompts and refusals")


def post(path, body=None, **kw):
    return local.post("/api/trust-console" + path, json={} if body is None else body, headers=TOKEN, **kw)


def view(rid):
    return local.get(f"/api/trust-console/runs/{rid}?offset=0", headers=TOKEN).json()


started = post("/run", {"target": {"type": "action", "batch": "T1", "action": "plan"}, "options": {}})
rid = started.json()["run"]["id"]
check("POST /run starts a registry action", started.status_code == 200 and started.json()["run"]["kind"] == "read")
check("GET /runs/<id> follows it to the end", wait_for(lambda: view(rid)["status"] == "ok") and "ARGS plan" in view(rid)["text"])
bad = post("/run", {"target": {"type": "action", "batch": "T1", "action": "rm -rf"}})
check("a target outside the registry is a 409 in the engine's words", bad.status_code == 409 and bad.json() == {"error": "unknown action"})
check("a target that is not an object is refused", post("/run", {"target": "plan", "options": ["again"]}).status_code == 409)
check("an unknown run is 404", local.get("/api/trust-console/runs/nope", headers=TOKEN).status_code == 404
      and post("/runs/nope/stop").status_code == 404 and post("/runs/nope/input", {"text": ""}).status_code == 404)
arm = post("/run", {"target": {"type": "scenario", "id": "scen-a", "mode": "live"}}).json()["run"]
check("a tile records its scenario", arm["scenario"] == "scen-a" and "--only A1,A2" in arm["argv"])
check("the busy console refuses a second run", "still running" in post("/run", {"target": {"type": "action", "batch": "T1", "action": "plan"}}).json()["error"])
wait_for(lambda: view(arm["id"])["waiting"])
check("a long answer is refused", post(f"/runs/{arm['id']}/input", {"text": "y" * 65}).status_code == 409)
check("Enter, then yes", post(f"/runs/{arm['id']}/input", {"text": ""}).json() == {"ok": True}
      and wait_for(lambda: "Type yes" in view(arm["id"])["text"]) and post(f"/runs/{arm['id']}/input", {"text": "yes"}).status_code == 200
      and wait_for(lambda: view(arm["id"])["status"] == "ok"))
slow_id = post("/run", {"target": {"type": "action", "batch": "T1", "action": "slow"}}).json()["run"]["id"]
wait_for(lambda: "ARGS slow" in view(slow_id)["text"])
check("Stop over the API", post(f"/runs/{slow_id}/stop").json() == {"ok": True} and wait_for(lambda: view(slow_id)["status"] == "stopped"))
form = local.post("/api/trust-console/run", content="target=plan", headers={**TOKEN, "Content-Type": "application/x-www-form-urlencoded"})
check("a form post is not read as a request", form.status_code == 422)

print("API: a passcode and the workshop code leave no trace")


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.seen = []

    def emit(self, record):
        self.seen.append(record.getMessage() + " " + repr(record.__dict__))


_cap, _root = _Capture(), logging.getLogger()
_level = _root.level
_root.addHandler(_cap)
_root.setLevel(logging.DEBUG)
wait_for(lambda: index_settled(_index) and index_statuses(_index).get(slow_id, [""])[-1] == "stopped")
_rows = len(_index.read_text().splitlines())
issued = post("/passcode", {"user": "pat.fake"})
check("POST /passcode answers with the code", issued.status_code == 200 and issued.json()["code"] == fakes.PASSCODE
      and issued.headers["cache-control"] == "no-store")
check("an unknown identity is a 409", post("/passcode", {"user": "mallory"}).json() == {"error": "unknown persona"})
check("workshop code: an unknown action is 404", post("/workshop-code/dump").status_code == 404)
check("workshop code: a bad code is a 409", post("/workshop-code/set", {"users": ["pat.fake"], "code": "1", "until": FUTURE}).status_code == 409)
set_r = post("/workshop-code/set", {"users": ["pat.fake"], "code": fakes.WORKSHOP_CODE, "until": FUTURE})
show_r = post("/workshop-code/show")
check("workshop code: set, then show answers with it",
      set_r.status_code == 200 and fakes.WORKSHOP_CODE not in set_r.text and show_r.json()["code"] == fakes.WORKSHOP_CODE)
check("workshop code: revoke", post("/workshop-code/revoke").json()["current"]["status"] == "revoked")
_root.removeHandler(_cap)
_root.setLevel(_level)
check("the requests were logged at all (the capture works)", any("/api/trust-console/passcode" in s for s in _cap.seen))
check("no log record holds the passcode or the workshop code",
      not any(fakes.PASSCODE in s or fakes.WORKSHOP_CODE in s for s in _cap.seen))
check("no run log or index row holds them", len(_index.read_text().splitlines()) == _rows
      and not in_runs(fakes.PASSCODE) and not in_runs(fakes.WORKSHOP_CODE))

# ------------------------------------------------------------------- the page, the picker, the repo
print("Page and picker")
PAGE = (ROOT / "backend" / "trust_console" / "page.html").read_text()
INDEX = (ROOT / "frontend" / "index.html").read_text()
CHAT_JS = (ROOT / "frontend" / "js" / "chat.js").read_text()
check("the page is not under frontend/, so /static never serves it",
      not list((ROOT / "frontend").glob("trust-console*")) and room.get("/static/trust-console.html").status_code == 404
      and local.get("/static/trust-console.html").status_code == 404)
check("every API call on the page goes to /api/trust-console",
      PAGE.count('"/api/trust-console/') + PAGE.count("`/api/trust-console/") == 10
      and not re.search(r'["`]/api/(?!trust-console/)', PAGE))
check("the page has one token placeholder and sends it on every call",
      PAGE.count("__CONSOLE_TOKEN__") == 1 and '"X-Console-Token": TOKEN' in PAGE)
check("the page shows the guard's own refusal", 'typeof j.detail === "string"' in PAGE)
check("the page links back to the chat page", 'href: "/app", class: "nav-link"' in PAGE)
check("the page ships no address and no local path",
      not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", PAGE) and "/Applications/" not in PAGE and "start.sh" not in PAGE)
check("the registry and the tools stay outside the repository",
      not list(ROOT.glob("**/spike_batch*.py")) and not (ROOT / "backend" / "trust_console" / "registry.json").exists())
group = INDEX[INDEX.index('<optgroup id="themeFacilitator"'):]
group = group[:group.index("</optgroup>")]
check("the picker lists the console in its own group, hidden until the server allows it",
      'label="Facilitator"' in group and " hidden" in group.split(">", 1)[0] and " disabled" in group.split(">", 1)[0]
      and '<option value="page:trust-console" data-href="/trust-console-ui">AI Trust Console</option>' in group)
check("the group sits after the PatchBot pages", INDEX.index('id="themePages"') < INDEX.index('id="themeFacilitator"'))
check("the group follows server-info trust_console",
      "applyFacilitatorPages(data.trust_console === true)" in CHAT_JS and "getElementById('themeFacilitator')" in CHAT_JS)
SETTINGS_HTML = (ROOT / "backend" / "pages" / "settings.html").read_text()
SETTINGS_JS = (ROOT / "frontend" / "js" / "settings.js").read_text()
_header = SETTINGS_HTML[SETTINGS_HTML.index('href="/settings-logout"'):]
_header = _header[:_header.index("</div>")]
check("Settings links to the console right after Lock Settings, hidden until server-info answers",
      '<span id="trustConsoleNav" hidden> |' in _header
      and '<a id="trustConsoleLink" href="/trust-console-ui"' in _header
      and _header.index("Lock Settings") < _header.index("AI Trust Console"))
check("the Settings link follows server-info trust_console, greyed with the reason on a host without one",
      "renderTrustConsoleLink(d)" in SETTINGS_JS and "d.trust_console === true" in SETTINGS_JS
      and "TRUST_CONSOLE_HOME" in SETTINGS_JS and "aria-disabled" in SETTINGS_JS)
check("no PatchBot page menu lists the console",
      all("trust-console" not in (ROOT / "frontend" / f).read_text() for f in ("patchbot.html", "changeboard.html", "attack.html")))

print("Tracing and version")
_sh = (ROOT / "run.sh").read_text()
_otel = _sh[_sh.index('    export OTEL_PYTHON_EXCLUDED_URLS="${OTEL_PYTHON_EXCLUDED_URLS:+'):_sh.index("    exec opentelemetry-instrument")]
_block = "\n".join(ln for ln in _otel.splitlines() if not ln.lstrip().startswith("echo "))


def excluded(env):
    out = subprocess.run(["bash", "-c", _block + '\nprintf "%s|%s" "$OTEL_PYTHON_EXCLUDED_URLS" "${OTEL_PYTHON_FASTAPI_EXCLUDED_URLS-UNSET}"'],
                         capture_output=True, text=True, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **env})
    return out.stdout


check("run.sh keeps the console out of request spans", excluded({}) == "auth/duo/callback,trust-console|UNSET", excluded({}))
check("run.sh adds it to a FastAPI-specific list too",
      excluded({"OTEL_PYTHON_FASTAPI_EXCLUDED_URLS": "health"}) == "auth/duo/callback,trust-console|health,auth/duo/callback,trust-console")
check("the exclusion covers the page and the API",
      all(re.search("trust-console", u) for u in ("http://localhost:8001/trust-console-ui", "http://localhost:8001" + STATE)))
_env_example = (ROOT / ".env.example").read_text()
check("the version moved in both places", f"APP_VERSION={type(settings).model_fields['app_version'].default}" in _env_example)
check(".env.example documents the switch", "# TRUST_CONSOLE_ENABLED=true" in _env_example and "# TRUST_CONSOLE_HOME=" in _env_example)
check("tests/run_all.sh runs this suite", "tests/test_trust_console.py" in (ROOT / "tests" / "run_all.sh").read_text())

if _failures:
    print(f"\n{len(_failures)} FAILED: {_failures}")
    sys.exit(1)
print("\nAll AI Trust Console checks passed.")
