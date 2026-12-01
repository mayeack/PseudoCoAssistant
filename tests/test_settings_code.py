"""The Settings code: generated into .env, never hardcoded (scripts/settings_code.py,
backend/middleware/settings_gate.py).

Offline: the .env is a temp file and nothing is restarted. Pins that
- the script writes one live SETTINGS_ACCESS_CODE line (after ACCESS_KEY),
  leaves every other byte alone, keeps the file's mode and backs it up (0600);
- a second run rotates the code, and the gate's cookie changes with it;
- --status never prints the code;
- the gate has no built-in code: unset, short or wrong codes unlock nothing;
- the code is on the log-redaction list.

Run:  venv/bin/python tests/test_settings_code.py
"""
from __future__ import annotations

import io
import os
import re
import stat
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import settings_code  # noqa: E402

_failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ok  {name}")
    else:
        print(f"  FAIL {name} {detail}")
        _failures.append(name)


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = settings_code.main(list(args))
    return rc, out.getvalue(), err.getvalue()


CODE_RE = re.compile(r"Settings code: ([A-Z0-9-]+)")
SHAPE = re.compile(r"^[ABCDEFGHJKMNPQRSTUVWXYZ2-9]{4}(-[ABCDEFGHJKMNPQRSTUVWXYZ2-9]{4}){4}$")

print("scripts/settings_code.py: writes one line, prints the code once")
tmp = Path(tempfile.mkdtemp(prefix="pseudoco-assistant-settings-code-"))
env = tmp / ".env"
BEFORE = "# comment\nAPP_VERSION=4.26.0\nACCESS_KEY=room-key-123456\nAI_PROVIDER=ollama\n"
env.write_text(BEFORE)
os.chmod(env, 0o600)

rc, out, err = run("--env-file", str(env))
m = CODE_RE.search(out)
code1 = m.group(1) if m else ""
check("exit 0, and the code is printed", rc == 0 and bool(code1), out + err)
check("the code is five groups of four, no look-alikes", bool(SHAPE.match(code1)), code1)
check("it is printed once", out.count(code1) == 1)
lines = env.read_text().splitlines()
check("one live line, right after ACCESS_KEY",
      lines == ["# comment", "APP_VERSION=4.26.0", "ACCESS_KEY=room-key-123456",
                f"SETTINGS_ACCESS_CODE={code1}", "AI_PROVIDER=ollama"], str(lines))
check("the file keeps its mode", stat.S_IMODE(env.stat().st_mode) == 0o600)
backups = sorted(tmp.glob(".env.bak.settings-code.*"))
check("a 0600 backup of the old file", len(backups) == 1 and backups[0].read_text() == BEFORE
      and stat.S_IMODE(backups[0].stat().st_mode) == 0o600)
check("without --restart it says to restart", "restart" in out and ("launchctl" in out or "systemctl" in out))

# Rotate: a second run replaces the line (an export form and a duplicate included).
env.write_text(env.read_text() + f"export SETTINGS_ACCESS_CODE=dup-{code1}\n")
for b in tmp.glob(".env.bak.settings-code.*"):
    b.unlink()
rc, out, _ = run("--env-file", str(env))
code2 = (CODE_RE.search(out) or [None, ""])[1]
lines = env.read_text().splitlines()
check("a second run makes a different code", rc == 0 and code2 and code2 != code1)
check("...and leaves exactly one live line, holding it",
      [ln for ln in lines if "SETTINGS_ACCESS_CODE" in ln] == [f"SETTINGS_ACCESS_CODE={code2}"], str(lines))
check("...and every other line as it was",
      [ln for ln in lines if "SETTINGS_ACCESS_CODE" not in ln]
      == ["# comment", "APP_VERSION=4.26.0", "ACCESS_KEY=room-key-123456", "AI_PROVIDER=ollama"])

# No ACCESS_KEY: appended at the end.
env2 = tmp / "plain.env"
env2.write_text("AI_PROVIDER=ollama")              # no trailing newline
rc, out, _ = run("--env-file", str(env2))
code3 = (CODE_RE.search(out) or [None, ""])[1]
check("no ACCESS_KEY: appended on its own line",
      rc == 0 and env2.read_text() == f"AI_PROVIDER=ollama\nSETTINGS_ACCESS_CODE={code3}\n", env2.read_text())

rc, out, _ = run("--env-file", str(env), "--status")
check("--status says it is set and never prints it", rc == 0 and "set (24 characters)" in out and code2 not in out, out)
env3 = tmp / "short.env"
env3.write_text("SETTINGS_ACCESS_CODE=short\n")
rc, out, _ = run("--env-file", str(env3), "--status")
check("--status flags a short code as locked", rc == 0 and "too short" in out, out)
env3.write_text("AI_PROVIDER=ollama\n")
rc, out, _ = run("--env-file", str(env3), "--status")
check("--status flags a missing code as locked", rc == 0 and "not set" in out, out)
check("--status writes nothing", env3.read_text() == "AI_PROVIDER=ollama\n")

rc, out, err = run("--env-file", str(tmp / "missing.env"))
check("no .env: exit 1, nothing written", rc == 1 and "not found" in err and not (tmp / "missing.env").exists())

print("backend/middleware/settings_gate.py: no built-in code")
os.environ["OTEL_ENABLED"] = "false"
from backend.config import settings  # noqa: E402
from backend.middleware import settings_gate  # noqa: E402
from backend.logging import redaction  # noqa: E402

source = (ROOT / "backend" / "middleware" / "settings_gate.py").read_text()
check("no code in source (no SETTINGS_ACCESS_CODE constant, no old code)",
      not hasattr(settings_gate, "SETTINGS_ACCESS_CODE") and "OneCisco" not in source)


class _Req:
    def __init__(self, cookie="", header=None):
        self.cookies = {settings_gate.COOKIE_NAME: cookie} if cookie else {}
        self.headers = {settings_gate.HEADER_NAME: header} if header is not None else {}


saved = settings.settings_access_code
try:
    settings.settings_access_code = ""
    check("unset: not configured, and no code is valid",
          not settings_gate.is_configured() and not settings_gate.code_is_valid("")
          and not settings_gate.code_is_valid("anything-at-all"))
    check("unset: no cookie opens it, an empty one included",
          settings_gate.session_token() == "" and not settings_gate.has_settings_access(_Req(""))
          and not settings_gate.has_settings_access(_Req("x" * 64)))
    settings.settings_access_code = "short-code"
    check("a code under 12 characters counts as unset",
          not settings_gate.is_configured() and not settings_gate.code_is_valid("short-code"))
    settings.settings_access_code = code1
    check("the generated code unlocks; a wrong one does not",
          settings_gate.code_is_valid(code1) and settings_gate.code_is_valid(f"  {code1}\n")
          and not settings_gate.code_is_valid(code2) and not settings_gate.code_is_valid(code1.lower()))
    cookie1 = settings_gate.session_token()
    check("the cookie is derived, never the code itself",
          settings_gate.has_settings_access(_Req(cookie1)) and code1 not in cookie1)
    settings.settings_access_code = code2
    check("rotating the code locks out the old cookie",
          not settings_gate.has_settings_access(_Req(cookie1))
          and settings_gate.has_settings_access(_Req(settings_gate.session_token())))
finally:
    settings.settings_access_code = saved

check("SETTINGS_ACCESS_CODE is one of the log-redaction secrets",
      "settings_access_code" in redaction.SECRET_SETTINGS)
check("the X-Settings-Code header is a redacted credential header",
      "x-settings-code" in redaction.SENSITIVE_HEADERS)

print("backend/middleware/settings_gate.py: the credential routes (D-01 A, 4.28.0)")
import logging  # noqa: E402

from fastapi import HTTPException  # noqa: E402

saved = settings.settings_access_code
try:
    settings.settings_access_code = code1
    check("the header name is X-Settings-Code", settings_gate.HEADER_NAME == "X-Settings-Code")
    check("the code in the header opens the credential routes",
          settings_gate.header_has_settings_access(_Req(header=code1))
          and settings_gate.request_has_settings_access(_Req(header=code1))
          and settings_gate.credentials_open(_Req(header=code1)))
    check("...and so does the md_settings cookie",
          settings_gate.credentials_open(_Req(cookie=settings_gate.session_token())))
    check("a wrong, empty, other-host or non-ASCII header does not",
          not any(settings_gate.credentials_open(_Req(header=h))
                  for h in (code2, "", code1.lower(), code1 + "x", "café", settings_gate.session_token())))
    check("the room key alone (no cookie, no header) does not", not settings_gate.credentials_open(_Req()))
    check("the header does not open the AI Trust Console (its guard reads the cookie only)",
          not settings_gate.has_settings_access(_Req(header=code1)))
    try:
        settings_gate.require_settings_access(_Req())
        raised = None
    except HTTPException as exc:
        raised = exc
    check("require_settings_access: 403 whose detail names the X-Settings-Code header",
          raised is not None and raised.status_code == 403 and "X-Settings-Code" in raised.detail
          and code1 not in raised.detail, str(raised and raised.detail))
    check("require_settings_access passes with the header", settings_gate.require_settings_access(_Req(header=code1)) is None)

    settings.settings_access_code = ""
    check("no code on the host: the credential routes stay on the room key",
          settings_gate.credentials_open(_Req()) and settings_gate.require_settings_access(_Req()) is None)
    check("no code on the host: no header value opens Settings itself",
          not settings_gate.header_has_settings_access(_Req(header="")) and not settings_gate.header_has_settings_access(_Req(header="x" * 24)))

    class _Cap(logging.Handler):
        def __init__(self):
            super().__init__()
            self.records = []

        def emit(self, record):
            self.records.append(record)

    cap = _Cap()
    gate_log = logging.getLogger("backend.middleware.settings_gate")
    gate_log.addHandler(cap)
    try:
        warned_unset = settings_gate.warn_if_unconfigured()
        settings.settings_access_code = code1
        warned_set = settings_gate.warn_if_unconfigured()
    finally:
        gate_log.removeHandler(cap)
    check("startup: one warning on a host without a code, none with one",
          warned_unset is True and warned_set is False and len(cap.records) == 1
          and cap.records[0].levelno == logging.WARNING and "/api/hec" in cap.records[0].getMessage(),
          str([r.getMessage() for r in cap.records]))
finally:
    settings.settings_access_code = saved

print()
if _failures:
    print(f"FAILED: {len(_failures)} check(s)")
    sys.exit(1)
print("All settings-code checks passed")
