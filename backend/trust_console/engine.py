"""The AI Trust Console's engine: registry loader, argv builder and run manager.

It runs the same terminal commands the facilitator would type (the
``spike_batch*.py`` runners, ``persona_activity.py``, ``next_passcode.py``,
``workshop_code.py``) as subprocesses, keeps their output, and answers their
prompts ("Press Enter", "Type yes"). It adds no sign-in logic of its own, so
the page and the terminal always do the same thing.

Rules this module keeps (docs/trust-console.md):

- **argv comes from the registry.** The browser names a registry id (a batch
  action, an arm, a scenario tile or a command) and ticks options that entry
  lists. The argv is built here from ``registry.json`` and the batch scripts'
  own ``ARMS``, never from text the page sent.
- **One run at a time.** The HOTP counters and the Duo pushes must not
  interleave.
- **A passcode or the workshop code is never logged.** ``issue_passcode`` and
  ``workshop_code_action`` are separate paths from ``start_run``: they return
  the value to the caller and write no run log, no index row and no log record.
- **Children get a small environment** (``_child_env``): the app's own
  environment holds provider and Splunk credentials the tools have no use for.

No FastAPI here: ``backend/routers/trust_console.py`` is the HTTP side.
"""
from __future__ import annotations

import codecs
import json
import os
import re
import secrets
import signal
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[2]
# The checkout the Lab 5 tools were written against. The registry's command
# scripts name it as {wt}; when it is gone, {wt} is this checkout.
LAB5_WORKTREE = Path("/Applications/DemoBot/.claude/worktrees/lab5-identity")

PROMPT_RE = re.compile(r"(press enter|type yes|\?\s*$|:\s*$)", re.I)
MAX_INPUT = 64
RUN_ID_RE = re.compile(r"^[\w-]{1,64}$")
WC_USER_RE = re.compile(r"^[a-z0-9._@-]{1,64}$")
WC_CODE_RE = re.compile(r"^[0-9]{9}$")
WC_TTL_S = 60.0

# What a tool may inherit from the app's environment: enough to find its
# interpreter, the Keychain and the network, and nothing the app holds a
# credential in.
_ENV_KEEP = ("HOME", "USER", "LOGNAME", "PATH", "SHELL", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
             "__CF_USER_TEXT_ENCODING", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
             "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")

# Run inside the Lab 5 interpreter to read a batch script's arm list. The
# script is imported, so its main() does not run.
INTROSPECT = r'''
import json, sys, importlib.util
p = sys.argv[1]
spec = importlib.util.spec_from_file_location("lab5_console_batch", p)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
arms = []
if hasattr(m, "ARMS"):
    opt = set(getattr(m, "OPTIONAL", set()) or set())
    after = getattr(m, "AFTER", {}) or {}
    for a in m.ARMS:
        sid, user, kind, place, q, expect = a[:6]
        arms.append({"id": sid, "user": user, "kind": kind, "ip": place.ipaddr, "host": place.hostname,
                     "question": q, "expect": list(expect), "optional": sid in opt,
                     "after": list(after[sid]) if sid in after else None})
elif hasattr(m, "SPIKES"):
    for s in m.SPIKES:
        sid, user, q, home, away, kind, gap = s[:7]
        arms.append({"id": sid, "user": user, "kind": kind, "ip": away.ipaddr, "host": away.hostname,
                     "home_ip": home.ipaddr, "home_host": home.hostname, "question": q,
                     "expect": list(getattr(m, "CHECKS", [])), "optional": False, "gap_s": gap})
print(json.dumps({"arms": arms}))
'''


def utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def display_argv(argv: List[str]) -> str:
    out = []
    for a in argv:
        a = a.replace(str(Path.home()), "~")
        out.append(a if re.match(r"^[\w./~:=,@+-]+$", a) else json.dumps(a))
    return " ".join(out)


def _child_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_KEEP if os.environ.get(k)}
    env.setdefault("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
    env.update(extra or {})
    return env


class Run:
    """One subprocess: its output so far, its log file and its status."""

    def __init__(self, runs_dir: Path, rid: str, title: str, argv: List[str], kind: str) -> None:
        self.id, self.title, self.argv, self.kind = rid, title, argv, kind
        self.text, self.lock = "", threading.Lock()
        self.status, self.rc = "running", None
        self.started, self.ended, self.last_output = time.time(), None, time.time()
        runs_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(runs_dir / f"{rid}.log", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self.log = os.fdopen(fd, "w", encoding="utf-8")
        self.proc: Optional[subprocess.Popen] = None
        self.scenario: Optional[str] = None   # the Run Console tile that started it, if any

    def append(self, s: str) -> None:
        if not s:
            return
        with self.lock:
            self.text += s
            self.last_output = time.time()
        self.log.write(s)
        self.log.flush()

    def summary(self) -> Dict[str, Any]:
        return {"id": self.id, "title": self.title, "kind": self.kind, "status": self.status, "rc": self.rc,
                "started": utc_iso(self.started), "ended": utc_iso(self.ended) if self.ended else None,
                "argv": display_argv(self.argv), "scenario": self.scenario}

    def view(self, offset: int) -> Dict[str, Any]:
        with self.lock:
            text = self.text
        tail = text[text.rfind("\n") + 1:]
        waiting = self.status == "running" and bool(tail) and time.time() - self.last_output > 0.3
        return {**self.summary(), "offset": len(text), "text": text[offset:] if 0 <= offset <= len(text) else text,
                "reset": not (0 <= offset <= len(text)), "waiting": waiting,
                "prompt": tail[-200:] if waiting else "", "prompt_known": bool(waiting and PROMPT_RE.search(tail))}


class Console:
    """The console over one home folder (``~/.pseudoco-lab5`` on the facilitator's Mac).

    Every path can be repointed, so the tests run it over a temp folder with
    fake tools and touch neither Duo nor the real registry.
    """

    def __init__(self, home: Path, *, python: Optional[str] = None, registry: Optional[Path] = None,
                 scripts: Optional[Path] = None, runs: Optional[Path] = None,
                 workshop_state: Optional[Path] = None, worktree: Optional[Path] = None) -> None:
        self.home = Path(home).expanduser()
        self.console_dir = self.home / "console"
        self.registry = Path(registry) if registry else self.console_dir / "registry.json"
        self.scripts = Path(scripts) if scripts else self.home / "scripts"
        self.spikes = self.home / "personas" / "spikes"
        self.runs_dir = Path(runs) if runs else self.console_dir / "runs"
        self.python = python or str(self.home / "venv" / "bin" / "python")
        self.worktree = Path(worktree) if worktree else (LAB5_WORKTREE if LAB5_WORKTREE.is_dir() else REPO)
        self.next_passcode = self.scripts / "next_passcode.py"
        self.workshop_code = self.scripts / "workshop_code.py"
        self.wc_state = Path(workshop_state) if workshop_state else self.console_dir / "workshop-code.json"
        self._intro_cache: Dict[Any, Any] = {}
        self._roster_cache: Dict[Any, Any] = {}
        self._wc_cache: Dict[str, Any] = {"key": None, "at": 0.0, "data": None}
        self._wc_lock = threading.Lock()
        self._runs: Dict[str, Run] = {}
        self._active: Optional[Run] = None
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- availability
    def unavailable_reason(self) -> str:
        """Why this host has no console ("" when it has one). No subprocess, no secret."""
        if not self.registry.is_file():
            return f"not installed on this host: {self.registry} is missing"
        if not Path(self.python).exists():
            return f"not installed on this host: {self.python} is missing"
        return ""

    def _tool(self, args: List[str], *, stdin: str = "", timeout: int = 30) -> subprocess.CompletedProcess:
        """A short, captured tool call. Its output is returned, never logged. A tool that is given
        no input reads an empty stdin, never the app's own."""
        feed = {"input": stdin} if stdin else {"stdin": subprocess.DEVNULL}
        return subprocess.run([self.python, "-I", "-X", "utf8"] + args, capture_output=True, text=True,
                              timeout=timeout, cwd=str(self.home),
                              env=_child_env({"WORKSHOP_CODE_STATE": str(self.wc_state)}), **feed)

    # ---------------------------------------------------------------- registry
    def introspect(self, path: Path) -> Dict[str, Any]:
        """The batch script's own arm list, re-read whenever the file changes."""
        key = (str(path), path.stat().st_mtime)
        if key in self._intro_cache:
            return self._intro_cache[key]
        try:
            out = self._tool(["-c", INTROSPECT, str(path)], timeout=60)
            info = json.loads(out.stdout) if out.returncode == 0 else {"arms": [], "error": (out.stderr or "")[-600:]}
        except Exception as exc:  # noqa: BLE001  (reported in the page, never fatal)
            info = {"arms": [], "error": f"{type(exc).__name__}: {exc}"}
        for stale in [k for k in self._intro_cache if k[0] == key[0]]:
            self._intro_cache.pop(stale, None)
        self._intro_cache[key] = info
        return info

    def latest_records(self, prefix: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if not prefix or not self.spikes.is_dir():
            return out
        for f in self.spikes.glob(prefix + "*.json"):
            try:
                d = json.loads(f.read_text())
            except Exception:  # noqa: BLE001
                continue
            sid, mt = d.get("id"), f.stat().st_mtime
            if sid and (sid not in out or mt > out[sid]["mtime"]):
                out[sid] = {"mtime": mt, "at": utc_iso(mt), "ok": d.get("ok"), "stopped": d.get("stopped"),
                            "window_s": d.get("window_s"), "file": f.name}
        return out

    def passcode_roster(self) -> Dict[str, Any]:
        """The identity roster (username, name, role) from ``next_passcode.py --list``. It reads no
        secret and no counter, so every state request may call it. Cached by the script's mtime."""
        if not self.next_passcode.exists():
            return {"personas": [], "error": f"not found: {self.next_passcode}"}
        key = self.next_passcode.stat().st_mtime
        if key in self._roster_cache:
            return self._roster_cache[key]
        try:
            out = self._tool([str(self.next_passcode), "--list"])
            info = json.loads(out.stdout) if out.returncode == 0 else {"personas": [], "error": (out.stderr or "")[-400:]}
        except Exception as exc:  # noqa: BLE001  (shown on the page, never fatal)
            info = {"personas": [], "error": f"{type(exc).__name__}: {exc}"}
        self._roster_cache.clear()
        self._roster_cache[key] = info
        return info

    def issue_passcode(self, user: str) -> Dict[str, Any]:
        """The next HOTP passcode for one identity on the roster, reserving its counter
        (``next_passcode.py --json``).

        The code is returned to the caller and to nothing else: no run, no run log, no index row,
        no log record. That is why this is not a ``start_run``."""
        roster = {p["username"]: p for p in self.passcode_roster().get("personas", [])}
        if user not in roster:
            raise ValueError("unknown persona")
        try:
            out = self._tool([str(self.next_passcode), user, "--json"])
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"passcode failed: {type(exc).__name__}")
        if out.returncode != 0:
            raise RuntimeError((out.stderr or "passcode failed").strip()[-300:])
        try:
            d = json.loads(out.stdout)                              # {"user","name","counter","code"}
            return {"user": d["user"], "name": d.get("name", ""), "counter": d["counter"], "code": d["code"]}
        except Exception:  # noqa: BLE001  (never echo stdout: it holds the code)
            raise RuntimeError("passcode output could not be read")

    # ---------------------------------------------------------------- workshop code
    # One Duo bypass code that every attendee can reuse to sign in as a lab identity
    # (workshop_code.py). The page names identities (checked against the script's eligible
    # list), a 9-digit code and an expiry. The code goes to the script on stdin only and
    # comes back only in the show answer.
    def _wc_run(self, args: List[str], stdin: str = "", timeout: int = 180) -> Dict[str, Any]:
        """``workshop_code.py ARGS --json``. ValueError for a refusal (its own words, which never hold the code)."""
        if not self.workshop_code.exists():
            raise RuntimeError(f"not found: {self.workshop_code}")
        try:
            out = self._tool([str(self.workshop_code)] + args + ["--json"], stdin=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError("workshop_code.py timed out waiting for Duo; use Check in Duo to see what was set")
        try:
            d = json.loads(out.stdout)
        except Exception:  # noqa: BLE001  (a crash: its last stderr line, never stdout)
            tail = (out.stderr or "").strip().splitlines()
            raise RuntimeError("workshop_code.py failed: " + (tail[-1][:300] if tail else f"exit {out.returncode}"))
        if not isinstance(d, dict):
            raise RuntimeError("workshop_code.py answered something that is not a JSON object")
        if d.get("ok") is False and "current" not in d:
            raise ValueError(d.get("error") or "workshop_code.py refused")
        return d

    def workshop_code_status(self) -> Dict[str, Any]:
        """What is set (no Duo call, no secret): cached for WC_TTL_S and until the state file changes."""
        try:
            if not self.workshop_code.exists():
                return {"available": False, "error": f"not found: {self.workshop_code}"}
            try:
                smt = self.wc_state.stat().st_mtime
            except FileNotFoundError:
                smt = 0.0
            key = (self.workshop_code.stat().st_mtime, smt)
            if self._wc_cache["key"] != key or time.time() - self._wc_cache["at"] > WC_TTL_S:
                self._wc_cache.update(key=key, at=time.time(), data=self._wc_run(["status"], timeout=30))
            d = self._wc_cache["data"]
            cur = d.get("current")
            if cur:
                st = cur.get("status") or "none"
                expired = st in ("active", "partial") and float(cur.get("expires_at") or 0) <= time.time()
                cur = {**cur, "phase": "expired" if expired else st}
            return {"available": True, "eligible": d.get("eligible", []), "current": cur, "limits": d.get("limits", {})}
        except Exception as exc:  # noqa: BLE001  (shown on the page, never fatal for the state request)
            return {"available": False, "error": f"{type(exc).__name__}: {exc}"}

    def workshop_code_action(self, action: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """set | show | revoke | check. One at a time (the script also locks)."""
        if not self._wc_lock.acquire(blocking=False):
            raise RuntimeError("another workshop-code change is still running; wait for it")
        try:
            if action == "set":
                users = body.get("users")
                if not isinstance(users, list) or not users or len(users) > 20 or \
                        not all(isinstance(u, str) and WC_USER_RE.match(u) for u in users):
                    raise ValueError("tick at least one identity")
                known = {p["username"] for p in self.workshop_code_status().get("eligible", [])}
                if not set(users) <= known:
                    raise ValueError("not a workshop-code identity: " + ", ".join(sorted(set(users) - known)))
                code = body.get("code")
                if not isinstance(code, str) or not WC_CODE_RE.match(code):
                    raise ValueError("the workshop code must be exactly 9 digits")
                until = body.get("until")
                if isinstance(until, bool) or not isinstance(until, (int, float)) or until != until or until <= 0:
                    raise ValueError("pick when the code expires")
                d = self._wc_run(["set", "--users", ",".join(users), "--until", str(int(until))], stdin=code + "\n")
            elif action == "show":
                d = self._wc_run(["show"], timeout=30)
            elif action == "revoke":
                d = self._wc_run(["revoke"])
            elif action == "check":
                d = self._wc_run(["status", "--live"])
            else:
                raise ValueError("unknown workshop-code action")
            self._wc_cache["key"] = None
            return d
        finally:
            self._wc_lock.release()

    # ---------------------------------------------------------------- state
    def _registry(self) -> Dict[str, Any]:
        return json.loads(self.registry.read_text())

    def load_state(self) -> Dict[str, Any]:
        reg = self._registry()
        batches = []
        for f in sorted(self.scripts.glob("spike_batch*.py"), reverse=True):
            meta = (reg.get("batches") or {}).get(f.name, {})
            info = self.introspect(f)
            notes = meta.get("arm_notes") or {}
            recs = self.latest_records(meta.get("record_prefix", ""))
            arms = []
            for a in info.get("arms", []):
                n = notes.get(a["id"], {})
                arms.append({**a, **n, "last": recs.get(a["id"]), "enabled": not n.get("disabled")})
            batches.append({"file": f.name, "id": meta.get("id", f.stem), "title": meta.get("title", f.name),
                            "status": meta.get("status", "unregistered"), "summary": meta.get("summary", ""),
                            "registered": bool(meta), "actions": meta.get("actions", {}),
                            "arm_options": meta.get("arm_options", []), "options": meta.get("options", {}),
                            "has_dry": bool(meta.get("dry_extra")), "arms": arms, "error": info.get("error")})
        commands = []
        for c in reg.get("commands", []):
            script = c["script"].replace("{wt}", str(self.worktree))
            exists = Path(script).exists()
            commands.append({**c, "script": script, "enabled": not c.get("disabled") and exists,
                             "disabled": c.get("disabled") or (None if exists else f"script not found: {script}")})
        return {"batches": batches, "commands": commands, "planned": reg.get("planned", []),
                "scenarios": self._scenarios(reg, batches, commands), "personas": self.passcode_roster(),
                "workshop_code": self.workshop_code_status(),
                "cii_timing": reg.get("cii_timing", ""), "updated": reg.get("updated", "")}

    def state(self) -> Dict[str, Any]:
        """Everything the page draws: the registry state plus the clock, the history and the live run."""
        st = self.load_state()
        run = self._active
        return {**st, "now": utc_iso(time.time()), "runs": self.history(),
                "active": run.summary() if run and run.status in ("running", "stopping") else None}

    @staticmethod
    def _scenarios(reg: Dict[str, Any], batches: List[Dict[str, Any]], commands: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """The registry's login scenarios with their arms resolved against the batch scripts' own ARMS.

        An arm belongs to the scenario that lists it as BATCH:ARM. An arm no scenario lists joins the first
        scenario whose ``checks`` include one of its expected checks, and any arm still left over is shown
        under "Unmapped arms", so a new arm in a batch script is never hidden. Names the scripts no longer
        have come back in ``missing``."""
        arms = {(b["id"], a["id"]): a for b in batches for a in b["arms"]}
        specs = [s for s in reg.get("scenarios") or [] if isinstance(s, dict) and s.get("id")]
        listed = {tuple(r.split(":", 1)) for s in specs for r in s.get("arms") or [] if ":" in r}
        taken: set = set()
        known_cmds = {c["id"] for c in commands}
        known_plans = {p.get("id") for p in reg.get("planned") or []}
        out = []
        for s in specs:
            refs, missing = [], []
            for r in s.get("arms") or []:
                key = tuple(r.split(":", 1))
                if key in arms and key not in taken:
                    refs.append(key)
                    taken.add(key)
                elif key not in arms:
                    missing.append(r)
            checks = set(s.get("checks") or [])
            for key, a in arms.items():
                if key not in listed and key not in taken and checks & set(a.get("expect") or []):
                    refs.append(key)
                    taken.add(key)
            missing += [c for c in s.get("commands") or [] if c not in known_cmds]
            missing += [p for p in s.get("planned") or [] if p not in known_plans]
            out.append({**s, "arms": [{"batch": b, "arm": a} for b, a in refs], "missing": missing})
        loose = [k for k in arms if k not in taken]
        if loose:
            out.append({"id": "unmapped", "title": "Arms not in a scenario", "short": "Unmapped arms",
                        "status": "unmapped", "target": "Add each to a scenario in registry.json", "timing": "",
                        "trips": "These arms are in a batch script but no scenario lists them, and none of their "
                                 "expected checks matches a scenario's checks.",
                        "arms": [{"batch": b, "arm": a} for b, a in loose], "missing": []})
        return out

    # ---------------------------------------------------------------- argv
    def build(self, target: Dict[str, Any], options: Dict[str, Any]) -> Tuple[List[str], str, str]:
        """(argv, kind, title) for a registry target; ValueError for anything not in the registry."""
        state = self.load_state()
        on = {k for k, v in (options or {}).items() if v is True}
        run_py = [self.python, "-I", "-u", "-X", "utf8"]
        t = target.get("type")
        if t in ("action", "arm"):
            b = next((b for b in state["batches"] if b["id"] == target.get("batch")), None)
            if not b or not b["registered"]:
                raise ValueError("unknown or unregistered batch")
            script = str(self.scripts / b["file"])
            if t == "action":
                act = b["actions"].get(target.get("action")) if isinstance(target.get("action"), str) else None
                if not act:
                    raise ValueError("unknown action")
                argv, kind, title, allowed = list(act["argv"]), act["kind"], f"{b['id']} {act['label']}", act.get("options", [])
            else:
                arm = next((a for a in b["arms"] if a["id"] == target.get("arm")), None)
                if not arm:
                    raise ValueError("unknown arm")
                if not arm["enabled"]:
                    raise ValueError(f"arm {arm['id']} is disabled: {arm.get('disabled')}")
                reg = self._registry()["batches"][b["file"]]
                argv = [x.replace("{arm}", arm["id"]) for x in reg["arm_argv"]]
                if arm.get("optional"):
                    argv += reg.get("optional_extra", [])
                kind, title, allowed = "live", f"{b['id']} arm {arm['id']} ({arm['user']})", b["arm_options"]
            argv += [b["options"][k] for k in sorted(on) if k in allowed and k in b["options"]]
            return run_py + [script] + argv, kind, title
        if t == "command":
            c = next((c for c in state["commands"] if c["id"] == target.get("id")), None)
            if not c:
                raise ValueError("unknown command")
            if not c["enabled"]:
                raise ValueError(f"{c['id']} is disabled: {c.get('disabled') or 'script missing'}")
            argv = list(c["argv"]) + [v for k, v in sorted((c.get("options") or {}).items()) if k in on]
            return run_py + [c["script"]] + argv, c["kind"], c["title"]
        if t == "scenario":
            return self._build_scenario(state, target, on)
        raise ValueError("unknown target type")

    def _build_scenario(self, state: Dict[str, Any], target: Dict[str, Any], on: set) -> Tuple[List[str], str, str]:
        """A Run Console tile: every runnable arm of one scenario in ONE ``run --only A,B`` of its batch.

        The arms come from the scenario's resolved refs and the batch script's ARMS, so the browser only
        names a scenario id and a mode. The script runs them in ARMS order and applies its own AFTER waits
        between them. Mode "dry" adds the batch's registry ``dry_extra`` (--dry-run ...): it walks the
        arms and sends nothing."""
        s = next((s for s in state["scenarios"] if s["id"] == target.get("id")), None)
        if not s:
            raise ValueError("unknown scenario")
        if s.get("status") == "unmapped":
            raise ValueError("add these arms to a scenario in registry.json first")
        by = {b["id"]: b for b in state["batches"]}
        ready = []
        for r in s["arms"]:
            b = by.get(r["batch"])
            a = next((a for a in b["arms"] if a["id"] == r["arm"]), None) if b else None
            if a and b["registered"] and b["status"] == "active" and a["enabled"]:
                ready.append((b, a))
        if not ready:
            raise ValueError(f"{s['title']}: none of its arms can run")
        bids = sorted({b["id"] for b, _ in ready})
        if len(bids) > 1:
            raise ValueError(f"{s['title']}: its runnable arms are in {' and '.join(bids)}; run them from each batch page")
        b = ready[0][0]
        order = [a["id"] for a in b["arms"]]
        ids = sorted((a["id"] for _, a in ready), key=order.index)
        reg = self._registry()["batches"][b["file"]]
        argv = [x.replace("{arm}", ",".join(ids)) for x in reg["arm_argv"]]
        if any(a.get("optional") for _, a in ready):
            argv += reg.get("optional_extra", [])
        dry = target.get("mode") == "dry"
        if dry:
            if not reg.get("dry_extra"):
                raise ValueError(f"{b['id']} has no dry run (dry_extra in registry.json)")
            argv += reg["dry_extra"]
            kind, allowed = "dry", []
        else:
            kind, allowed = "live", b["arm_options"]
        argv += [b["options"][k] for k in sorted(on) if k in allowed and k in b["options"]]
        title = f"{s.get('short') or s['title']} · {b['id']} {', '.join(ids)}" + (" · dry run" if dry else "")
        return [self.python, "-I", "-u", "-X", "utf8", str(self.scripts / b["file"])] + argv, kind, title

    # ---------------------------------------------------------------- runs
    def _index_write(self, entry: Dict[str, Any]) -> None:
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        path = self.runs_dir / "index.jsonl"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        os.chmod(path, 0o600)

    def history(self, limit: int = 40) -> List[Dict[str, Any]]:
        p = self.runs_dir / "index.jsonl"
        by: Dict[str, Dict[str, Any]] = {}
        if p.exists():
            for line in p.read_text().splitlines():
                try:
                    e = json.loads(line)
                    by.setdefault(e["id"], {}).update(e)
                except Exception:  # noqa: BLE001
                    continue
        for rid, r in list(self._runs.items()):
            by[rid] = r.summary()
        rows = sorted(by.values(), key=lambda e: e.get("started", ""), reverse=True)[:limit]
        for r in rows:
            if r.get("status") == "running" and r["id"] not in self._runs:
                r["status"] = "lost"   # the app restarted while it ran
        return rows

    def start_run(self, target: Dict[str, Any], options: Dict[str, Any]) -> Run:
        argv, kind, title = self.build(target, options)
        with self._lock:
            cur = self._active
            if cur and cur.status in ("running", "stopping"):
                raise RuntimeError(f"'{cur.title}' is still running: stop it or wait")
            rid = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)
            run = Run(self.runs_dir, rid, title, argv, kind)
            run.scenario = target.get("id") if target.get("type") == "scenario" else None
            run.append(f"$ {display_argv(argv)}\n")
            try:
                run.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, cwd=str(self.home), start_new_session=True,
                                            env=_child_env({"WORKSHOP_CODE_STATE": str(self.wc_state)}))
            except OSError as exc:
                run.status, run.ended = "failed", time.time()
                run.append(f"\n[console] could not start: {type(exc).__name__}: {exc}\n")
                run.log.close()
                self._index_write(run.summary())
                raise RuntimeError(f"could not start: {type(exc).__name__}: {exc}")
            self._active = run
            self._runs[rid] = run
            for old in sorted(self._runs)[:-30]:
                self._runs.pop(old, None)
        self._index_write(run.summary())
        threading.Thread(target=self._pump, args=(run,), name=f"trust-console-{rid}", daemon=True).start()
        return run

    def _pump(self, run: Run) -> None:
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        fd = run.proc.stdout.fileno()
        while True:
            try:
                b = os.read(fd, 4096)
            except OSError:
                break
            if not b:
                break
            run.append(dec.decode(b))
        run.append(dec.decode(b"", final=True))
        rc = run.proc.wait()
        run.rc, run.ended = rc, time.time()
        if run.status == "running":
            run.status = "ok" if rc == 0 else "failed"
        elif run.status == "stopping":
            run.status = "stopped"
        run.append(f"\n[console] exited with code {rc}\n")
        run.log.close()
        self._index_write(run.summary())

    def get_run(self, rid: str) -> Optional[Run]:
        return self._runs.get(rid)

    def run_view(self, rid: str, offset: int) -> Optional[Dict[str, Any]]:
        """A live run's view, or a finished one read back from its log. None when there is no such run."""
        if not RUN_ID_RE.match(rid or ""):
            return None
        run = self._runs.get(rid)
        if run:
            return run.view(offset)
        log = self.runs_dir / f"{rid}.log"
        if not log.is_file():
            return None
        text = log.read_text(encoding="utf-8", errors="replace")
        meta = next((r for r in self.history(500) if r["id"] == rid), {"id": rid})
        ok = 0 <= offset <= len(text)
        return {**meta, "offset": len(text), "text": text[offset:] if ok else text, "reset": not ok,
                "waiting": False, "prompt": "", "prompt_known": False}

    @staticmethod
    def send_input(run: Run, text: str) -> None:
        if run.status != "running" or not run.proc or run.proc.stdin is None:
            raise RuntimeError("that run is not running")
        if len(text) > MAX_INPUT or any(ord(ch) < 32 for ch in text):
            raise ValueError("input must be one short line")
        try:
            run.proc.stdin.write((text + "\n").encode())
            run.proc.stdin.flush()
        except OSError:
            raise RuntimeError("that run is not reading input any more")
        run.append(f"  ⏎ [console sent {'Enter' if not text else repr(text)}]\n")

    @staticmethod
    def stop_run(run: Run) -> None:
        if run.status != "running" or not run.proc:
            return
        run.status = "stopping"
        run.append("\n[console] stop requested: Ctrl-C, then terminate after 5 s\n")

        def _stop() -> None:
            for sig, wait in ((signal.SIGINT, 5), (signal.SIGTERM, 5), (signal.SIGKILL, 2)):
                if run.proc.poll() is not None:
                    break
                try:
                    os.killpg(run.proc.pid, sig)
                except ProcessLookupError:
                    break
                try:
                    run.proc.wait(wait)
                except subprocess.TimeoutExpired:
                    continue
            # The reader thread normally sets this when the output closes. A child that
            # outlives its group would hold the pipe open, and the next run must not wait on it.
            run.status = "stopped"

        threading.Thread(target=_stop, name=f"trust-console-stop-{run.id}", daemon=True).start()

    def shutdown(self) -> None:
        """App shutdown: a run still going gets the same Stop the page sends."""
        run = self._active
        if run and run.status == "running":
            self.stop_run(run)


# ------------------------------------------------------------------- the app's console
_console: Optional[Console] = None
_console_lock = threading.Lock()


def get() -> Console:
    """The console over ``settings.trust_console_home``. The LAB5_CONSOLE_* variables repoint single
    paths, as they did for the standalone server (a fake batch on a test port)."""
    global _console
    with _console_lock:
        if _console is None:
            from backend.config import settings

            env = os.environ.get
            _console = Console(
                Path(settings.trust_console_home or "~/.pseudoco-lab5"),
                python=env("LAB5_CONSOLE_PYTHON") or None,
                registry=Path(env("LAB5_CONSOLE_REGISTRY")) if env("LAB5_CONSOLE_REGISTRY") else None,
                scripts=Path(env("LAB5_CONSOLE_SCRIPTS")) if env("LAB5_CONSOLE_SCRIPTS") else None,
                runs=Path(env("LAB5_CONSOLE_RUNS")) if env("LAB5_CONSOLE_RUNS") else None,
                workshop_state=Path(env("WORKSHOP_CODE_STATE")) if env("WORKSHOP_CODE_STATE") else None,
                worktree=Path(env("LAB5_CONSOLE_WT")) if env("LAB5_CONSOLE_WT") else None,
            )
        return _console


def reset() -> None:
    """Forget the app's console (tests, after repointing the settings)."""
    global _console
    with _console_lock:
        _console = None
