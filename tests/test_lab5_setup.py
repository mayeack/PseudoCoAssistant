"""lab5-setup (deploy/lab5/lab5_setup.py) against fakes only.

No real SSH, Cloudflare, Duo, CII or Keychain: a FakeWorld holds in-memory
Show boxes (files, systemd units, the app's Settings API), an in-memory
Cloudflare API behind the tool's real HTTP client, and a fake `security`.
The https preflight is routed through the fake chain DNS record -> tunnel ->
connector token on the box -> the box's app, so it only passes when `up`
really wired all of it.

What it pins (plan 12.3, the I4 note and the secrets rule):
  * `up` on a box with Labs 0-4 settings leaves every non-Lab-5 .env line and
    every other HEC destination field unchanged;
  * `check` changes nothing anywhere;
  * `down` restores the box and deletes exactly what `up` created, and a
    second `down` does nothing;
  * no secret ever reaches argv (Keychain or box commands), a URL, the
    output, the run log or the state directory.

Run:  .venv/bin/python tests/test_lab5_setup.py
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
LAB5 = ROOT / "deploy" / "lab5"
sys.path.insert(0, str(LAB5))
import lab5_setup as ls  # noqa: E402  (imports cleanly without paramiko/PyYAML)
import lab5_envfile as envfile  # noqa: E402
import lab5_remote as remote  # noqa: E402
from lab5_cloudflare import CloudflareAPI  # noqa: E402
from lab5_common import Lab5Error  # noqa: E402

_failures: List[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f" :: {detail}" if detail and not cond else ""))
    if not cond:
        _failures.append(name)


# --------------------------------------------------------------------------- secrets
SECRETS = {
    "pseudoco-lab5-cloudflare": "cf-api-token-Zq81mN0pL4vT7xR2",
    "pseudoco-lab5-duo-websdk-client-id": "DIWEBSDKCLIENTID0001",
    "pseudoco-lab5-duo-websdk-client-secret": "websdk-secret-9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    "pseudoco-lab5-duo-websdk-api-host": "api-xxxxxxxx.duosecurity.com",
    "pseudoco-lab5-duo-status-ikey": "DIADMINSTATUSIKEY002",
    "pseudoco-lab5-duo-status-skey": "admin-skey-0a1b2c3d4e5f60718293a4b5c6d7e8f9",
    "pseudoco-lab5-cii-client-id": "cii-client-id-77aa",
    "pseudoco-lab5-cii-client-secret": "cii-secret-QWERTY-1234567890-zxcvb",
    "pseudoco-lab5-cii-token-url": "https://login.oort.io/oauth/token",
    "pseudoco-lab5-cii-api-url": "https://api.oort.io/graphql",
    "pseudoco-lab5-hec-acme": "11111111-2222-3333-4444-roomhectoken9",
}
SSH_PASSWORD = "Sh0w-workshop-pw!"


def cii_jwt(exp: float) -> str:
    """A CII access token shaped as CII's are (a JWT whose ``exp`` the tools
    read; nothing verifies it here)."""
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return enc({"alg": "RS256", "typ": "JWT"}) + "." + enc({"exp": int(exp), "gty": "client-credentials"}) + ".c2lnbmF0dXJl"


# The token this suite's CII mints (spike S16: the Mac mints, the boxes get it):
# valid until 2100, so `up` and `cii-token` keep it on a re-run.
CII_TOKEN = cii_jwt(4102444800)
ACCESS_KEYS = {"01": "box1-access-key-7c1d9e", "02": "box2-access-key-4b2f0a"}
NON_SECRET_ITEMS = {"pseudoco-lab5-duo-websdk-api-host", "pseudoco-lab5-cii-token-url",
                    "pseudoco-lab5-cii-api-url"}
OTHER_LAB_SECRETS = ["aid-key-OTHERLAB-5555", "ao-token-OTHERLAB-6666", "showhec-OTHERLAB-7777"]


def all_secrets(world: "FakeWorld") -> List[str]:
    vals = [v for k, v in SECRETS.items() if k not in NON_SECRET_ITEMS]
    vals += [SSH_PASSWORD, *ACCESS_KEYS.values(), *OTHER_LAB_SECRETS, CII_TOKEN]
    vals += [t["token"] for t in world.cf.tunnels.values()]
    vals += [t["secret"] for t in world.cf.tunnels.values()]
    return vals


class FakeSecurity:
    """Stands in for /usr/bin/security; records argv. Holds what the tool
    writes (the Mac's cached CII token) in memory: no test reaches the real
    Keychain."""

    def __init__(self) -> None:
        self.calls: List[List[str]] = []
        self.written: Dict[str, str] = {}
        self.writes: List[Tuple[List[str], str]] = []      # `security -i` writes: (argv, the item written)

    def __call__(self, argv):
        self.calls.append(list(argv))
        item = argv[argv.index("-s") + 1]
        if argv[1] == "delete-generic-password":
            found = self.written.pop(item, None) is not None
            return subprocess.CompletedProcess(argv, 0 if found else 44, "", "")
        if item in self.written:
            return subprocess.CompletedProcess(argv, 0, self.written[item] + "\n", "")
        if item in SECRETS:
            return subprocess.CompletedProcess(argv, 0, SECRETS[item] + "\n", "")
        return subprocess.CompletedProcess(argv, 44, "", "The specified item could not be found in the keychain.\n")

    def stdin(self, argv, stdin):
        assert argv == ["security", "-i"], argv
        words = stdin.strip().split()
        assert words[0] == "add-generic-password" and "-U" in words, words
        self.writes.append((list(argv), words[words.index("-s") + 1]))
        self.written[words[words.index("-s") + 1]] = words[words.index("-w") + 1]
        return subprocess.CompletedProcess(argv, 0, "", "")


# --------------------------------------------------------------------------- a Show box
LABS_0_4_ENV = (
    "# PseudoCo Assistant .env (Show image)\n"
    "APP_VERSION=4.23.0\n"
    "AI_PROVIDER=ollama\n"
    "OLLAMA_MODEL=llama3.1:8b\n"
    f"AI_DEFENSE_API_KEY={OTHER_LAB_SECRETS[0]}\n"
    "AI_DEFENSE_ENABLED=true\n"
    "OTEL_RESOURCE_ATTRIBUTES=deployment.environment=show-box-1,host.team=lab\r\n"
    f"SPLUNK_AO_O11Y_TOKEN='{OTHER_LAB_SECRETS[1]}'\n"
    "SPLUNK_AO_AGENT_STREAM=PseudoCo Assistant # lab 3\n"
    "\n"
    "# --- identity (12.6: empty on the template) ---\n"
    "PUBLIC_BASE_URL=\n"
    "# DUO_ENABLED=false\n"
    "EXTRA_BYTES=caf\xc3\xa9\x0cform-feed\n"
    "ACCESS_KEY={access_key}\n"
)


def labs_env(nn: str) -> bytes:
    return LABS_0_4_ENV.replace("{access_key}", ACCESS_KEYS[nn]).encode("latin-1")


def room_destination() -> Dict[str, Any]:
    return {"id": "show-stack", "name": "Show stack", "enabled": True,
            "url": "https://http-inputs-acme.splunkcloud.com:443/services/collector/event",
            "token": SECRETS["pseudoco-lab5-hec-acme"], "verify_tls": True, "index": "gen_ai_log",
            "source": "medadvice", "sourcetype": "gen_ai:json", "host": "medadvice",
            "sourcetype_map": {"audit": "gen_ai:json"}, "batch_size": 50, "flush_interval_s": 1.5,
            "queue_max": 5000, "request_timeout_s": 10.0, "max_retries": 3}


def lab2_destination() -> Dict[str, Any]:
    return {"id": "lab2-es", "name": "Lab 2 ES", "enabled": True, "url": "https://es.example.net:8088",
            "token": OTHER_LAB_SECRETS[2], "verify_tls": False, "index": "lab2", "source": "medadvice",
            "sourcetype": "gen_ai:json", "host": "medadvice", "sourcetype_map": {}, "batch_size": 100,
            "flush_interval_s": 2.0, "queue_max": 10000, "request_timeout_s": 10.0, "max_retries": 3}


def mask(dest: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in dest.items() if k != "token"}
    out["token_present"] = bool(dest.get("token"))
    out["token_last4"] = (dest.get("token") or "")[-4:]
    return out


READ_ONLY = ("printf", "true", "command -v", "systemctl cat", "systemctl is-active", "sha256sum",
             "grep", "test")


class FakeBox:
    """An in-memory Show box: files, systemd units and the app's API."""

    def __init__(self, world: "FakeWorld", nn: str, version: str = "4.23.0") -> None:
        self.world, self.nn, self.version = world, nn, version
        self.files: Dict[str, Tuple[bytes, int]] = {
            "/home/splunk/DemoBot/.env": (labs_env(nn), 0o600),
            "/home/splunk/DemoBot/backend/config.py": (f'    app_version: str = "{version}"\n'.encode(), 0o644),
            "/home/splunk/DemoBot/medadvice.db": (b"SQLite format 3\x00 box " + nn.encode(), 0o644),
        }
        self.destinations = [room_destination(), lab2_destination()]
        self.units = {"demobot-app": "active", "demobot-collector": "active"}
        self.enabled = {"demobot-app", "demobot-collector"}
        self.has_cloudflared = True
        self.sudo_ok = True
        self.app_up = True
        self.commands: List[Tuple[List[str], bool, Optional[bytes]]] = []
        self.mutations: List[str] = []
        self.restarts = 0
        self.http_log: List[Tuple[str, str, Dict[str, str]]] = []
        # What the gate's lookup says about a user when the self-check runs on the box
        # (sources, errors, verdict ...); the Duo / CII keys come from the .env on disk.
        self.victim_answer: Dict[str, Any] = {
            "sources": {"duo": "ok", "cii": "ok"}, "errors": {}, "available": True, "verdict": "block",
            "reasons": ["mfa_flood", "impossible_travel"], "duo_status": "active", "trust_level": "QUESTIONABLE",
            "failing_checks": ["MFA Flood", "Impossible Travel"]}
        # ...and about each control (the trusted personas): allowed, as on lab day.
        self.control_answer: Dict[str, Any] = {
            "sources": {"duo": "ok", "cii": "ok"}, "errors": {}, "available": True, "verdict": "allow",
            "reasons": [], "duo_status": "active", "trust_level": "TRUSTED", "failing_checks": []}
        self.user_answers: Dict[str, Dict[str, Any]] = {}     # per username, over both of the above
        self.victim_runs: List[Tuple[List[str], Optional[bytes]]] = []
        # The Demo Controls state the app reports (GET /api/incident/status, /api/settings/integrations).
        self.incident_active = False
        self.ai_defense = {"enabled": True, "api_key": True}
        self._load_running_env()

    # what the running app read at its last start
    def _load_running_env(self) -> None:
        lines = envfile.split_lines(envfile.decode(self.files["/home/splunk/DemoBot/.env"][0]))
        self.running = {k: envfile.get(lines, k) for k in ("ACCESS_KEY", "DUO_ENABLED", "PUBLIC_BASE_URL")}

    # ---- the transport surface lab5_setup uses
    notes: List[str] = []

    def read_file(self, path: str) -> Optional[bytes]:
        entry = self.files.get(path)
        return entry[0] if entry else None

    def file_mode(self, path: str) -> Optional[int]:
        entry = self.files.get(path)
        return entry[1] if entry else None

    def write_file_atomic(self, path: str, data: bytes, mode: int = 0o600) -> None:
        self.mutations.append(f"write {path}")
        self.files[path] = (bytes(data), mode)

    def run(self, argv, stdin=None, sudo=False, timeout=120.0, check=False):
        argv = list(argv)
        self.commands.append((argv, sudo, stdin))
        res = self._dispatch(argv, stdin, sudo)
        if check and res.rc != 0:
            raise Lab5Error(f"`{' '.join(argv[:3])}` exited {res.rc}")
        return res

    def _dispatch(self, argv, stdin, sudo) -> remote.CmdResult:
        R = remote.CmdResult
        joined = " ".join(argv)
        if argv[:2] == ["sh", "-c"] and "printf %s" in argv[2]:
            return R(0, "/home/splunk")
        if argv == ["true"]:
            return R(0 if sudo and self.sudo_ok else 1)
        if argv[:2] == ["sh", "-c"] and "command -v cloudflared" in argv[2]:
            return R(0, "/usr/bin/cloudflared\n") if self.has_cloudflared else R(1)
        if argv[:2] == ["systemctl", "cat"]:
            return R(0 if argv[2] in self.units else 1)
        if argv[:2] == ["systemctl", "is-enabled"]:
            on = argv[2] in self.enabled
            return R(0 if on else 1, "enabled\n" if on else "disabled\n")
        if argv[:2] == ["systemctl", "is-active"]:
            st = self.units.get(argv[2], "inactive")
            return R(0 if st == "active" else 3, st + "\n")
        if argv[0] == "sha256sum":
            entry = self.files.get(argv[1])
            return R(0, f"{hashlib.sha256(entry[0]).hexdigest()}  {argv[1]}\n") if entry else R(1)
        if argv[:2] == ["grep", "-q"]:
            entry = self.files.get(argv[3])
            return R(0 if entry and argv[2].encode() in entry[0] else 1)
        if argv[:2] == ["test", "-e"]:
            return R(0 if argv[2] in self.files else 1)
        if argv[0] == "/home/splunk/DemoBot/venv/bin/python" and argv[1:3] == ["-I", "-"]:
            self.victim_runs.append((argv, stdin))          # the victim self-check: read-only
            lines = envfile.split_lines(envfile.decode(self.files["/home/splunk/DemoBot/.env"][0]))
            on = envfile.get(lines, "DUO_ENABLED") == "true"
            answer = {"duo_configured": on and all(envfile.get(lines, k) for k in ("DUO_ADMIN_IKEY", "DUO_ADMIN_SKEY",
                                                                                  "DUO_API_HOST")),
                      # the app's cii_configured: the API URL and a pushed token, or the API client
                      "cii_configured": bool(envfile.get(lines, "CII_API_URL") and (
                          envfile.get(lines, "CII_ACCESS_TOKEN")
                          or all(envfile.get(lines, k) for k in ("CII_CLIENT_ID", "CII_CLIENT_SECRET", "CII_TOKEN_URL"))))}
            if answer["duo_configured"] and answer["cii_configured"]:
                user = argv[-1]
                answer.update(self.user_answers.get(user) or (
                    self.control_answer if user in ls.DEFAULT_TRUSTED else self.victim_answer))
            return R(0, json.dumps(answer) + "\n")
        # ---- everything below changes the box
        self.mutations.append(joined if not stdin else f"{joined} <stdin>")
        if argv[:2] == ["sh", "-c"] and argv[3:4] == ["lab5-mkdir"]:
            return R(0)
        if argv[:3] == ["python3", "-I", "-"]:
            src, dst = argv[3], argv[4]
            self.files[dst] = (self.files[src][0], 0o600)
            return R(0)
        if argv[:2] == ["sh", "-c"] and argv[3] == "lab5-write":
            if not sudo:
                return R(1, "", "permission denied")
            self.files[argv[4]] = (stdin, int(argv[5], 8))
            return R(0)
        if argv[0] == "rm":
            for path in argv[2:]:
                self.files.pop(path, None)
            return R(0)
        if argv[0] == "systemctl":
            verb = argv[1]
            unit = argv[-1]
            if verb == "daemon-reload":
                return R(0)
            if verb == "enable":
                self.enabled.add(unit)
                return R(0)
            if verb == "restart":
                if unit == "demobot-app":
                    self.restarts += 1
                    self._load_running_env()
                else:
                    self.units[unit] = "active" if remote.UNIT_PATH in self.files else "failed"
                return R(0)
            if verb == "disable":
                self.units.pop(unit, None)
                self.enabled.discard(unit)
                return R(0)
        raise AssertionError(f"unexpected command on fake box: {argv}")

    def http(self, method, path, headers=None, body=None, port=8001, timeout=20.0):
        headers = headers or {}
        self.http_log.append((method, path, dict(headers)))
        if method != "GET":
            self.mutations.append(f"http {method} {path}")
        status, payload = self.app(method, path, headers, body)
        return remote.HttpResult(status=status, body=json.dumps(payload).encode())

    def app(self, method, path, headers, body) -> Tuple[int, Any]:
        if not self.app_up:
            raise Lab5Error("the app is not answering")
        if path == "/health":
            return 200, {"status": "healthy", "version": self.version}
        if headers.get("X-Access-Key") != self.running["ACCESS_KEY"]:
            return 401, {"detail": "unauthorized"}
        if path == "/api/server-info":
            enabled = self.running["DUO_ENABLED"] == "true" and (self.running["PUBLIC_BASE_URL"] or "").startswith("https://")
            gate = {"enabled": enabled, "reason": "" if enabled else "Duo sign-in is disabled (DUO_ENABLED)"}
            gated = {"pdf_attachments": {"enabled": True, "reason": ""}}
            if ls.version_at_least(self.version, "4.23.0"):
                gated["duo_signin"] = gate
            return 200, {"version": self.version, "gated": gated}
        if path == "/api/incident/status" and method == "GET":
            return 200, {"active": self.incident_active, "latency_ms": 20000, "error_rate": 0.6, "duration_s": 600,
                         "elapsed_s": 120 if self.incident_active else 0,
                         "remaining_s": 480 if self.incident_active else None, "drove_traffic": True,
                         "load_driver_running": self.incident_active}
        if path == "/api/settings/integrations" and method == "GET":
            # The app's shape: a secret field reports only `present`, a boolean its value as "true"/"false".
            return 200, {"integrations": {
                "ai_defense": [
                    {"key": "enabled", "label": "Enabled", "secret": False, "boolean": True, "present": True,
                     "value": "true" if self.ai_defense["enabled"] else "false"},
                    {"key": "api_key", "label": "Inspection API key", "secret": True, "boolean": False,
                     "present": self.ai_defense["api_key"]},
                    {"key": "region", "label": "Region", "secret": False, "boolean": False, "present": True,
                     "value": "us"}],
                "splunk_o11y": [{"key": "realm", "secret": False, "boolean": False, "present": True,
                                 "value": "us1"}]}}
        if path == "/api/hec/destinations" and method == "GET":
            return 200, {"destinations": [mask(d) for d in self.destinations]}
        m = re.match(r"^/api/hec/destinations/([^/]+)$", path)
        if m:
            dest = next((d for d in self.destinations if d["id"] == m.group(1)), None)
            if dest is None:
                return 404, {"detail": "destination not found"}
            if method == "PUT":
                for k, v in json.loads(body or b"{}").items():   # exclude_unset patch
                    if k != "id":
                        dest[k] = v
            return 200, mask(dest)
        return 404, {"detail": "not found"}

    def close(self) -> None:
        pass


# --------------------------------------------------------------------------- Cloudflare
class FakeCloudflare:
    """The handful of API v4 endpoints lab5-setup calls, in memory."""

    ZONE, ACCOUNT = "zone-pc", "acct-pc"

    def __init__(self, world: "FakeWorld") -> None:
        self.world = world
        self.tunnels: Dict[str, Dict[str, Any]] = {}
        self.records: Dict[str, Dict[str, Any]] = {}
        self.calls: List[Tuple[str, str, Dict[str, str]]] = []
        self.fail_create = False

    @property
    def mutations(self) -> List[Tuple[str, str]]:
        return [(m, u) for m, u, _ in self.calls if m != "GET"]

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers)))
        if headers.get("Authorization") != f"Bearer {SECRETS['pseudoco-lab5-cloudflare']}":
            return 403, json.dumps({"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}).encode()
        parts = urlsplit(url)
        path = parts.path.replace("/client/v4", "")
        q = {k: v[0] for k, v in parse_qs(parts.query).items()}
        data = json.loads(body) if body else {}
        status, result = self.route(method, path, q, data)
        if status >= 300:
            return status, json.dumps({"success": False, "errors": [{"code": 1003, "message": result}]}).encode()
        return status, json.dumps({"success": True, "errors": [], "result": result}).encode()

    def _live(self):
        return [t for t in self.tunnels.values() if not t["deleted_at"]]

    def tunnel_view(self, t):
        out = {k: v for k, v in t.items() if k not in ("token", "secret", "config")}
        out["status"] = "healthy" if self.world.connector_for(t["id"]) else "inactive"
        return out

    def route(self, method, path, q, data):
        acct = f"/accounts/{self.ACCOUNT}/cfd_tunnel"
        zone = f"/zones/{self.ZONE}/dns_records"
        if path == "/zones" and method == "GET":
            return 200, ([{"id": self.ZONE, "name": q.get("name"), "account": {"id": self.ACCOUNT}}]
                         if q.get("name") == "pseudocoassistant.com" else [])
        if path == acct and method == "GET":
            live = self._live()
            if "name" in q:
                live = [t for t in live if t["name"] == q["name"]]
            if "include_prefix" in q:
                live = [t for t in live if t["name"].startswith(q["include_prefix"])]
            return 200, [self.tunnel_view(t) for t in live]
        if path == acct and method == "POST":
            if self.fail_create:
                return 500, "internal error"
            tid = str(uuid.uuid4())
            t = {"id": tid, "name": data["name"], "deleted_at": None, "config_src": data.get("config_src"),
                 "token": f"eyJ-tunnel-token-{uuid.uuid4().hex}", "secret": f"tunnel-secret-{uuid.uuid4().hex}",
                 "config": {}}
            self.tunnels[tid] = t
            return 200, dict(self.tunnel_view(t), token=t["token"],
                             credentials_file={"TunnelID": tid, "TunnelSecret": t["secret"]})
        m = re.match(rf"^{acct}/([^/]+)(/token|/configurations|/connections)?$", path)
        if m:
            t = self.tunnels.get(m.group(1))
            if t is None:
                return 404, "tunnel not found"
            sub = m.group(2) or ""
            if sub == "/token" and method == "GET":
                return 200, t["token"]
            if sub == "/configurations":
                if method == "PUT":
                    t["config"] = data["config"]
                    return 200, {"config": t["config"]}
                return 200, {"config": t["config"]}
            if sub == "/connections" and method == "DELETE":
                return 200, None
            if sub == "" and method == "GET":
                return 200, dict(self.tunnel_view(t), deleted_at=t["deleted_at"])
            if sub == "" and method == "DELETE":
                if t["deleted_at"]:
                    return 404, "tunnel already deleted"
                t["deleted_at"] = "2026-11-05T00:00:00Z"
                return 200, self.tunnel_view(t)
        if path == zone and method == "GET":
            recs = list(self.records.values())
            if "name.exact" in q:
                recs = [r for r in recs if r["name"] == q["name.exact"]]
            if "name.startswith" in q:
                recs = [r for r in recs if r["name"].startswith(q["name.startswith"])]
            return 200, recs
        if path == zone and method == "POST":
            rid = uuid.uuid4().hex
            self.records[rid] = dict(data, id=rid)
            return 200, self.records[rid]
        m = re.match(rf"^{zone}/([^/]+)$", path)
        if m:
            r = self.records.get(m.group(1))
            if r is None:
                return 404, "record not found"
            if method == "GET":
                return 200, r
            if method == "PATCH":
                r.update(data)
                return 200, r
            if method == "DELETE":
                del self.records[m.group(1)]
                return 200, {"id": m.group(1)}
        return 400, f"unexpected {method} {path}"


# --------------------------------------------------------------------------- the world
class FakeWorld:
    def __init__(self, versions=("4.23.0", "4.23.0")) -> None:
        self.cf = FakeCloudflare(self)
        self.boxes = {f"{i + 1:02d}": FakeBox(self, f"{i + 1:02d}", v) for i, v in enumerate(versions)}
        self.security = FakeSecurity()
        self.connects: List[Tuple[str, str]] = []
        self.prompts: List[str] = []
        self.https_log: List[Tuple[str, str, Dict[str, str]]] = []
        self.notes: List[Tuple[str, str]] = []       # desktop notifications the tool raised
        self.duo_transports: List[Tuple[str, str]] = []
        self.cii_mints = 0                          # token requests the Mac sent CII (spike S16)
        self.cii_answer: Optional[Tuple[int, bytes]] = None   # what the token endpoint sends instead

    def connector_for(self, tunnel_id: str) -> Optional[FakeBox]:
        t = self.cf.tunnels.get(tunnel_id)
        if not t or t["deleted_at"]:
            return None
        for box in self.boxes.values():
            env = box.files.get(remote.TOKEN_ENV_PATH)
            unit = box.files.get(remote.UNIT_PATH)
            if (env and unit and box.units.get(remote.UNIT_NAME) == "active"
                    and f"TUNNEL_TOKEN={t['token']}\n".encode() in env[0]):
                return box
        return None

    # deps
    def connect(self, box_spec, password, ctx):
        self.connects.append((box_spec.nn, password))
        if password != SSH_PASSWORD:
            raise Lab5Error(f"SSH password rejected for {box_spec.ssh_label}")
        box = self.boxes.get(box_spec.nn)
        if box is None:
            raise Lab5Error(f"cannot reach {box_spec.ssh_label} over SSH (timeout)")
        return box

    def resolve(self, host: str) -> List[str]:
        if any(r["name"] == host for r in self.cf.records.values()):
            return ["104.21.0.10"]
        raise OSError("nodename nor servname provided")

    def https(self, method: str, url: str, headers: Dict[str, str]) -> Tuple[int, bytes]:
        self.https_log.append((method, url, dict(headers)))
        parts = urlsplit(url)
        rec = next((r for r in self.cf.records.values() if r["name"] == parts.hostname), None)
        if rec is None:
            raise Lab5Error("unreachable (gaierror)")
        tid = rec["content"].split(".")[0]
        t = self.cf.tunnels.get(tid)
        ingress = (t or {}).get("config", {}).get("ingress", [])
        if not rec.get("proxied") or not t or not ingress or ingress[0].get("hostname") != parts.hostname:
            return 530, b"error code: 1033"
        box = self.connector_for(tid)
        if box is None:
            return 530, b"error code: 1033"
        status, payload = box.app(method, parts.path, headers, None)
        return status, json.dumps(payload).encode()

    def cii(self, method: str, url: str, headers: Dict[str, str], body: Optional[bytes],
            timeout: float) -> Tuple[int, bytes]:
        """This suite's CII: its token endpoint only, which the Mac asks to mint
        the boxes' token. The boxes' own CII queries are their fake gate's."""
        if url != SECRETS["pseudoco-lab5-cii-token-url"]:
            raise Lab5Error(f"no CII at {url} in tests/test_lab5_setup.py")
        self.cii_mints += 1
        if self.cii_answer is not None:
            return self.cii_answer
        doc = json.loads(body or b"{}")
        if doc != {"client_id": SECRETS["pseudoco-lab5-cii-client-id"],
                   "client_secret": SECRETS["pseudoco-lab5-cii-client-secret"], "grant_type": "client_credentials"}:
            return 401, b'{"error":"invalid_client"}'
        return 200, json.dumps({"access_token": CII_TOKEN, "expires_in": 86400, "token_type": "Bearer"}).encode()

    def prompt(self, text: str) -> str:
        self.prompts.append(text)
        return SSH_PASSWORD if len(self.prompts) == 1 else ""   # Enter = same as previous

    def no_duo(self, kind: str, ikey: str, skey: str, host: str):
        """This suite's Duo: none. Every Duo call fails before any network."""
        self.duo_transports.append((kind, host))
        raise Lab5Error("no Duo in tests/test_lab5_setup.py")

    def deps(self, state_root: Path, out: io.StringIO) -> "ls.Deps":
        return ls.Deps(connect=self.connect, cloudflare_transport=self.cf, keychain_runner=self.security,
                       keychain_stdin_runner=self.security.stdin,
                       https=self.https, resolve=self.resolve, prompt=self.prompt, state_root=state_root,
                       out=out, sleep=lambda s: None, app_wait_s=0.0, preflight_wait_s=0.0,
                       duo_transport=self.no_duo, cii_transport=self.cii,
                       notify=lambda title, msg: self.notes.append((title, msg)))


WORKSHOP_YAML = """
workshop: acme
required_version: "4.23.0"
stack:
  hec_url: https://http-inputs-acme.splunkcloud.com/services/collector
  hec_token_item: pseudoco-lab5-hec-acme
room:
  victim: avery.kim
  fallback: jordan.reyes
boxes:
  - instance: 1
    host: 198.51.100.1
  - instance: 2
    host: 198.51.100.2
# The box side only: tests/test_lab5_participants.py drives the accounts (12.2).
participants:
  enabled: false
"""


def run_cli(world: FakeWorld, tmp: Path, *argv: str) -> Tuple[int, str]:
    yaml_path = tmp / "workshop.yaml"
    if not yaml_path.exists():
        yaml_path.write_text(WORKSHOP_YAML)
    out = io.StringIO()
    world.prompts.clear()
    rc = ls.main([*argv[:1], str(yaml_path), *argv[1:]], deps=world.deps(tmp / "state", out))
    return rc, out.getvalue()


# =========================================================================== tests
def test_envfile() -> None:
    print("== .env merge: Lab 5 keys only, every other byte kept ==")
    text = envfile.decode(labs_env("01"))
    values = {"PUBLIC_BASE_URL": "https://l5-acme-01.pseudocoassistant.com", "DUO_ENABLED": "true",
              "DUO_CLIENT_SECRET": "s3cr3t-value-abcdef", "IDENTITY_ALLOWED_USERS": "a.b,c.d",
              "HEC_HOST": "l5-acme-01.pseudocoassistant.com"}
    plan = envfile.plan_up(text, values)
    check("other lines identical, in order (CRLF, quotes, comments, non-UTF-8 bytes, form feed)",
          envfile.other_lines(plan.new_text) == envfile.other_lines(text))
    check("the commented-out # DUO_ENABLED line is left alone", "# DUO_ENABLED=false\n" in plan.new_text)
    check("PUBLIC_BASE_URL replaced in place",
          envfile.split_lines(plan.new_text)[11] == "PUBLIC_BASE_URL=https://l5-acme-01.pseudocoassistant.com\n")
    check("bytes round-trip", envfile.encode(envfile.decode(labs_env("01"))) == labs_env("01"))
    again = envfile.plan_up(plan.new_text, values)
    check("idempotent: a second plan changes nothing", not again.changed)
    diff = plan.diff()
    check("diff masks credentials", "s3cr3t-value-abcdef" not in diff and "<...cdef>" in diff, diff)
    check("diff never shows another lab's line",
          not any(s in diff for s in OTHER_LAB_SECRETS + ["AI_PROVIDER", "ACCESS_KEY", "OTEL_"]), diff)
    revert = envfile.plan_revert(plan.new_text, envfile.baseline_of(text))
    check("revert restores the original bytes", revert.new_text == text)
    base = envfile.baseline_of(text.replace("PUBLIC_BASE_URL=\n", "PUBLIC_BASE_URL=\nDUO_CLIENT_SECRET=old-secret-zz\n"))
    check("a prior credential is recorded as present, never by value",
          base["DUO_CLIENT_SECRET"] == {"present": True, "secret": True} and "old-secret" not in json.dumps(base))
    check("unsafe values are single-quoted", envfile.render("K", "a b#c") == "K='a b#c'")
    try:
        envfile.render("K", "it's")
        ok = False
    except Lab5Error:
        ok = True
    check("a value .env cannot carry is refused", ok)
    no_nl = envfile.plan_up("A=1\nB=2", {"HEC_HOST": "h"})
    check("missing final newline: added, flagged", no_nl.new_text == "A=1\nB=2\nHEC_HOST=h\n" and no_nl.eol_added)


def test_check_is_read_only() -> None:
    print("== check: reads and plans, changes nothing ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = run_cli(world, Path(tmp), "check")
        check("check exits 0", rc == 0, out)
        check("both boxes ready", out.count("ready, nothing to upgrade") == 2, out)
        check("no box changed", all(not b.mutations for b in world.boxes.values()),
              str([b.mutations for b in world.boxes.values()]))
        check("nothing changed in Cloudflare", not world.cf.mutations, str(world.cf.mutations))
        check("no box record written", not list((Path(tmp) / "state" / "workshops" / "acme" / "boxes").glob("*.json")))
        check("prints the masked .env diff", "+DUO_CLIENT_SECRET=<...9a0>" in out or "+DUO_CLIENT_SECRET=<...b1a0>" in out, out)
        check("prints the HEC host plan", "host 'medadvice' -> 'l5-acme-01.pseudocoassistant.com'" in out, out)
        check("password asked once per box, Enter reuses", len(world.prompts) == 2 and "Enter" in world.prompts[1])
        leaked = [s for s in all_secrets(world) if s in out]
        check("no secret in the output", not leaked, str(leaked))


def _snapshot(box: FakeBox) -> Dict[str, Any]:
    return {"env": box.files["/home/splunk/DemoBot/.env"][0], "dests": json.loads(json.dumps(box.destinations))}


def test_up_status_down() -> None:
    print("== up on a Labs 0-4 box, then status, then down twice ==")
    world = FakeWorld()
    before = {nn: _snapshot(b) for nn, b in world.boxes.items()}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rc, out = run_cli(world, tmp, "up")
        check("up exits 0", rc == 0, out)
        for nn, box in world.boxes.items():
            host = f"l5-acme-{nn}.pseudocoassistant.com"
            new_env = envfile.decode(box.files["/home/splunk/DemoBot/.env"][0])
            old_env = envfile.decode(before[nn]["env"])
            check(f"[{nn}] every non-Lab-5 .env line unchanged, byte-for-byte",
                  envfile.other_lines(new_env) == envfile.other_lines(old_env))
            lines = envfile.split_lines(new_env)
            check(f"[{nn}] Lab 5 keys set", envfile.get(lines, "DUO_ENABLED") == "true"
                  and envfile.get(lines, "PUBLIC_BASE_URL") == f"https://{host}"
                  and envfile.get(lines, "HEC_HOST") == host
                  and envfile.get(lines, "DUO_ADMIN_SKEY") == SECRETS["pseudoco-lab5-duo-status-skey"]
                  and envfile.get(lines, "CII_ACCESS_TOKEN") == CII_TOKEN
                  and envfile.get(lines, "CII_API_URL") == SECRETS["pseudoco-lab5-cii-api-url"]
                  and envfile.get(lines, "IDENTITY_ALLOWED_USERS")
                  == "marcus.bell,elena.sousa,grace.lin,avery.kim,ravi.patel,dana.lee,sam.ortiz")
            check(f"[{nn}] the CII API client never reaches the box (S16: a pushed token instead)",
                  not any(envfile.get(lines, k) for k in ls.CII_CLIENT_KEYS)
                  and SECRETS["pseudoco-lab5-cii-client-secret"] not in new_env)
            check(f"[{nn}] .env keeps 0600", box.files["/home/splunk/DemoBot/.env"][1] == 0o600)
            room_before = next(d for d in before[nn]["dests"] if d["id"] == "show-stack")
            room_after = next(d for d in box.destinations if d["id"] == "show-stack")
            check(f"[{nn}] HEC destination: host stamped", room_after["host"] == host)
            check(f"[{nn}] HEC destination: every other field unchanged (token, url, index, ...)",
                  {k: v for k, v in room_after.items() if k != "host"}
                  == {k: v for k, v in room_before.items() if k != "host"})
            check(f"[{nn}] the other lab's destination untouched",
                  next(d for d in box.destinations if d["id"] == "lab2-es") == lab2_destination())
            backups = [p for p in box.files if "/.pseudoco-lab5/backups/acme-" in p]
            env_bk = [p for p in backups if p.endswith("/.env")]
            check(f"[{nn}] .env and medadvice.db backed up first", len(backups) == 2 and env_bk
                  and box.files[env_bk[0]][0] == before[nn]["env"] and box.files[env_bk[0]][1] == 0o600)
            first_write = next(i for i, m in enumerate(box.mutations) if m.startswith("write /home/splunk/DemoBot/.env"))
            check(f"[{nn}] backup happened before the .env write",
                  any(m.startswith("python3") for m in box.mutations[:first_write]))
            unit = box.files[remote.UNIT_PATH][0].decode()
            tok = box.files[remote.TOKEN_ENV_PATH]
            check(f"[{nn}] connector: token in a 0600 file, never in the unit",
                  tok[1] == 0o600 and b"TUNNEL_TOKEN=eyJ" in tok[0] and "eyJ" not in unit
                  and "ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run\n" in unit)
            check(f"[{nn}] app restarted once", box.restarts == 1)
        check("preflight passed through the public name", out.count("not gated") == 2
              and "https://l5-acme-01.pseudocoassistant.com/health 4.23.0" in out, out)
        check("one tunnel and one proxied CNAME per box",
              len(world.cf._live()) == 2 and len(world.cf.records) == 2
              and all(r["proxied"] and r["content"].endswith(".cfargotunnel.com") for r in world.cf.records.values()))
        check("ingress -> http://localhost:8001",
              all(t["config"]["ingress"][0]["service"] == "http://localhost:8001" for t in world.cf._live()))

        # a second up is a no-op apart from its backup
        mutations_before = {nn: len(b.mutations) for nn, b in world.boxes.items()}
        cf_before = len(world.cf.mutations)
        rc, out2 = run_cli(world, tmp, "up")
        new_box_mutations = [m for nn, b in world.boxes.items() for m in b.mutations[mutations_before[nn]:]]
        check("second up exits 0", rc == 0, out2)
        check("second up: only the new backup is written",
              all("backups" in m or m.startswith("python3") for m in new_box_mutations), str(new_box_mutations))
        check("second up: no Cloudflare change", len(world.cf.mutations) == cf_before)
        check("second up: no restart", all(b.restarts == 1 for b in world.boxes.values()))

        rc, out3 = run_cli(world, tmp, "status")
        check("status exits 0", rc == 0, out3)
        check("status: tunnels healthy, connector active", out3.count(": healthy") == 2
              and out3.count(f"{remote.UNIT_NAME}: active") == 2, out3)
        check("status: each box's own gate blocks the room's victim (run on the box, its venv, script on stdin)",
              out3.count("OK       victim       the box's Identity Risk Gate blocks avery.kim: mfa_flood, "
                         "impossible_travel") == 2
              and all(any(argv == ["/home/splunk/DemoBot/venv/bin/python", "-I", "-", "/home/splunk/DemoBot",
                                   "avery.kim"] and b"identity_lookup.lookup(user)" in (stdin or b"")
                          for argv, stdin in b.victim_runs)
                      for b in world.boxes.values()), out3)
        check("status: ...and the same self-check allows each control (room.trusted), one run per persona",
              out3.count("OK       controls     the box's Identity Risk Gate allows every control: marcus.bell, "
                         "elena.sousa, grace.lin") == 2
              and all(sorted(argv[-1] for argv, _ in b.victim_runs[-4:])
                      == ["avery.kim", "elena.sousa", "grace.lin", "marcus.bell"]
                      and all(stdin == ls.VICTIM_CHECK_SCRIPT for _, stdin in b.victim_runs)
                      for b in world.boxes.values()), out3)
        check("status: the toggles row reads Trigger Demo Incident and Cisco AI Defense through the public name",
              out3.count("OK       toggles      Trigger Demo Incident off; Cisco AI Defense configured") == 2
              and all(any(u == f"https://l5-acme-{nn}.pseudocoassistant.com{p}" and h == {"X-Access-Key": ACCESS_KEYS[nn]}
                          for m, u, h in world.https_log if m == "GET")
                      for nn in world.boxes for p in ("/api/incident/status", "/api/settings/integrations")), out3)
        check("status: the room row no longer waits on the S1 decision, and says the stack check needs its "
              "credentials", "S1 decision" not in out3
              and "SKIP     room         the victim's events in the room's Splunk stack: this needs the stack's "
                  "search credentials" in out3, out3)

        secrets_all = all_secrets(world)
        state_text = "".join(p.read_text() for p in (tmp / "state").rglob("*") if p.is_file())

        rc, out4 = run_cli(world, tmp, "down")
        check("down exits 0", rc == 0, out4)
        for nn, box in world.boxes.items():
            check(f"[{nn}] down: .env byte-identical to before up",
                  box.files["/home/splunk/DemoBot/.env"][0] == before[nn]["env"])
            check(f"[{nn}] down: HEC destinations back exactly", box.destinations == before[nn]["dests"])
            check(f"[{nn}] down: connector unit and token file removed",
                  remote.UNIT_PATH not in box.files and remote.TOKEN_ENV_PATH not in box.files)
            env_backups = sorted(p for p in box.files if p.endswith("/.env") and "backups" in p)
            check(f"[{nn}] down: backups holding Lab 5 credentials removed, the baseline kept",
                  len(env_backups) == 1 and box.files[env_backups[0]][0] == before[nn]["env"], str(env_backups))
            check(f"[{nn}] down: app restarted", box.restarts == 2)
        check("down: tunnels and DNS records deleted", not world.cf._live() and not world.cf.records)

        snap = {nn: (dict(b.files), json.dumps(b.destinations), len(b.mutations)) for nn, b in world.boxes.items()}
        cf_before = len(world.cf.mutations)
        rc, out5 = run_cli(world, tmp, "down")
        check("second down exits 0", rc == 0, out5)
        check("second down changes nothing on the boxes",
              all(snap[nn] == (dict(b.files), json.dumps(b.destinations), len(b.mutations))
                  for nn, b in world.boxes.items()), out5)
        check("second down changes nothing in Cloudflare", len(world.cf.mutations) == cf_before)
        check("second down says so", out5.count("already deleted") >= 4 and "CHANGED" not in out5, out5)

        logs = "".join(p.read_text() for p in (tmp / "state").rglob("*.log"))
        everything = out + out2 + out3 + out4 + out5 + logs
        leaked = [s for s in secrets_all if s in everything]
        check("no secret in any output or run log", not leaked, str(leaked))
        leaked = [s for s in secrets_all if s in state_text]
        check("no secret in the state directory", not leaked, str(leaked))
        modes = {p.name: stat.S_IMODE(p.stat().st_mode) for p in (tmp / "state").rglob("*")}
        check("state directory is private (dirs 0700, files 0600)",
              all(m in (0o700, 0o600) for m in modes.values()), str(modes))
        argv_text = json.dumps([c for c in world.security.calls])
        argv_text += json.dumps([cmd for b in world.boxes.values() for cmd, _, _ in b.commands])
        argv_text += json.dumps([remote.remote_command(cmd, sudo) for b in world.boxes.values()
                                 for cmd, sudo, _ in b.commands])
        argv_text += json.dumps([u for _, u, _ in world.cf.calls] + [u for _, u, _ in world.https_log])
        leaked = [s for s in secrets_all if s in argv_text]
        check("no secret in any argv (Keychain, box commands) or URL", not leaked, str(leaked))
        check("Keychain read by item name only", all(c[:2] == ["security", "find-generic-password"]
                                                      and c[-1] == "-w" for c in world.security.calls))
        check("...and its one write is the Mac's cached CII token, on `security -i`'s stdin, never argv",
              world.security.writes and all(argv == ["security", "-i"] and item == "pseudoco-lab5-cii-access-token"
                                            for argv, item in world.security.writes), str(world.security.writes))
        stdin_with_token = [stdin for b in world.boxes.values() for cmd, sudo, stdin in b.commands
                            if stdin and b"TUNNEL_TOKEN" in stdin]
        check("the tunnel token reached the box only as stdin of a sudo file write",
              len(stdin_with_token) == 2)


def test_refusals() -> None:
    print("== refusals: old release, no room destination, unrecorded tunnel ==")
    world = FakeWorld(versions=("4.22.1", "4.23.0"))  # 4.22.1: main's release before Lab 5
    world.boxes["02"].destinations = [lab2_destination()]
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = run_cli(world, Path(tmp), "up")
        check("up exits 1 when a box is refused", rc == 1, out)
        check("old release: names the template", "the Show template needs that release (12.6)" in out, out)
        check("no room destination: refused, never repointed", "never adds or repoints one" in out, out)
        check("refused boxes are untouched", all(not b.mutations for b in world.boxes.values()))
        check("nothing created in Cloudflare", not world.cf.mutations, str(world.cf.mutations))
    world = FakeWorld()
    world.cf.route("POST", f"/accounts/{FakeCloudflare.ACCOUNT}/cfd_tunnel", {}, {"name": "l5-acme-02"})
    world.cf.calls.clear()
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = run_cli(world, Path(tmp), "up", "--only", "2")
        check("an unrecorded tunnel with the box's name is a conflict", rc == 1 and "no record of `up` creating it" in out, out)
        check("conflict: nothing changed", not world.boxes["02"].mutations and not world.cf.mutations)
        rc, out = run_cli(world, Path(tmp), "status", "--only", "2")
        check("status lists it as an orphan, left alone", "orphan" in out and "l5-acme-02" in out, out)


def test_down_without_record() -> None:
    print("== down with no record of up ==")
    world = FakeWorld()
    box = world.boxes["01"]
    env = envfile.decode(box.files["/home/splunk/DemoBot/.env"][0]) + "DUO_ENABLED=true\nDUO_CLIENT_SECRET=leftover-secret-xyz\n"
    box.files["/home/splunk/DemoBot/.env"] = (envfile.encode(env), 0o600)
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = run_cli(world, Path(tmp), "down", "--only", "1")
        text = envfile.decode(box.files["/home/splunk/DemoBot/.env"][0])
        check("down exits 0", rc == 0, out)
        check("Lab 5 keys holding a value are removed", "DUO_ENABLED=true" not in text and "leftover" not in text)
        check("empty template keys stay", "PUBLIC_BASE_URL=\n" in text)
        check("other lines untouched", envfile.other_lines(text) == envfile.other_lines(env))
        check("nothing deleted in Cloudflare", not world.cf.mutations)


def test_preflight_gate_and_unreachable() -> None:
    print("== preflight reports the duo_signin gate; down survives an unreachable box ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up")
        box = world.boxes["01"]
        box.running["DUO_ENABLED"] = "false"            # the app restarted with Duo off
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("status fails on a gated duo_signin, with the reason", rc == 1 and "Duo sign-in is disabled" in out, out)
        del world.boxes["02"]                             # Show already destroyed box 02
        rc, out = run_cli(world, tmp, "down")
        check("down: an unreachable box FAILs the run (exit 1), never 'ok'",
              rc == 1 and "RESULT: down: 1 ok, 1 failed (box 02)" in out, out)
        check("down: it says what was not reverted and how to finish",
              "Nothing on the box was reverted" in out and "--only 2" in out and "NEXT: re-run" in out, out)
        check("down: the reachable box is still reverted",
              box.files["/home/splunk/DemoBot/.env"][0] == labs_env("01") and remote.UNIT_PATH not in box.files)
        check("down: its tunnel and DNS record are still deleted", not world.cf._live() and not world.cf.records)
        rec = json.loads((tmp / "state/workshops/acme/boxes/02.json").read_text())
        check("down: the record keeps a pending revert for the skipped box", bool(rec.get("revert_pending")), str(rec))
        rec1 = json.loads((tmp / "state/workshops/acme/boxes/01.json").read_text())
        check("down: none for the box it finished", "revert_pending" not in rec1, str(rec1))
        rc, out = run_cli(world, tmp, "status", "--only", "2")
        check("status names the skipped box's pending down, not 'run up'",
              "an earlier down could not revert this box" in out and "deleted by down" in out
              and "no tunnel recorded" not in out, out)


def test_failed_up_resumes() -> None:
    print("== an up that fails after the .env write restarts the app on the next run ==")
    world = FakeWorld()
    world.cf.fail_create = True
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rc, out = run_cli(world, tmp, "up", "--only", "1")
        box = world.boxes["01"]
        check("up fails on the Cloudflare error", rc == 1 and "HTTP 500" in out, out)
        check(".env was written but the app not restarted yet",
              b"DUO_ENABLED=true" in box.files["/home/splunk/DemoBot/.env"][0] and box.restarts == 0)
        world.cf.fail_create = False
        rc, out = run_cli(world, tmp, "up", "--only", "1")
        check("the re-run succeeds", rc == 0, out)
        check("the re-run restarts the app although .env no longer changes", box.restarts == 1, out)
        check("and the preflight sees Duo sign-in on", "not gated" in out, out)


def test_wrong_password_and_cli() -> None:
    print("== CLI edges ==")
    world = FakeWorld()
    world.prompt = lambda text: "wrong-password-123"
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = run_cli(world, Path(tmp), "check")
        check("a rejected SSH password fails the box, not the run", rc == 1 and "SSH password rejected" in out, out)
        check("the wrong password is not echoed", "wrong-password-123" not in out)
        out_io = io.StringIO()
        rc = ls.main(["expire", str(Path(tmp) / "workshop.yaml")], deps=world.deps(Path(tmp) / "state", out_io))
        check("expire without the Provisioner keys exits 2 and names the Keychain item",
              rc == 2 and "pseudoco-lab5-duo-provisioner-ikey" in out_io.getvalue(), out_io.getvalue())
        check("...and its notification goes to the suite's fake, never to osascript (no real desktop alert)",
              len(world.notes) == 1 and world.notes[0][0] == "lab5-setup expire"
              and ls.Deps().notify is not world.deps(Path(tmp), io.StringIO()).notify, str(world.notes))
    for bad, why in ((WORKSHOP_YAML.replace("workshop: acme", "workshop: Acme_1"), "bad workshop name"),
                     (WORKSHOP_YAML.replace("https://http-inputs", "http://http-inputs"), "http HEC URL"),
                     (WORKSHOP_YAML.replace("instance: 2", "instance: 1"), "duplicate instance")):
        import yaml
        try:
            ls.workshop_from_dict(yaml.safe_load(bad))
            ok = False
        except Lab5Error:
            ok = True
        check(f"workshop.yaml rejected: {why}", ok)


def test_example_yaml() -> None:
    print("== workshop.example.yaml ==")
    ws = ls.load_workshop(LAB5 / "workshop.example.yaml")
    check("loads and validates", ws.name == "acme-1105" and len(ws.boxes) == 2)
    text = (LAB5 / "workshop.example.yaml").read_text()
    check("room.lab_end is there commented out: no lab end, the 8 h token rule", ws.lab_end is None
          and "  # lab_end: 2026-11-24T23:00:00Z\n" in text)
    import yaml
    uncommented = ls.workshop_from_dict(yaml.safe_load(text.replace("  # lab_end:", "  lab_end:", 1)))
    check("...and valid once uncommented", uncommented.lab_end == 1795561200.0, repr(uncommented.lab_end))
    check("defaults apply to every box", all(b.port == 2222 and b.user == "splunk"
                                             and b.checkout == "/home/splunk/DemoBot" for b in ws.boxes))
    check("hostname is single-label under the zone", ws.hostname(ws.boxes[0]) == "l5-acme-1105-01.pseudocoassistant.com")
    check("Keychain defaults are the pseudoco-lab5-* items",
          ws.keychain["DUO_CLIENT_SECRET"] == "pseudoco-lab5-duo-websdk-client-secret"
          and ws.cloudflare_item == "pseudoco-lab5-cloudflare")


def test_patch_ops_users() -> None:
    print("== room.patch_ops: the Agentic Patch Ops users on IDENTITY_ALLOWED_USERS ==")
    import yaml
    base = yaml.safe_load(WORKSHOP_YAML)
    ws = ls.workshop_from_dict(base)
    box = ws.boxes[0]
    check("default: ravi.patel, dana.lee and sam.ortiz", ws.patch_ops == ["ravi.patel", "dana.lee", "sam.ortiz"],
          repr(ws.patch_ops))
    check("...after the controls and the victim",
          ls.allowed_users(ws, box) == ["marcus.bell", "elena.sousa", "grace.lin", "avery.kim",
                                        "ravi.patel", "dana.lee", "sam.ortiz"], repr(ls.allowed_users(ws, box)))
    with_part = dict(base, participants={"enabled": True})
    ws_part = ls.workshop_from_dict(with_part)
    check("...and after the participant account",
          ls.allowed_users(ws_part, box)[3:] == ["avery.kim", "l5-acme-01", "ravi.patel", "dana.lee", "sam.ortiz"],
          repr(ls.allowed_users(ws_part, box)))
    off = ls.workshop_from_dict(dict(base, room=dict(base["room"], patch_ops=[])))
    check("patch_ops: [] leaves them off", off.patch_ops == []
          and ls.allowed_users(off, box) == ["marcus.bell", "elena.sousa", "grace.lin", "avery.kim"],
          repr(ls.allowed_users(off, box)))
    dup = ls.workshop_from_dict(dict(base, room=dict(base["room"], patch_ops=["sam.ortiz", "marcus.bell"])))
    check("a user already on the list is not repeated",
          ls.allowed_users(dup, box) == ["marcus.bell", "elena.sousa", "grace.lin", "avery.kim", "sam.ortiz"],
          repr(ls.allowed_users(dup, box)))
    for label, room, words in (
            ("not a list", dict(base["room"], patch_ops="sam.ortiz"), "must be a list of usernames"),
            ("a bad username", dict(base["room"], patch_ops=["Sam Ortiz"]), "Patch Ops username 'Sam Ortiz'"),
            ("the victim", dict(base["room"], patch_ops=["avery.kim"]), "cannot also be a Patch Ops user"),
            ("the fallback", dict(base["room"], patch_ops=["jordan.reyes"]), "cannot also be a Patch Ops user")):
        try:
            ls.workshop_from_dict(dict(base, room=room))
            check(f"refused: {label}", False, "loaded")
        except Lab5Error as exc:
            check(f"refused: {label}", words in str(exc), str(exc))
    text = (LAB5 / "workshop.example.yaml").read_text()
    check("workshop.example.yaml documents it, commented out at its default",
          "  # patch_ops: [ravi.patel, dana.lee, sam.ortiz]\n" in text)


def test_cloudflare_client() -> None:
    print("== Cloudflare client: token only in the Authorization header ==")
    calls = []

    def transport(method, url, headers, body, timeout):
        calls.append((method, url, headers, body))
        if url.endswith("/token"):
            return 200, json.dumps({"success": True, "result": "eyJ-tok"}).encode()
        return 403, json.dumps({"success": False, "errors": [{"code": 9109, "message": "Unauthorized"}]}).encode()

    api = CloudflareAPI("cf-secret-token-123456", transport=transport)
    try:
        api.zone("pseudocoassistant.com")
        msg = ""
    except Lab5Error as exc:
        msg = str(exc)
    check("API errors surface the code, not the token", "9109" in msg and "cf-secret" not in msg, msg)
    check("token never in a URL", all("cf-secret" not in url for _, url, _, _ in calls))
    check("token in the Authorization header", calls[0][2]["Authorization"] == "Bearer cf-secret-token-123456")
    check("tunnel token read from the token endpoint", api.tunnel_token("a", "t") == "eyJ-tok")


def test_remote_helpers() -> None:
    print("== remote helpers ==")
    check("argv is quoted, sudo is non-interactive",
          remote.remote_command(["systemctl", "restart", "demobot app"], sudo=True)
          == "sudo -n -- systemctl restart 'demobot app'")
    raw = (b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-type: application/json\r\n\r\n"
           b"4\r\n{\"a\"\r\n3\r\n: 1\r\n1\r\n}\r\n0\r\n\r\n")
    check("chunked replies are decoded", remote.parse_http_response(raw).json() == {"a": 1})
    raw = b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 2\r\n\r\n{}"
    check("status and length", remote.parse_http_response(raw).status == 401)
    unit = remote.unit_text("/usr/bin/cloudflared", "acme", "01", "l5-acme-01")
    check("unit carries the ownership marker and no token", remote.UNIT_MARKER in unit and "TUNNEL_TOKEN=" not in unit)
    check("HEC URLs compare like the app normalizes them",
          ls.normalize_hec_url("https://H.example.com:443/services/collector")
          == ls.normalize_hec_url("https://h.example.com/services/collector/event"))
    try:
        remote.build_http_request("GET", "/x", 8001, {"X-Access-Key": "a\r\nInjected: 1"}, None)
        ok = False
    except Lab5Error:
        ok = True
    check("header injection refused", ok)


def test_settings_code_header() -> None:
    print("== the Settings code on /api/hec (PseudoCo Assistant 4.28.0) ==")

    class _Box:
        def __init__(self, status=200):
            self.log, self.status = [], status

        def http(self, method, path, headers=None, body=None, port=8001, timeout=20.0):
            self.log.append((path, dict(headers or {})))
            return remote.HttpResult(status=self.status, body=b'{"destinations": []}')

    box = _Box()
    app = remote.AppClient(box, "room-key-123456", 8001, settings_code="SETT-CODE-TEST-0001-ABCD")
    app.destinations()
    app.server_info()
    check("the box's Settings code goes on /api/hec/* only, as X-Settings-Code",
          box.log[0][1].get("X-Settings-Code") == "SETT-CODE-TEST-0001-ABCD"
          and "X-Settings-Code" not in box.log[1][1], str([h.keys() for _, h in box.log]))
    box2 = _Box()
    remote.AppClient(box2, "room-key-123456", 8001).destinations()
    check("no code: no header (a box without a Settings code is unchanged)", "X-Settings-Code" not in box2.log[0][1])
    try:
        remote.AppClient(_Box(status=403), "room-key-123456", 8001).destinations()
        msg = ""
    except remote.AppHttpError as exc:
        msg = str(exc)
    check("a 403 on /api/hec says the box needs its Settings code", "Settings code" in msg, msg)
    saved = os.environ.pop("PSEUDOCO_SETTINGS_CODE", None)
    try:
        check("the code comes from the box's own .env",
              ls._settings_code(envfile.split_lines("ACCESS_KEY=k\nSETTINGS_ACCESS_CODE=BOX-CODE-0000-AAAA-BBBB\n"))
              == "BOX-CODE-0000-AAAA-BBBB")
        check("no code anywhere: empty", ls._settings_code(envfile.split_lines("ACCESS_KEY=k\n")) == "")
        os.environ["PSEUDOCO_SETTINGS_CODE"] = "ENV-CODE-0000-AAAA-BBBB"
        check("else from PSEUDOCO_SETTINGS_CODE", ls._settings_code(envfile.split_lines("ACCESS_KEY=k\n")) == "ENV-CODE-0000-AAAA-BBBB")
        check("the box's own code wins over the shell's",
              ls._settings_code(envfile.split_lines("SETTINGS_ACCESS_CODE=BOX-CODE-0000-AAAA-BBBB\n")) == "BOX-CODE-0000-AAAA-BBBB")
    finally:
        os.environ.pop("PSEUDOCO_SETTINGS_CODE", None)
        if saved is not None:
            os.environ["PSEUDOCO_SETTINGS_CODE"] = saved


def _host(box: FakeBox) -> str:
    return next(d["host"] for d in box.destinations if d["id"] == "show-stack")


def test_down_failures_are_failures() -> None:
    print("== down: a box it could not finish FAILs, stays pending, and a re-run finishes it ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up")
        good_prompt = world.prompt
        world.prompt = lambda text: "typo-password-1"     # mistyped, or box 02's differs
        rc, out = run_cli(world, tmp, "down")
        check("wrong SSH password: down exits 1, no box 'ok'", rc == 1 and "0 ok, 2 failed" in out, out)
        check("wrong SSH password: nothing on the boxes changed",
              all(b.files["/home/splunk/DemoBot/.env"][0] != labs_env(nn) and remote.UNIT_PATH in b.files
                  for nn, b in world.boxes.items()))
        world.prompt = good_prompt
        rc, out = run_cli(world, tmp, "down")
        check("the re-run with the right password exits 0 and says it is finishing a revert",
              rc == 0 and out.count("finishing the revert an earlier down could not") == 2, out)
        check("the re-run restores every box",
              all(b.files["/home/splunk/DemoBot/.env"][0] == labs_env(nn) and _host(b) == "medadvice"
                  and remote.UNIT_PATH not in b.files for nn, b in world.boxes.items()))
        recs = [json.loads((tmp / f"state/workshops/acme/boxes/{nn}.json").read_text()) for nn in ("01", "02")]
        check("the pending marker is cleared", all("revert_pending" not in r for r in recs), str(recs))

    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up", "--only", "1")
        box = world.boxes["01"]
        real_app = box.app

        def broken_settings(method, path, headers, body):
            if path.startswith("/api/hec/destinations"):
                return 500, {"detail": "internal error"}
            return real_app(method, path, headers, body)

        box.app = broken_settings
        rc, out = run_cli(world, tmp, "down", "--only", "1")
        check("HEC host not revertible: down exits 1 and names the host the room still sees",
              rc == 1 and "HEC host of destination show-stack not reverted" in out
              and "l5-acme-01.pseudocoassistant.com" in out, out)
        rec = json.loads((tmp / "state/workshops/acme/boxes/01.json").read_text())
        check("HEC host not revertible: still recorded as to revert",
              rec["hec"]["reverted"] is False and rec.get("revert_pending"), str(rec))
        box.app = real_app
        rc, out = run_cli(world, tmp, "down", "--only", "1")
        check("the re-run reverts the HEC host and exits 0", rc == 0 and _host(box) == "medadvice", out)

    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up", "--only", "1")
        box = world.boxes["01"]
        box.app_up = False                                # e.g. it crashed after up
        real_dispatch = box._dispatch

        def restart_brings_it_back(argv, stdin, sudo):
            res = real_dispatch(argv, stdin, sudo)
            if argv[:2] == ["systemctl", "restart"] and argv[-1] == "demobot-app":
                box.app_up = True
            return res

        box._dispatch = restart_brings_it_back
        rc, out = run_cli(world, tmp, "down", "--only", "1")
        check("app down before down: the restart brings it back and the HEC host is reverted after it",
              rc == 0 and _host(box) == "medadvice" and box.files["/home/splunk/DemoBot/.env"][0] == labs_env("01"),
              out)

    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up", "--only", "1")
        world.boxes["01"].destinations = [lab2_destination()]   # someone deleted the room destination
        rc, out = run_cli(world, tmp, "down", "--only", "1")
        check("a destination deleted since up is a warning, not a failure",
              rc == 0 and "no longer exists; nothing to revert" in out, out)


class StrictBox(FakeBox):
    """Its app refuses to start when `refuse(env lines)` says so, as pydantic
    does on a value it cannot parse."""

    refuse = staticmethod(lambda lines: False)

    def _load_running_env(self) -> None:
        super()._load_running_env()
        lines = envfile.split_lines(envfile.decode(self.files["/home/splunk/DemoBot/.env"][0]))
        self.app_up = not self.refuse(lines)


def test_identity_values_and_rollback() -> None:
    print("== identity: values the app cannot start with are refused; an app that does not come back is rolled back ==")
    import yaml
    good = yaml.safe_load(WORKSHOP_YAML)
    for bad, why in (({"session_ttl_minutes": "12h"}, "a TTL with a unit"),
                     ({"session_ttl_minutes": 1.5}, "a fractional TTL"),
                     ({"session_ttl_minutes": True}, "a bool for a number"),
                     ({"session_ttl_minutes": 0}, "a TTL below the app's 1 minute"),
                     ({"session_ttl_minutes": 20000}, "a TTL above the app's 7 days"),
                     ({"status_ttl_seconds": -1}, "a negative status TTL"),
                     ({"status_ttl_seconds": "²"}, "a non-ASCII digit"),
                     ({"fail_open": "maybe"}, "fail_open that is not a bool"),
                     ({"fail_open": 1}, "fail_open as a number"),
                     ({"session_ttl": 600}, "an unknown key"),
                     ("720", "identity that is not a mapping")):
        try:
            ls.workshop_from_dict(dict(good, identity=bad))
            ok = False
        except Lab5Error:
            ok = True
        check(f"identity rejected: {why}", ok)
    ws = ls.workshop_from_dict(dict(good, identity={"session_ttl_minutes": "600", "status_ttl_seconds": 0,
                                                    "fail_open": "False"}))
    check("identity values are normalized for .env",
          ws.identity == {"IDENTITY_SESSION_TTL_MINUTES": "600", "IDENTITY_STATUS_TTL_SECONDS": "0",
                          "IDENTITY_FAIL_OPEN": "false"}, str(ws.identity))
    try:
        ls.workshop_from_dict(dict(good, zone="pseudoco assistant.com"))
        ok = False
    except Lab5Error:
        ok = True
    check("zone rejected unless it is a DNS name", ok)

    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "workshop.yaml").write_text(WORKSHOP_YAML + "identity:\n  session_ttl_minutes: 12h\n")
        rc, out = run_cli(world, tmp, "check")
        check("check refuses the bad value before connecting", rc == 2 and "session_ttl_minutes" in out
              and not world.connects, out)
        rc, out = run_cli(world, tmp, "up")
        check("up refuses it too and changes nothing", rc == 2 and all(not b.mutations for b in world.boxes.values())
              and not world.cf.mutations, out)

    world = FakeWorld()
    world.boxes = {nn: StrictBox(world, nn) for nn in ("01", "02")}
    StrictBox.refuse = staticmethod(lambda lines: envfile.get(lines, "DUO_ENABLED") == "true")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            rc, out = run_cli(world, tmp, "up")
            check("app does not start with the Lab 5 keys: up exits 1", rc == 1, out)
            check("its .env is rolled back byte-for-byte and the app answers again",
                  all(b.files["/home/splunk/DemoBot/.env"][0] == labs_env(nn) and b.app_up and b.restarts == 2
                      for nn, b in world.boxes.items()), out)
            check("the report says it rolled back and what to do",
                  out.count("rolled back to the .env this run started from") == 2 and "then re-run up" in out, out)
            StrictBox.refuse = staticmethod(lambda lines: False)    # the cause is fixed
            rc, out = run_cli(world, tmp, "up")
            check("the re-run of up is not blocked and succeeds", rc == 0 and out.count("not gated") == 2, out)
    finally:
        StrictBox.refuse = staticmethod(lambda lines: False)


def test_diff_on_long_env() -> None:
    print("== check's .env diff on long and repetitive files ==")
    vals = {"PUBLIC_BASE_URL": "https://l5-acme-01.pseudocoassistant.com", "DUO_ENABLED": "true",
            "DUO_CLIENT_SECRET": "s3cr3t-value-abcdef", "HEC_HOST": "l5-acme-01.pseudocoassistant.com"}
    filler = "".join(f"# setting {i}\nOTHER_{i}=v{i}\n\n" for i in range(80))
    example = ROOT / ".env.example"
    cases = {
        "240-line file, the empty key then a trailing blank line (difflib autojunk)": filler + "PUBLIC_BASE_URL=\n\n",
        "a duplicate key between blank lines (difflib pairs the wrong blank line)":
            "DUO_ENABLED=false\n\nDUO_ENABLED=false\n\n\n",
        "the same between bare '#' lines": "# a\nDUO_ENABLED=false\n#\nDUO_ENABLED=false\n#\n#\n",
    }
    if example.exists():
        cases[".env.example plus the 12.6 empty key and a blank line"] = example.read_text() + "PUBLIC_BASE_URL=\n\n"
    for name, text in cases.items():
        plan = envfile.plan_up(text, vals)
        try:
            diff = plan.diff()
        except Lab5Error as exc:
            diff = f"RAISED {exc}"
        rows = [r for r in diff.splitlines() if r[:1] in "+-" and not r.startswith(("---", "+++"))]
        check(f"{name}: diff renders, only Lab 5 rows",
              rows and all(envfile.key_of(r[1:]) in envfile.LAB5_KEYS for r in rows)
              and envfile.other_lines(plan.new_text) == envfile.other_lines(text), diff)
        check(f"{name}: one + row per key set or added, credentials masked",
              sum(r.startswith("+") for r in rows) == len([c for c in plan.changes if c.action != "dedupe"])
              and "s3cr3t-value-abcdef" not in diff, diff)
    plan = envfile.plan_up("A=1\nPUBLIC_BASE_URL=\nB=2\nDUO_ENABLED=false\nDUO_ENABLED=x\nC=3", vals)
    check("hunk headers match a unified diff",
          plan.diff().splitlines()[2:] == ["@@ -2 +2 @@", "-PUBLIC_BASE_URL=(empty)",
                                           "+PUBLIC_BASE_URL=https://l5-acme-01.pseudocoassistant.com",
                                           "@@ -4,2 +4 @@", "-DUO_ENABLED=false", "-DUO_ENABLED=x", "+DUO_ENABLED=true",
                                           "@@ -6,0 +6,2 @@", "+DUO_CLIENT_SECRET=<...cdef>",
                                           "+HEC_HOST=l5-acme-01.pseudocoassistant.com",
                                           "(the file's last line gains its missing final newline)"], plan.diff())

    world = FakeWorld()
    box = world.boxes["01"]
    long_env = labs_env("01").decode("latin-1").replace("PUBLIC_BASE_URL=\n", "") + filler + "PUBLIC_BASE_URL=\n\n"
    box.files["/home/splunk/DemoBot/.env"] = (long_env.encode("latin-1"), 0o600)
    with tempfile.TemporaryDirectory() as tmp:
        rc, out = run_cli(world, Path(tmp), "check", "--only", "1")
        check("check on a long template .env: ready, with the diff, and agrees with up",
              rc == 0 and "ready, nothing to upgrade" in out and "+PUBLIC_BASE_URL=https://" in out, out)


def test_status_victim_check() -> None:
    print("== status: does each box's own Identity Risk Gate block the room's victim? ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up")
        box = world.boxes["01"]
        cases = (
            ("a stale Status key (Duo 401, so no email and CII not asked)",
             {"sources": {"duo": "unavailable", "cii": "unavailable"}, "errors": {"duo": "http_401", "cii": "no_login"},
              "available": False, "verdict": "allow", "reasons": []},
             "FAIL", ["cannot verify avery.kim (duo http_401, cii no_login)", "pseudoco-lab5-duo-status-ikey",
                      "IDENTITY_FAIL_OPEN"]),
            ("a CII API client CII refuses",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "token_http_401"},
              "available": False, "verdict": "allow", "reasons": []},
             "FAIL", ["cii token_http_401", "pseudoco-lab5-cii-"]),
            ("no such Duo user",
             {"sources": {"duo": "not_found", "cii": "unavailable"}, "errors": {"cii": "no_login"},
              "available": False, "verdict": "block", "reasons": ["duo_user_not_found"]},
             "FAIL", ["Duo has no user avery.kim", "provision_personas.py"]),
            ("before the takeover: not failing yet",
             {"sources": {"duo": "ok", "cii": "ok"}, "errors": {}, "available": True, "verdict": "allow",
              "reasons": [], "trust_level": "NEUTRAL", "failing_checks": []},
             "WARN", ["would let avery.kim chat now (trust NEUTRAL, failing checks: none)", "T-0"]),
            ("contained: disabled in Duo",
             {"sources": {"duo": "ok", "cii": "ok"}, "errors": {}, "available": True, "verdict": "block",
              "reasons": ["duo_disabled", "mfa_flood"]},
             "OK", ["blocks avery.kim: duo_disabled, mfa_flood (contained"]),
            ("after the takeover, a partial CII answer that still says UNTRUSTED: the gate blocks on it",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "graphql_error"}, "available": False,
              "verdict": "block", "reasons": ["trust_untrusted"], "trust_level": "UNTRUSTED", "failing_checks": []},
             "OK", ["blocks avery.kim: trust_untrusted", "cii graphql_error did not answer in full",
                    "spikes S5/S6"], ["pseudoco-lab5-cii-"]),
            ("a partial CII answer with nothing against the victim: FAIL, and CII's answer is what to check",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "graphql_error"}, "available": False,
              "verdict": "allow", "reasons": [], "trust_level": "NEUTRAL", "failing_checks": []},
             "FAIL", ["cannot verify avery.kim (cii graphql_error)", "spikes S5/S6"], ["pseudoco-lab5-cii-"]),
            ("an error that stays in CII's answer (a refused permission, scope or role is one): the advice names the "
             "API client's role or scopes and the Mac's self-check, never the query alone",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "graphql_error"}, "available": False,
              "verdict": "allow", "reasons": []},
             "FAIL", ["cannot verify avery.kim (cii graphql_error)", "the CII API client's role or scopes",
                      "persona_activity.py selfcheck", "a query the tenant rejects"],
             # CII's own answer for an unknown login reads as "no such user" (matched exactly), never as an error
             ["query does not match the tenant", "pseudoco-lab5-cii-", "a login it has no record of"]),
            ("an answer in a shape the gate cannot read: FAIL, and the query is what to check",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "bad_response"}, "available": False,
              "verdict": "allow", "reasons": []},
             "FAIL", ["cannot verify avery.kim (cii bad_response)", "the query does not match the tenant",
                      "spikes S5/S6"], ["role or scopes", "pseudoco-lab5-cii-"]),
            ("contained while CII refuses the API client: still OK, and the row says what to check",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "token_http_401"}, "available": False,
              "verdict": "block", "reasons": ["duo_disabled"]},
             "OK", ["blocks avery.kim: duo_disabled (contained", "cii token_http_401", "pseudoco-lab5-cii-"]),
            ("locked out in Duo while CII refuses the API client: FAIL, Duo unlocks it on its own and the gate then "
             "lets the victim chat",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "token_http_401"}, "available": False,
              "verdict": "block", "reasons": ["duo_locked_out"], "duo_status": "locked_out"},
             "FAIL", ["cannot verify avery.kim (cii token_http_401)", "only while Duo's lockout lasts",
                      "about 15 minutes", "IDENTITY_FAIL_OPEN", "pseudoco-lab5-cii-"], ["blocks avery.kim:"]),
            ("locked out in Duo while the box cannot reach CII: FAIL too",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "token_connect_error"},
              "available": False, "verdict": "block", "reasons": ["duo_locked_out"], "duo_status": "locked_out"},
             "FAIL", ["cannot verify avery.kim (cii token_connect_error)", "only while Duo's lockout lasts"]),
            ("locked out, both sources answer, nothing in CII yet: WARN, the lockout reverts",
             {"sources": {"duo": "ok", "cii": "ok"}, "errors": {}, "available": True, "verdict": "block",
              "reasons": ["duo_locked_out"], "duo_status": "locked_out", "trust_level": "NEUTRAL",
              "failing_checks": []},
             "WARN", ["blocks avery.kim (duo_locked_out) only while Duo's lockout lasts", "then it would let it chat",
                      "trust NEUTRAL", "T-0"]),
            ("locked out and failing MFA Flood in a partial CII answer: OK, the CII block holds",
             {"sources": {"duo": "ok", "cii": "unavailable"}, "errors": {"cii": "graphql_error"}, "available": False,
              "verdict": "block", "reasons": ["duo_locked_out", "mfa_flood"], "duo_status": "locked_out",
              "trust_level": "QUESTIONABLE", "failing_checks": ["MFA Flood"]},
             "OK", ["blocks avery.kim: duo_locked_out, mfa_flood", "cii graphql_error did not answer in full"]),
        )
        for name, answer, status, needles, *absent in cases:
            box.victim_answer = answer
            rc, out = run_cli(world, tmp, "status", "--only", "1")
            row = next((l for l in out.splitlines() if l.split()[1:2] == ["victim"]), "")
            check(f"{name}: {status}" + (" (the run fails)" if status == "FAIL" else ""),
                  row.split()[:1] == [status] and all(n in row for n in needles)
                  and not any(n in row for n in (absent[0] if absent else []))
                  and (rc == 1) == (status == "FAIL"), row or out)
        real = box._dispatch
        box._dispatch = lambda argv, stdin, sudo: (remote.CmdResult(1, "", "ModuleNotFoundError: No module named "
                                                                           "'backend.services.identity_gate'\n")
                                                   if argv[0].endswith("/venv/bin/python") else real(argv, stdin, sudo))
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("a release without the gate: the self-check's failure is a FAIL naming it",
              rc == 1 and "the victim self-check did not run on the box (exit 1: ModuleNotFoundError" in out, out)
        box._dispatch = real
        env_path = "/home/splunk/DemoBot/.env"
        lines = envfile.split_lines(envfile.decode(box.files[env_path][0]))
        box.files[env_path] = (envfile.encode("".join(l for l in lines if not l.startswith("CII_"))), 0o600)
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("a box whose .env lost the CII keys: FAIL, re-run up", rc == 1 and "has no CII API client" in out, out)


def test_shared_victim_refused() -> None:
    print("== a victim another live workshop on this Mac still holds is refused (plan 4.3) ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rc, out = run_cli(world, tmp, "up")
        check("workshop acme is up with avery.kim", rc == 0, out)
        other = tmp / "globex"
        other.mkdir()
        (other / "workshop.yaml").write_text(WORKSHOP_YAML.replace("workshop: acme", "workshop: globex")
                                             .replace("198.51.100.", "203.0.113."))
        boxes_before = {nn: len(b.commands) for nn, b in world.boxes.items()}
        for command in ("check", "up"):
            out_io = io.StringIO()
            rc = ls.main([command, str(other / "workshop.yaml")], deps=world.deps(tmp / "state", out_io))
            text = out_io.getvalue()
            check(f"globex {command} with the same victim: refused (exit 2) before any box or Cloudflare call, "
                  "naming acme",
                  rc == 2 and "room.victim avery.kim is still in use by workshop acme" in text
                  and "its boxes still admit avery.kim and attendees can still reach them" in text
                  and "room.fallback" in text and "run `lab5-setup down` with acme's workshop file first" in text
                  and "wait until" not in text, text)
        check("...nothing was run on any box", {nn: len(b.commands) for nn, b in world.boxes.items()} == boxes_before)
        (other / "workshop.yaml").write_text((other / "workshop.yaml").read_text()
                                             .replace("victim: avery.kim", "victim: jordan.reyes")
                                             .replace("fallback: jordan.reyes", "fallback: casey.wong"))
        out_io = io.StringIO()
        rc = ls.main(["check", str(other / "workshop.yaml")], deps=world.deps(tmp / "state", out_io))
        check("globex with its own victim is not refused for it",
              "is still in use by workshop" not in out_io.getvalue(), out_io.getvalue())
        rc, out = run_cli(world, tmp, "down")
        (other / "workshop.yaml").write_text((other / "workshop.yaml").read_text()
                                             .replace("victim: jordan.reyes", "victim: avery.kim"))
        out_io = io.StringIO()
        ls.main(["check", str(other / "workshop.yaml")], deps=world.deps(tmp / "state", out_io))
        check("once acme has run down, its victim is free again",
              "is still in use by workshop" not in out_io.getvalue(), out_io.getvalue())


def test_victim_clash_after_down() -> None:
    print("== a workshop that has run down no longer holds its victim, a destroyed box included ==")
    from types import SimpleNamespace
    now = 1_800_000_000.0
    iso = lambda t: __import__("datetime").datetime.fromtimestamp(t, __import__("datetime").timezone.utc) \
        .replace(tzinfo=None).isoformat(timespec="seconds") + "Z"
    ws = SimpleNamespace(name="globex", victim="avery.kim")

    def world(boxes, batches, saved_victim="avery.kim", saved=None, handout=("01",), cards=None):
        """acme's state: its box records, card 01's participant record (and
        those of ``cards``, instance: batches), its workshop.json (``saved``,
        else just ``saved_victim``) and a handout with a card for each
        instance in ``handout`` (None: no handout)."""
        tmp = Path(tempfile.mkdtemp())
        other = tmp / "workshops" / "acme"
        (other / "boxes").mkdir(parents=True)
        (other / "participants").mkdir()
        (other / "workshop.json").write_text(json.dumps({"victim": saved_victim} if saved is None else saved))
        for nn, rec in boxes.items():
            (other / "boxes" / f"{nn}.json").write_text(rec if isinstance(rec, str) else json.dumps(rec))
        (other / "participants" / "01.json").write_text(batches if isinstance(batches, str)
                                                         else json.dumps({"bypass_batches": batches}))
        for nn, card in (cards or {}).items():
            (other / "participants" / f"{nn}.json").write_text(json.dumps({"bypass_batches": card}))
        if handout is not None:
            (other / "handout.csv").write_text("username,instance\n"
                                               + "".join(f"l5-acme-{nn},{nn}\n" for nn in handout))
        return tmp

    gone = {"tunnel": {"id": "t1", "deleted": True}, "dns": {"id": "d1", "deleted": True}}
    serving = lambda *users: {"baseline": {"x": 1}, "reverted": False, "serves": list(users)}
    live = dict(gone, tunnel={"id": "t1", "deleted": False}, env=serving("avery.kim", "marcus.bell", "l5-acme-01"))
    destroyed = dict(gone, env=serving("avery.kim"), revert_pending={"since": iso(now - 86400)})
    batch = lambda **kw: dict({"id": "b1", "valid_until": iso(now + 7200), "personas": ["avery.kim", "nina.osei"],
                               "codes": [{"persona": "avery.kim", "user_id": "U1", "ids": []},
                                         {"persona": "nina.osei", "user_id": "U2", "ids": []}],
                               "unknown": []}, **kw)

    root = world({"01": destroyed, "02": gone}, [batch(revoked_at=iso(now - 60))])
    check("down ran, box 01 was destroyed by Show (revert pending) and every code was deleted: not refused",
          ls.victim_clashes(root, ws, now) == [], str(ls.victim_clashes(root, ws, now)))
    check("...a year later too", ls.victim_clashes(root, ws, now + 365 * 86400) == [])

    root = world({"01": live}, [])
    out = ls.victim_clashes(root, ws, now)
    check("a tunnel down could not delete, on a box that admits the victim: refused, naming the instance, and down "
          "clears it", len(out) == 1 and "instance(s) 01" in out[0] and "still admit avery.kim" in out[0]
          and "run `lab5-setup down` with acme's workshop file first" in out[0] and "wait until" not in out[0], str(out))
    root = world({"01": dict(live, env=serving("jordan.reyes", "marcus.bell"))}, [])
    check("...but not when that box admits another victim (its record, not the workshop file, says so)",
          ls.victim_clashes(root, ws, now) == [], str(ls.victim_clashes(root, ws, now)))
    legacy = dict(live, env={"baseline": {"x": 1}, "reverted": False})
    check("a box record from before `serves`: the victim its workshop file names",
          len(ls.victim_clashes(world({"01": legacy}, []), ws, now)) == 1
          and ls.victim_clashes(world({"01": legacy}, [], saved_victim="jordan.reyes"), ws, now) == [])

    failed = batch(revoked_at=iso(now - 60), codes=[{"persona": "avery.kim", "user_id": "U1", "ids": ["DU1"]}])
    root = world({"01": gone}, [failed])
    out = ls.victim_clashes(root, ws, now)
    check("a victim code down failed to delete: refused until it is deleted (revoked_at alone is not the test)",
          len(out) == 1 and "Duo still holds bypass codes for avery.kim" in out[0]
          and f"run `lab5-setup down` with acme's workshop file first, or wait until {lp_minute(now + 7200)}" in out[0],
          str(out))
    check("...and not once the batch's time has passed", ls.victim_clashes(root, ws, now + 7300) == [])
    root = world({"01": gone}, [failed], saved_victim="jordan.reyes")
    check("...whatever victim the workshop file names now (a swap leaves the old victim's codes in Duo)",
          len(ls.victim_clashes(root, ws, now)) == 1)
    swapped = dict(live, env=serving("jordan.reyes", "marcus.bell", "l5-acme-01"))
    root = world({"01": swapped, "02": gone}, [failed], saved_victim="jordan.reyes")
    out = ls.victim_clashes(root, ws, now)
    check("a room still running on its fallback, whose cards keep the old victim's codes: the refusal offers "
          "`handouts --revoke` with its file (no box touched), never `down`, which would end that room",
          len(out) == 1 and "run `lab5-setup handouts --revoke` with acme's workshop file" in out[0]
          and "instance(s) 01" in out[0] and "run `lab5-setup down`" not in out[0]
          and f"or wait until {lp_minute(now + 7200)}" in out[0], str(out))
    check("...one sentence of steps, `first` right after the step and the wait after it, then a sentence of what "
          "the step costs that room: the codes its teams hold now stop working until the new cards are handed out",
          len(out) == 1 and f"run `lab5-setup handouts --revoke` with acme's workshop file first, or wait until "
                            f"{lp_minute(now + 7200)}. Workshop acme is still running (instance(s) 01), and `down` "
                            "would end it: `handouts --revoke` touches no box" in out[0]
          and "end that room first" not in out[0] and "the ones its teams hold now" in out[0]
          and out[0].endswith("persona sign-ins fail until the new cards are printed and handed out"), str(out))
    late = batch(revoked_at=iso(now - 60), codes=[{"persona": "avery.kim", "user_id": "U1", "ids": ["DU1"]}],
                 unknown=[{"persona": "avery.kim", "user_id": "U1", "until": iso(now + 900)}])
    out = ls.victim_clashes(world({"01": swapped, "02": gone}, [late], saved_victim="jordan.reyes"), ws, now)
    check("...and with a lost create as well: the step first, then its wait, or the long wait alone; the cost after",
          len(out) == 1 and f"run `lab5-setup handouts --revoke` with acme's workshop file first, then wait until "
                            f"{lp_minute(now + 900)}, or wait until {lp_minute(now + 7200)}. Workshop acme is still "
                            "running" in out[0] and "end that room first" not in out[0], str(out))
    root = world({"01": gone}, [failed], saved_victim="jordan.reyes")
    check("...once that room has run down, a re-run of down retries the delete",
          "run `lab5-setup down` with acme's workshop file first" in ls.victim_clashes(root, ws, now)[0])

    # A room `down` has started on is not running, even where a delete failed:
    # down again (a re-run retries it), never handouts --revoke, which would
    # put fresh codes on the cards of a room that has ended.
    started = dict(swapped, env=dict(swapped["env"], reverted=True, serves=[]))
    for name, boxes, saved_victim in (
            ("down reverted the box, then its Cloudflare and Duo deletes failed (one network drop); its file still "
             "names avery.kim", {"01": started, "02": gone}, "avery.kim"),
            ("...the same on a room that had swapped to its fallback", {"01": started, "02": gone}, "jordan.reyes"),
            ("down deleted the DNS record, then its tunnel delete failed", {"01": dict(started, dns=gone["dns"])},
             "jordan.reyes"),
            ("down could not reach the box (its revert pending) and its deletes failed",
             {"01": dict(swapped, revert_pending={"since": iso(now - 60)})}, "jordan.reyes")):
        out = ls.victim_clashes(world(boxes, [failed], saved_victim=saved_victim), ws, now)
        check(f"{name}: not running, so down again (it retries every delete), never handouts --revoke",
              len(out) == 1 and f"run `lab5-setup down` with acme's workshop file first, or wait until "
                                f"{lp_minute(now + 7200)}" in out[0]
              and "handouts --revoke" not in out[0] and "still running" not in out[0], str(out))

    # A room still running is offered handouts --revoke only where it clears
    # the codes; elsewhere down, and the refusal says why.
    unreadable = world({"01": swapped}, [failed], saved_victim="jordan.reyes", handout=None)
    (unreadable / "workshops" / "acme" / "handout.csv").write_text("instance\n01\n")
    for name, root, why in (
            ("its workshop file names avery.kim again (a swap back that check previewed)",
             world({"01": swapped}, [failed], saved_victim="avery.kim"),
             "its workshop file names avery.kim (as of its last check, up, status, down or handouts), so its "
             "fresh cards would carry codes for avery.kim again"),
            ("its workshop.json names no victim", world({"01": swapped}, [failed], saved={}),
             "nothing on this Mac says which victim its workshop file names"),
            ("its file turns bypass codes off",
             world({"01": swapped}, [failed], saved={"victim": "jordan.reyes", "bypass_codes_enabled": False}),
             "turns participant accounts or bypass codes off"),
            ("its file turns participant accounts off",
             world({"01": swapped}, [failed], saved={"victim": "jordan.reyes", "participants_enabled": False}),
             "turns participant accounts or bypass codes off"),
            ("its handout is gone (deleted after printing)",
             world({"01": swapped}, [failed], saved_victim="jordan.reyes", handout=None), "its handout is gone"),
            ("its handout has no card for the instance whose card holds the codes",
             world({"01": swapped}, [failed], saved_victim="jordan.reyes", handout=("02",)),
             "its handout has no card for instance(s) 01"),
            ("its handout cannot be read", unreadable, "cannot be read")):
        out = ls.victim_clashes(root, ws, now)
        check(f"a room still running, but {name}: down (which ends it), and the refusal says why handouts --revoke "
              "would not clear the codes",
              len(out) == 1 and f"run `lab5-setup down` with acme's workshop file first, or wait until "
                                f"{lp_minute(now + 7200)}. Workshop acme is still running (instance(s) 01), so "
                                "`down` ends it, but `handouts --revoke` (which touches no box) would not clear these "
                                "codes: " in out[0]
              and why in out[0] and "run `lab5-setup handouts --revoke`" not in out[0], str(out))
    out = ls.victim_clashes(world({"01": swapped}, [failed], saved={"victim": "jordan.reyes",
                                                                       "participants_enabled": True,
                                                                       "bypass_codes_enabled": True}), ws, now)
    check("...and where it clears them (another victim, accounts and codes on, a card for the instance): "
          "handouts --revoke", len(out) == 1 and "run `lab5-setup handouts --revoke` with acme's workshop file first"
          in out[0], str(out))

    # `down` and `handouts` reach only the instances acme's file lists. A box
    # or card that holds the victim under an instance the file no longer lists
    # (dropped from it, say, once Show destroyed the box) is cleared by neither
    # until it is back in the file, so the steps put it back first; and only a
    # box the file lists counts as running the room.
    on = {"victim": "jordan.reyes", "participants_enabled": True, "bypass_codes_enabled": True}
    lists = lambda *nn: dict(on, instances=list(nn))
    ended = dict(gone, env=dict(swapped["env"], reverted=True, serves=[]))
    wait = lp_minute(now + 7200)
    dropped_note = ("Workshop acme's file no longer lists instance(s) 02 (as of its last check, up, status, down "
                    "or handouts), and `down` and `handouts` reach only the instances it lists")
    for name, root in (
            ("both cards hold the old victim's codes",
             world({"01": swapped, "02": swapped}, [failed], saved=lists("01"), handout=("01", "02"),
                   cards={"02": [failed]})),
            ("only the dropped instance's card holds them",
             world({"01": swapped, "02": swapped}, [], saved=lists("01"), handout=("01", "02"),
                   cards={"02": [failed]}))):
        out = ls.victim_clashes(root, ws, now)
        check(f"a room still running on instance 01 whose file dropped instance 02, {name}: put 02 back in the file, "
              "then handouts --revoke (it reaches only the cards the file lists), and the refusal says why; only "
              "instance 01 counts as running the room",
              len(out) == 1 and f"put instance(s) 02 back in acme's workshop file and run `lab5-setup handouts "
                                f"--revoke` with acme's workshop file first, or wait until {wait}. {dropped_note}. "
                                "Workshop acme is still running (instance(s) 01), and `down` would end it" in out[0]
              and "run `lab5-setup down`" not in out[0], str(out))
    root = world({"01": ended, "02": swapped}, [], saved=lists("01"), handout=("01", "02"), cards={"02": [failed]})
    out = ls.victim_clashes(root, ws, now)
    check("acme ran down with that file, so no box it lists runs any more, while the dropped instance's card holds "
          "the codes: put it back, then down (which reaches it then), never handouts --revoke, which would put "
          "fresh codes on the cards of the boxes down ended",
          len(out) == 1 and f"put instance(s) 02 back in acme's workshop file and run `lab5-setup down` with acme's "
                            f"workshop file first, or wait until {wait}. {dropped_note}" in out[0]
          and out[0].endswith(dropped_note) and "handouts --revoke" not in out[0] and "still running" not in out[0],
          str(out))
    root = world({"01": swapped, "02": live}, [], saved=lists("01"))
    out = ls.victim_clashes(root, ws, now)
    check("a box the file dropped that still admits the victim: put it back, then down (down with the file as it "
          "is never reaches it)",
          len(out) == 1 and "still admit avery.kim" in out[0] and "instance(s) 02 is not deleted" in out[0]
          and "put instance(s) 02 back in acme's workshop file and run `lab5-setup down` with acme's workshop file "
              "first" in out[0] and dropped_note in out[0], str(out))
    root = world({"01": swapped, "02": "[1, 2]"}, [], saved=lists("01"))
    out = ls.victim_clashes(root, ws, now)
    check("a box record that cannot be read, of an instance the file dropped: restore it, put the instance back, "
          "then down",
          len(out) == 1 and "restore the box record(s) of instance(s) 02 under " in out[0]
          and " and put instance(s) 02 back in acme's workshop file and run `lab5-setup down` with acme's workshop "
              "file first" in out[0], str(out))
    for name, saved in (("a file that lists both instances", lists("01", "02")),
                        ("a workshop.json from before it kept the instances", on),
                        ("instances that are not a list of instance numbers", dict(on, instances="01")),
                        ("instances that hold a number", dict(on, instances=[1, 2]))):
        root = world({"01": swapped, "02": swapped}, [failed], saved=saved, handout=("01", "02"),
                     cards={"02": [failed]})
        out = ls.victim_clashes(root, ws, now)
        check(f"{name}: nothing to put back, and both boxes run the room",
              len(out) == 1 and f"run `lab5-setup handouts --revoke` with acme's workshop file first, or wait until "
                                f"{wait}. Workshop acme is still running (instance(s) 01, 02)" in out[0]
              and "put instance" not in out[0] and "no longer lists" not in out[0], str(out))

    other_persona = batch(codes=[{"persona": "nina.osei", "user_id": "U2", "ids": ["DU2"]}])
    root = world({"01": gone}, [other_persona])
    check("live codes for another persona only: not refused", ls.victim_clashes(root, ws, now) == [])

    lost = batch(revoked_at=iso(now - 60),
                 unknown=[{"persona": "avery.kim", "user_id": "U1", "until": iso(now + 7500)}])
    root = world({"01": gone}, [lost])
    out = ls.victim_clashes(root, ws, now)
    check("codes whose ids were never learned: refused with their own expiry, and down is not offered as the fix",
          len(out) == 1 and "nothing can delete them" in out[0] and "wait until" in out[0]
          and "run `lab5-setup down`" not in out[0], str(out))
    check("...free once they have expired (a lost create's expiry may run past the batch's)",
          ls.victim_clashes(root, ws, now + 7400) != [] and ls.victim_clashes(root, ws, now + 7600) == [])

    no_ids = {"id": "b0", "valid_until": iso(now + 3600), "personas": ["avery.kim"]}
    root = world({"01": gone}, [no_ids])
    out = ls.victim_clashes(root, ws, now)
    check("a batch recorded without code ids counts until its time, and down (which cannot delete it) is not "
          "offered", len(out) == 1 and "never learned" in out[0] and f"wait until {lp_minute(now + 3600)}" in out[0]
          and "run `lab5-setup down`" not in out[0], str(out))

    # Fixes that clear the refusal together, never alternatives that clear only part of it.
    late_lost = batch(unknown=[{"persona": "avery.kim", "user_id": "U1", "until": iso(now + 900)}])
    out = ls.victim_clashes(world({"01": live}, [late_lost]), ws, now)
    check("a box still up and a lost create: down first, THEN the wait (neither alone clears it)",
          len(out) == 1 and f"run `lab5-setup down` with acme's workshop file first, then wait until "
                            f"{lp_minute(now + 900)}" in out[0] and ", or wait" not in out[0], str(out))
    long_ids = batch(valid_until=iso(now + 40000), codes=[{"persona": "avery.kim", "user_id": "U1", "ids": ["DU1"]}],
                     unknown=[{"persona": "avery.kim", "user_id": "U1", "until": iso(now + 900)}])
    out = ls.victim_clashes(world({"01": gone}, [long_ids]), ws, now)
    check("recorded ids valid past a lost create's expiry: down then the short wait, or the long wait alone",
          len(out) == 1 and f"first, then wait until {lp_minute(now + 900)}, or wait until "
                            f"{lp_minute(now + 40000)}" in out[0], str(out))
    short_ids = batch(valid_until=iso(now + 600), codes=[{"persona": "avery.kim", "user_id": "U1", "ids": ["DU1"]}],
                      unknown=[{"persona": "avery.kim", "user_id": "U1", "until": iso(now + 900)}])
    out = ls.victim_clashes(world({"01": gone}, [short_ids]), ws, now)
    check("...and when the lost create outlasts them, the wait alone",
          len(out) == 1 and out[0].endswith(f"or wait until {lp_minute(now + 900)}")
          and "run `lab5-setup down`" not in out[0], str(out))

    # What cannot be read is never read as holding nothing.
    for name, boxes, batches in (
            ("a box record cut short", {"01": json.dumps(live)[:40]}, []),
            ("a box record that is a list", {"01": "[1, 2]"}, []),
            ("a box whose tunnel is a string", {"01": dict(live, tunnel="t1")}, []),
            ("a box whose dns is a list", {"01": dict(gone, dns=["d1"])}, []),
            ("a box whose serves is a string", {"01": dict(live, env=dict(live["env"], serves="avery.kim"))}, []),
            ("a box record from before `serves` with its workshop file cut short", {"01": legacy}, None)):
        root = world(boxes, batches if batches is not None else [])
        if batches is None:
            (root / "workshops" / "acme" / "workshop.json").write_text('{"victim": "ave')
        try:
            out, raised = ls.victim_clashes(root, ws, now), ""
        except Exception as exc:  # noqa: BLE001
            out, raised = [], type(exc).__name__
        check(f"{name}: refused, never a traceback, and the record is named for restoring",
              not raised and len(out) == 1 and "instance(s) 01 cannot be read" in out[0]
              and "restore the box record(s) of instance(s) 01 under" in out[0], raised or str(out))
    for name, batches in (("a participant record cut short", json.dumps({"bypass_batches": [failed]})[:50]),
                          ("unknown that is a number", [batch(unknown=1)]),
                          ("unknown that is true", [batch(unknown=True)]),
                          ("untracked that is a number", [batch(untracked=2)]),
                          ("personas that is a number", [batch(personas=3)]),
                          ("ids that is a number", [batch(codes=[{"persona": "avery.kim", "ids": 5}])]),
                          ("bypass_batches that is an object", json.dumps({"bypass_batches": {"b1": failed}}))):
        root = world({"01": gone}, batches)
        record = root / "workshops" / "acme" / "participants" / "01.json"
        os.utime(record, (now - 60, now - 60))           # written a minute ago
        try:
            out, raised = ls.victim_clashes(root, ws, now), ""
        except Exception as exc:  # noqa: BLE001
            out, raised = [], type(exc).__name__
        bound = lb_unreadable_until(record)
        check(f"{name}: refused, never a traceback, until any code it can hold has expired",
              not raised and len(out) == 1 and "participant record of its instance(s) 01 cannot be read" in out[0]
              and f"expire by {lp_minute(bound)}" in out[0] and f"or wait until {lp_minute(bound)}" in out[0]
              and ls.victim_clashes(root, ws, bound + 60) == [], raised or str(out))
    root = world({"01": gone}, [failed])
    record = root / "workshops" / "acme" / "participants" / "01.json"
    os.utime(record, (now - 60, now - 60))
    record.chmod(0)
    try:
        if os.access(record, os.R_OK):
            print("  SKIP  mode 000 does not stop this user reading (root?)")
        else:
            out = ls.victim_clashes(root, ws, now)
            check("a participant record this user cannot read (mode 000): refused, as down's own report treats it",
                  len(out) == 1 and "cannot be read" in out[0], str(out))
    finally:
        record.chmod(0o600)


def lp_minute(ts: float) -> str:
    import lab5_participants
    return lab5_participants.minute(ts)


def lb_unreadable_until(path: Path) -> float:
    import lab5_bypass
    return lab5_bypass.unreadable_until(path)


def test_workshop_file_recorded() -> None:
    print("== workshop.json keeps what the workshop file says at each check, up, status, down and handouts ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        saved = tmp / "state" / "workshops" / "acme" / "workshop.json"
        read = lambda: json.loads(saved.read_text())  # noqa: E731
        rc, out = run_cli(world, tmp, "check")
        check("check records the victim, the settings and the instances the file lists, next to the zone",
              rc == 0 and read().get("victim") == "avery.kim" and read().get("instances") == ["01", "02"]
              and read().get("participants_enabled") is False and read().get("zone_id"), str(read()))
        (tmp / "workshop.yaml").write_text(WORKSHOP_YAML.replace("  - instance: 2\n    host: 198.51.100.2\n", ""))
        saved.write_text('{"victim": "ave')                               # cut short
        rc, out = run_cli(world, tmp, "handouts")
        check("handouts records it too, before it refuses (participant accounts are off here), and writes afresh "
              "a workshop.json that cannot be read",
              rc == 2 and "participants.enabled is false" in out and read().get("instances") == ["01"]
              and read().get("victim") == "avery.kim" and read().get("participants_enabled") is False,
              out + saved.read_text())
        saved.write_text("[1, 2]")                                        # JSON, but not an object
        rc, out = run_cli(world, tmp, "check")
        check("check writes afresh a workshop.json that is not an object, never a traceback",
              rc == 0 and read().get("instances") == ["01"] and read().get("zone_id"), out + saved.read_text())


def test_victim_swap_in_progress() -> None:
    print("== a swap to room.fallback that check previewed, or up finished on some boxes only, still holds the old "
          "victim ==")
    import time as _time
    from types import SimpleNamespace
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        state = tmp / "state"
        globex = SimpleNamespace(name="globex", victim="avery.kim")
        initech = SimpleNamespace(name="initech", victim="jordan.reyes")
        clashes = lambda ws: ls.victim_clashes(state, ws, _time.time())  # noqa: E731
        rc, out = run_cli(world, tmp, "up")
        check("acme is up with avery.kim", rc == 0, out)
        (tmp / "workshop.yaml").write_text(WORKSHOP_YAML.replace("victim: avery.kim", "victim: jordan.reyes")
                                           .replace("fallback: jordan.reyes", "fallback: casey.wong"))
        rc, out = run_cli(world, tmp, "check")
        saved = json.loads((state / "workshops" / "acme" / "workshop.json").read_text())
        held = clashes(globex)
        check("check of the swap (it changes no box): acme's workshop file says jordan.reyes, but its boxes still "
              "admit avery.kim, so globex is refused it", rc == 0 and saved.get("victim") == "jordan.reyes"
              and len(held) == 1 and "instance(s) 01, 02" in held[0], out + str(held))
        check("...and initech may take jordan.reyes, which no acme box admits yet", clashes(initech) == [],
              str(clashes(initech)))
        out_io = io.StringIO()
        other = tmp / "globex"
        other.mkdir()
        (other / "workshop.yaml").write_text(WORKSHOP_YAML.replace("workshop: acme", "workshop: globex")
                                             .replace("198.51.100.", "203.0.113."))
        rc = ls.main(["check", str(other / "workshop.yaml")], deps=world.deps(state, out_io))
        check("...through the command line too: globex check exits 2 naming acme",
              rc == 2 and "room.victim avery.kim is still in use by workshop acme" in out_io.getvalue(),
              out_io.getvalue())

        box2 = world.boxes.pop("02")
        rc, out = run_cli(world, tmp, "up")
        rec = lambda nn: json.loads((state / "workshops" / "acme" / "boxes" / f"{nn}.json").read_text())  # noqa
        check("up of the swap that reaches box 01 only: box 01 admits jordan.reyes, box 02 still avery.kim",
              rc == 1 and "jordan.reyes" in rec("01")["env"]["serves"] and "avery.kim" not in rec("01")["env"]["serves"]
              and "avery.kim" in rec("02")["env"]["serves"], out)
        g, i = clashes(globex), clashes(initech)
        check("...globex is refused avery.kim for box 02, initech jordan.reyes for box 01",
              len(g) == 1 and "instance(s) 02" in g[0] and len(i) == 1 and "instance(s) 01 " in i[0], f"{g} {i}")

        real_load = box2._load_running_env

        def refuses_the_swap() -> None:
            real_load()
            lines = envfile.split_lines(envfile.decode(box2.files["/home/splunk/DemoBot/.env"][0]))
            box2.app_up = "jordan.reyes" not in (envfile.get(lines, "IDENTITY_ALLOWED_USERS") or "")

        box2._load_running_env = refuses_the_swap
        world.boxes["02"] = box2
        rc, out = run_cli(world, tmp, "up")
        check("up whose restart fails on box 02: rolled back, so box 02 admits avery.kim again (and only it)",
              rc == 1 and "rolled back to the .env this run started from" in out
              and "avery.kim" in rec("02")["env"]["serves"] and "jordan.reyes" not in rec("02")["env"]["serves"],
              out)
        check("...globex is still refused avery.kim", len(clashes(globex)) == 1 and "instance(s) 02" in clashes(globex)[0])
        box2._load_running_env = real_load
        rc, out = run_cli(world, tmp, "up")
        check("up of the swap on every box: avery.kim is free for globex, jordan.reyes is acme's",
              rc == 0 and clashes(globex) == [] and len(clashes(initech)) == 1, out + str(clashes(globex)))
        rc, out = run_cli(world, tmp, "down")
        check("...and down frees jordan.reyes too", rc == 0 and clashes(initech) == [], out + str(clashes(initech)))


class _FakeSSHException(Exception):
    """paramiko.SSHException stands in: not an OSError."""


class _DeadChannel:
    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    def exec_command(self, *a, **k):
        raise self.exc

    def open_sftp(self):
        raise self.exc

    def close(self) -> None:
        raise self.exc


def test_lost_session_is_a_lab5_error() -> None:
    print("== a lost SSH session (SSHException, EOFError) is a Lab5Error, never an error that ends the report ==")
    import types
    saved = sys.modules.get("paramiko")
    sys.modules["paramiko"] = types.SimpleNamespace(SSHException=_FakeSSHException)
    try:
        for exc in (_FakeSSHException("SSH session not active"), _FakeSSHException("Timeout opening channel."),
                    EOFError(), _FakeSSHException("Server connection dropped")):
            box = object.__new__(remote.ParamikoBox)
            box._client, box._sftp = _DeadChannel(exc), None
            for name, call in (("run", lambda: box.run(["systemctl", "restart", "demobot-app"])),
                               ("read_file", lambda: box.read_file("/home/splunk/DemoBot/.env")),
                               ("file_mode", lambda: box.file_mode("/home/splunk/DemoBot/.env"))):
                try:
                    call()
                    got = "returned"
                except Lab5Error:
                    got = "Lab5Error"
                except BaseException as other:  # noqa: BLE001
                    got = type(other).__name__
                check(f"{type(exc).__name__}({exc}) in {name}: a Lab5Error", got == "Lab5Error", got)
            try:
                box.close()
                closed = True
            except BaseException:  # noqa: BLE001
                closed = False
            check(f"{type(exc).__name__}: closing the dead session never raises", closed)
        box = object.__new__(remote.ParamikoBox)
        box._client = types.SimpleNamespace(open_sftp=lambda: types.SimpleNamespace(
            lstat=lambda path: (_ for _ in ()).throw(FileNotFoundError(2, "No such file"))))
        box._sftp = None
        check("file_mode of a missing file is still None", box.file_mode("/nope") is None)
    finally:
        if saved is None:
            sys.modules.pop("paramiko", None)
        else:
            sys.modules["paramiko"] = saved

    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up", "--only", "1")
        box = world.boxes["01"]
        real = box._dispatch

        def drop_at_restart(argv, stdin, sudo):
            if argv[:2] == ["systemctl", "restart"] and argv[-1] == "demobot-app":
                raise Lab5Error("`systemctl` on the box failed (SSHException)")
            return real(argv, stdin, sudo)

        box._dispatch = drop_at_restart
        rc, out = run_cli(world, tmp, "down", "--only", "1")
        rec = json.loads((tmp / "state/workshops/acme/boxes/01.json").read_text())
        check("down: a session lost at the restart leaves the revert pending and still deletes the DNS record and "
              "tunnel", rc == 1 and rec.get("revert_pending") and rec["dns"].get("deleted")
              and rec["tunnel"].get("deleted") and not world.cf.records, out)
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("...and status shows the pending revert", "an earlier down could not revert this box" in out, out)


def _set_box_env(box: "FakeBox", **keys: Optional[str]) -> None:
    """Edit the box's .env as if by hand (None removes the key)."""
    path = "/home/splunk/DemoBot/.env"
    text, mode = envfile.decode(box.files[path][0]), box.files[path][1]
    box.files[path] = (envfile.encode(envfile.plan_up(text, dict(keys)).new_text), mode)


def _box_env(box: "FakeBox") -> List[str]:
    return envfile.split_lines(envfile.decode(box.files["/home/splunk/DemoBot/.env"][0]))


def test_cii_token() -> None:
    print("== spike S16: the Mac mints one CII token per run and pushes it; boxes never mint ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rc, out = run_cli(world, tmp, "up")
        check("up on two boxes mints one token, however many boxes need it", rc == 0 and world.cii_mints == 1, out)
        check("...and says so, with its expiry", "CII: minted one access token for this run" in out
              and "2100-01-01 00:00 UTC" in out, out)
        check("...never printing it", CII_TOKEN not in out)
        check("...and keeps it as the Mac's cached token, with its expiry, in the Keychain (never on the box only)",
              world.security.written.get("pseudoco-lab5-cii-access-token") == f"4102444800={CII_TOKEN}")
        rc, out = run_cli(world, tmp, "up")
        check("a re-run keeps each box's token (more than 20 h left): no mint, no restart",
              rc == 0 and world.cii_mints == 1 and all(b.restarts == 1 for b in world.boxes.values())
              and "kept the box's token" in out, out)
        rc, out = run_cli(world, tmp, "status")
        check("status: the token row says how long it lasts", "CII token" in out and "h left, until 2100-01-01" in out,
              out)

        # Box 02's token runs out within the day; box 01's has years left.
        soon = cii_jwt(time.time() + 2 * 3600)
        _set_box_env(world.boxes["02"], CII_ACCESS_TOKEN=soon)
        rc, out = run_cli(world, tmp, "status")
        check("status: a token with less than a lab day left is WARN, with what to run",
              re.search(r"WARN\s+CII token\s+\d\.\d h left.*less than a lab day; run cii-token", out) is not None, out)
        check("...never printing the box's token", soon not in out)
        rc, out = run_cli(world, tmp, "cii-token")
        b1, b2 = world.boxes["01"], world.boxes["02"]
        check("cii-token: no mint: the Mac's cached token (years left) goes to the box that needed one",
              rc == 0 and world.cii_mints == 1, out)
        check("...box 02 gets the new token and restarts; box 01 keeps its token and does not restart",
              envfile.get(_box_env(b2), "CII_ACCESS_TOKEN") == CII_TOKEN and b2.restarts == 2
              and envfile.get(_box_env(b1), "CII_ACCESS_TOKEN") == CII_TOKEN and b1.restarts == 1, out)
        check("...touching no other .env line", envfile.get(_box_env(b2), "DUO_ENABLED") == "true"
              and envfile.get(_box_env(b2), "HEC_HOST") == "l5-acme-02.pseudocoassistant.com")

        # An expired token: the box's gate cannot ask CII.
        _set_box_env(b2, CII_ACCESS_TOKEN=cii_jwt(time.time() - 60))
        rc, out = run_cli(world, tmp, "status", "--only", "2")
        check("status: an expired token is FAIL", re.search(r"FAIL\s+CII token\s+expired", out) is not None, out)

        # An older up left box 01 the API client: status warns, cii-token removes it.
        _set_box_env(b1, CII_ACCESS_TOKEN=None, CII_CLIENT_ID=SECRETS["pseudoco-lab5-cii-client-id"],
                     CII_CLIENT_SECRET=SECRETS["pseudoco-lab5-cii-client-secret"],
                     CII_TOKEN_URL=SECRETS["pseudoco-lab5-cii-token-url"])
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("status: a box that mints its own tokens is WARN (the room shares 6 an hour)",
              re.search(r"WARN\s+CII token\s+the box mints its own CII tokens", out) is not None, out)
        rc, out = run_cli(world, tmp, "cii-token", "--only", "1")
        lines = _box_env(b1)
        check("cii-token: the API client leaves the box and the pushed token takes its place",
              rc == 0 and envfile.get(lines, "CII_ACCESS_TOKEN") == CII_TOKEN
              and not any(envfile.get(lines, k) for k in ls.CII_CLIENT_KEYS)
              and SECRETS["pseudoco-lab5-cii-client-secret"] not in envfile.decode(b1.files["/home/splunk/DemoBot/.env"][0]),
              out)

        # CII refuses the mint: both boxes need a token, each is FAIL, nothing on them changes,
        # and the run asked CII once (a refusal is not retried box after box).
        _set_box_env(b1, CII_ACCESS_TOKEN=cii_jwt(time.time() + 3600))
        _set_box_env(b2, CII_ACCESS_TOKEN=cii_jwt(time.time() + 3600))
        before = {nn: b.files["/home/splunk/DemoBot/.env"][0] for nn, b in world.boxes.items()}
        # The Mac's cached token runs out too, so the run has to mint, and CII refuses.
        world.security.written["pseudoco-lab5-cii-access-token"] = f"{int(time.time()) + 3600}={cii_jwt(time.time() + 3600)}"
        world.cii_answer = (429, b'{"error":"too_many_requests"}')
        mints = world.cii_mints
        rc, out = run_cli(world, tmp, "cii-token")
        check("CII's 429 on the mint: cii-token FAILs each box that needed a token, saying the hour's tokens are "
              "used up", rc == 1 and out.count("tokens for the hour are used up") == 2, out)
        check("...asking CII once in all, not once per box", world.cii_mints == mints + 1, str(world.cii_mints - mints))
        check("...and leaving both .env files as they were",
              all(b.files["/home/splunk/DemoBot/.env"][0] == before[nn] for nn, b in world.boxes.items()))
        world.cii_answer = None
        _set_box_env(b1, CII_ACCESS_TOKEN=CII_TOKEN)

        # A cached token with less than a lab day left is replaced: the run mints a fresh one and keeps it.
        _set_box_env(b2, CII_ACCESS_TOKEN=cii_jwt(time.time() + 3600))
        mints = world.cii_mints
        rc, out = run_cli(world, tmp, "cii-token", "--only", "2")
        check("cii-token with the Mac's cached token near its end: one fresh mint, pushed and kept as the new cache",
              rc == 0 and world.cii_mints == mints + 1
              and envfile.get(_box_env(b2), "CII_ACCESS_TOKEN") == CII_TOKEN
              and world.security.written.get("pseudoco-lab5-cii-access-token") == f"4102444800={CII_TOKEN}", out)

        # An older up left box 01 the API client next to its token: re-running up takes the client off.
        _set_box_env(b1, CII_CLIENT_ID=SECRETS["pseudoco-lab5-cii-client-id"],
                     CII_CLIENT_SECRET=SECRETS["pseudoco-lab5-cii-client-secret"],
                     CII_TOKEN_URL=SECRETS["pseudoco-lab5-cii-token-url"])
        rc, out = run_cli(world, tmp, "check", "--only", "1")
        check("check: an older up's CII API client on the box is a planned change",
              rc == 0 and "CII_CLIENT_SECRET" in out and SECRETS["pseudoco-lab5-cii-client-secret"] not in out, out)
        rc, out = run_cli(world, tmp, "up", "--only", "1")
        lines = _box_env(b1)
        check("a re-run of up takes the API client off the box and keeps its token",
              rc == 0 and not any(envfile.get(lines, k) for k in ls.CII_CLIENT_KEYS)
              and envfile.get(lines, "CII_ACCESS_TOKEN") == CII_TOKEN
              and SECRETS["pseudoco-lab5-cii-client-secret"] not in envfile.decode(b1.files["/home/splunk/DemoBot/.env"][0]),
              out)

    print("== cii-token refuses a box up never set up ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rc, out = run_cli(world, tmp, "cii-token")
        check("cii-token before up: every box FAIL (run up), nothing minted, nothing written",
              rc == 1 and out.count("no Lab 5 keys from up: run up") == 2 and world.cii_mints == 0
              and all(not b.mutations for b in world.boxes.values()), out)


def _with_lab_end(value: str, yaml_text: str = WORKSHOP_YAML) -> str:
    return yaml_text.replace("  fallback: jordan.reyes\n", f"  fallback: jordan.reyes\n  lab_end: {value}\n", 1)


def _iso(when: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


def _row(out: str, name: str) -> str:
    return next((l for l in out.splitlines() if l.split()[1:2] == [name]), "")


def test_lab_end() -> None:
    print("== room.lab_end: an ISO-8601 UTC time; the CII token must outlast the lab's end plus 1 hour ==")
    import yaml
    end = 1795561200.0                                       # 2026-11-24 23:00 UTC
    for text, why in (("2026-11-24T23:00:00Z", "unquoted (YAML reads a timestamp)"),
                      ("'2026-11-24T23:00:00Z'", "quoted"), ("2026-11-24T23:00:00+00:00", "+00:00"),
                      ("'2026-11-24T23:00Z'", "no seconds")):
        ws = ls.workshop_from_dict(yaml.safe_load(_with_lab_end(text)))
        check(f"lab_end accepted: {why}", ws.lab_end == end, repr(ws.lab_end))
    check("lab_end absent: None, today's token rule", ls.workshop_from_dict(yaml.safe_load(WORKSHOP_YAML)).lab_end is None)
    check("lab_end empty: None", ls.workshop_from_dict(yaml.safe_load(_with_lab_end("''"))).lab_end is None)
    for text, why, needle in (("2026-11-24T23:00:00", "no Z (anyone's local time)", "add Z: the time is UTC"),
                              ("2026-11-24", "a date with no time", "needs the time of day"),
                              ("2026-11-24T23:00:00+02:00", "another offset", "must be in UTC (Z or +00:00)"),
                              ("'2026-11-24T23:00:00-08:00'", "another offset, quoted", "an ISO-8601 UTC time"),
                              ("'2026-13-24T23:00:00Z'", "month 13", "an ISO-8601 UTC time"),
                              ("'tomorrow evening'", "words", "an ISO-8601 UTC time"),
                              ("1795561200", "epoch seconds", "an ISO-8601 UTC time")):
        try:
            ls.workshop_from_dict(yaml.safe_load(_with_lab_end(text)))
            msg = ""
        except Lab5Error as exc:
            msg = str(exc)
        check(f"lab_end refused: {why}, with a clear error",
              "`room.lab_end`" in msg and needle in msg and "2026-11-24T23:00:00Z" in msg, msg or "accepted")

    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rc, out = run_cli(world, tmp, "up")
        check("up exits 0", rc == 0, out)
        now = time.time()
        lab_end = now + 3 * 3600
        (tmp / "workshop.yaml").write_text(_with_lab_end(_iso(lab_end)))
        short = cii_jwt(lab_end + 1800)                       # runs out 30 min after the lab: inside the margin
        lasts = cii_jwt(lab_end + 2 * 3600)                   # 5 h left: under 8 h, but past the lab plus 1 h
        _set_box_env(world.boxes["01"], CII_ACCESS_TOKEN=short)
        _set_box_env(world.boxes["02"], CII_ACCESS_TOKEN=lasts)
        rc, out = run_cli(world, tmp, "status")
        row1 = next((l for l in out.split("== box 02")[0].splitlines() if "CII token" in l), "")
        row2 = next((l for l in out.split("== box 02")[1].splitlines() if "CII token" in l), "") if "== box 02" in out else ""
        check("lab_end: a token that runs out before the lab ends plus 1 hour is FAIL, with the fix",
              row1.split()[:1] == ["FAIL"] and "expires before the lab ends plus 1 hour" in row1
              and f"room.lab_end {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(lab_end))}" in row1
              and "run cii-token on the morning of the lab" in row1 and rc == 1, row1 or out)
        check("lab_end: a token that outlasts it is OK, even with less than 8 h left (no WARN)",
              row2.split()[:1] == ["OK"] and "lasts past the lab's end plus 1 hour" in row2, row2 or out)
        check("...never printing either token", short not in out and lasts not in out)
        (tmp / "workshop.yaml").write_text(WORKSHOP_YAML)
        rc, out = run_cli(world, tmp, "status", "--only", "2")
        check("no lab_end: the same 5 h token is WARN, as before", re.search(
            r"WARN\s+CII token\s+\d\.\d h left.*less than a lab day; run cii-token", out) is not None, out)
        (tmp / "workshop.yaml").write_text(_with_lab_end(_iso(now - 3600)))
        _set_box_env(world.boxes["01"], CII_ACCESS_TOKEN=cii_jwt(now - 60))
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("lab_end: an expired token is still FAIL as expired", re.search(r"FAIL\s+CII token\s+expired", out)
              is not None, out)


def test_status_controls_check() -> None:
    print("== status: does each box's own Identity Risk Gate allow every control (the S1 control criterion)? ==")
    ok = {"sources": {"duo": "ok", "cii": "ok"}, "errors": {}, "available": True, "verdict": "allow", "reasons": [],
          "duo_status": "active", "trust_level": "TRUSTED", "failing_checks": []}
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up")
        box = world.boxes["01"]
        cases = (
            ("a control failing MFA Flood (its CII exclusion missing): FAIL, naming it and the S1 fallback",
             {"marcus.bell": dict(ok, verdict="block", reasons=["mfa_flood"], trust_level="QUESTIONABLE",
                                  failing_checks=["MFA Flood"])},
             "FAIL", ["would block 1 control(s): marcus.bell (mfa_flood)", "S1 negative-control scenario",
                      "the plan's fallback control is elena.sousa"], ["grace.lin ("]),
            ("the fallback itself UNTRUSTED: FAIL, and the row says the fallback is refused too",
             {"elena.sousa": dict(ok, verdict="block", reasons=["trust_untrusted"], trust_level="UNTRUSTED")},
             "FAIL", ["elena.sousa (trust_untrusted)", "the plan's fallback, elena.sousa, is refused too"], []),
            ("UNTRUSTED with an allow verdict (a gate that left it out): still FAIL",
             {"grace.lin": dict(ok, trust_level="UNTRUSTED")},
             "FAIL", ["grace.lin (trust_untrusted)"], []),
            ("failing Impossible Travel with an allow verdict: still FAIL",
             {"grace.lin": dict(ok, trust_level="NEUTRAL", failing_checks=["Impossible Travel"])},
             "FAIL", ["grace.lin (impossible_travel)"], []),
            ("two controls refused, each with its reasons",
             {"marcus.bell": dict(ok, verdict="block", reasons=["mfa_flood", "impossible_travel"]),
              "grace.lin": dict(ok, verdict="block", reasons=["duo_disabled"])},
             "FAIL", ["would block 2 control(s): marcus.bell (mfa_flood, impossible_travel), grace.lin (duo_disabled)"],
             []),
            ("a control Duo has no user for: FAIL, provision the cast",
             {"grace.lin": dict(ok, sources={"duo": "not_found", "cii": "unavailable"}, errors={"cii": "no_login"},
                                available=False, verdict="block", reasons=["duo_user_not_found"])},
             "FAIL", ["grace.lin (duo_user_not_found; provision the cast: scripts/identity/provision_personas.py)"],
             []),
            ("a control locked out in Duo: FAIL, for as long as the lockout lasts",
             {"marcus.bell": dict(ok, verdict="block", reasons=["duo_locked_out"], duo_status="locked_out")},
             "FAIL", ["marcus.bell (duo_locked_out; only while Duo's lockout lasts"], []),
            ("CII could not answer for a control (its token expired): WARN, saying what did not answer",
             {"grace.lin": dict(ok, sources={"duo": "ok", "cii": "unavailable"}, errors={"cii": "token_expired"},
                                available=False, trust_level=None)},
             "WARN", ["cannot verify 1 control(s): grace.lin (cii token_expired)", "lets them chat unverified",
                      "the box's CII access token, which has expired: run `cii-token`"], ["pseudoco-lab5-cii-"]),
            ("a stale Status key (Duo 401, CII not asked): WARN, naming the Status keys once",
             {u: dict(ok, sources={"duo": "unavailable", "cii": "unavailable"},
                      errors={"duo": "http_401", "cii": "no_login"}, available=False, trust_level=None)
              for u in ("marcus.bell", "elena.sousa")},
             "WARN", ["cannot verify 2 control(s): marcus.bell (duo http_401, cii no_login), elena.sousa (duo "
                      "http_401, cii no_login)", "pseudoco-lab5-duo-status-ikey"], []),
            ("one refused and one unverified: FAIL with both",
             {"marcus.bell": dict(ok, verdict="block", reasons=["mfa_flood"]),
              "grace.lin": dict(ok, sources={"duo": "ok", "cii": "unavailable"}, errors={"cii": "graphql_error"},
                                available=False)},
             "FAIL", ["marcus.bell (mfa_flood)", "cannot verify grace.lin (cii graphql_error)", "spikes S5/S6"], []),
            ("no CII record yet, and a failing check the gate does not block on: OK",
             {"grace.lin": dict(ok, sources={"duo": "ok", "cii": "not_found"}, trust_level=None),
              "marcus.bell": dict(ok, trust_level="NEUTRAL",
                                  failing_checks=["A Bypass Code Was Used To Successfully Sign In"])},
             "OK", ["allows every control: marcus.bell, elena.sousa, grace.lin (no record in CII yet)"], []),
        )
        for name, answers, status, needles, absent in cases:
            box.user_answers = answers
            rc, out = run_cli(world, tmp, "status", "--only", "1")
            row = _row(out, "controls")
            check(f"{name}: {status}" + (" (the run fails)" if status == "FAIL" else ""),
                  row.split()[:1] == [status] and all(n in row for n in needles)
                  and not any(n in row for n in absent) and (rc == 1) == (status == "FAIL"), row or out)
        box.user_answers = {}
        check("the victim row is untouched by the controls' answers",
              _row(out, "victim").startswith("  OK       victim       the box's Identity Risk Gate blocks avery.kim"),
              _row(out, "victim"))

        real = box._dispatch
        box._dispatch = lambda argv, stdin, sudo: (remote.CmdResult(1, "", "ModuleNotFoundError: No module named "
                                                                           "'backend.services.identity_gate'\n")
                                                   if argv[0].endswith("/venv/bin/python") else real(argv, stdin, sudo))
        runs = len(box.commands)
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        python_runs = [c for c, _, _ in box.commands[runs:] if c[0].endswith("/venv/bin/python")]
        check("a box whose self-check does not run: the controls row FAILs naming it, after one control's run",
              rc == 1 and "FAIL     controls     the control self-check did not run on the box (exit 1: "
                          "ModuleNotFoundError" in out and len(python_runs) == 2, f"{len(python_runs)} runs\n{out}")
        box._dispatch = real

    print("== status: with identity.fail_open false, a control the box cannot verify is refused ==")
    world = FakeWorld()
    closed = WORKSHOP_YAML.replace("participants:\n", "identity:\n  fail_open: false\nparticipants:\n", 1)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "workshop.yaml").write_text(closed)
        rc, out = run_cli(world, tmp, "up", "--only", "1")
        check("up with fail_open false exits 0", rc == 0, out)
        world.boxes["01"].user_answers = {"grace.lin": dict(ok, sources={"duo": "ok", "cii": "unavailable"},
                                                            errors={"cii": "token_rejected"}, available=False)}
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        row = _row(out, "controls")
        check("fail-closed: an unverifiable control is FAIL (its gate refuses it), with what to check",
              rc == 1 and row.split()[:1] == ["FAIL"] and "cannot verify grace.lin (cii token_rejected)" in row
              and "with IDENTITY_FAIL_OPEN off its gate refuses them" in row and "run `cii-token`" in row, row or out)


def test_status_toggles() -> None:
    print("== status: Trigger Demo Incident off and Cisco AI Defense configured on each box ==")
    world = FakeWorld()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run_cli(world, tmp, "up")
        box = world.boxes["01"]
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("both as Lab 5 needs: OK", rc == 0 and _row(out, "toggles").startswith(
            "  OK       toggles      Trigger Demo Incident off; Cisco AI Defense configured"), _row(out, "toggles"))
        for name, incident, ai, needles in (
                ("the demo incident running", True, {"enabled": True, "api_key": True},
                 ["Trigger Demo Incident is running (480 s left): turn it off in the instance's Demo Controls"]),
                ("AI Defense's Enabled switch off", False, {"enabled": False, "api_key": True},
                 ["Cisco AI Defense is not configured on the box (its Enabled switch is off)", "claim 3"]),
                ("no AI Defense inspection key", False, {"enabled": True, "api_key": False},
                 ["Cisco AI Defense is not configured on the box (it has no inspection API key)"]),
                ("both wrong at once", True, {"enabled": False, "api_key": False},
                 ["Trigger Demo Incident is running", "its Enabled switch is off and it has no inspection API key"])):
            box.incident_active, box.ai_defense = incident, ai
            rc, out = run_cli(world, tmp, "status", "--only", "1")
            row = _row(out, "toggles")
            check(f"{name}: FAIL (the run fails), saying what to change", rc == 1 and row.split()[:1] == ["FAIL"]
                  and all(n in row for n in needles), row or out)
        box.incident_active, box.ai_defense = False, {"enabled": True, "api_key": True}

        real_app = box.app
        box.app = lambda method, path, headers, body: ((404, {"detail": "Not Found"}) if path == "/api/incident/status"
                                                       else real_app(method, path, headers, body))
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("an endpoint the box does not answer: FAIL with the path and status",
              rc == 1 and "FAIL     toggles      cannot read the box's Demo Controls state (/api/incident/status: "
                          "HTTP 404)" in out, _row(out, "toggles") or out)
        box.app = lambda method, path, headers, body: ((200, {"integrations": {"splunk_o11y": []}})
                                                       if path == "/api/settings/integrations"
                                                       else real_app(method, path, headers, body))
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("an integrations answer without the Cisco AI Defense card: FAIL, saying so",
              rc == 1 and "cannot read the box's Demo Controls state (/api/settings/integrations has no Cisco AI "
                          "Defense card)" in out, _row(out, "toggles") or out)
        box.app = real_app

        world.prompt = lambda text: "wrong-password-123"
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("no SSH (so no ACCESS_KEY): SKIP, like duo_signin",
              "SKIP     toggles      needs the box's ACCESS_KEY (SSH was not available)" in out, out)
        del world.prompt                                  # back to the suite's prompt
        rec_id = next(k for k, r in world.cf.records.items() if r["name"] == "l5-acme-01.pseudocoassistant.com")
        record = world.cf.records.pop(rec_id)
        rc, out = run_cli(world, tmp, "status", "--only", "1")
        check("a box that does not answer through its public name: SKIP, pointing at the dns and https rows",
              "SKIP     toggles      https://l5-acme-01.pseudocoassistant.com does not answer (see the dns and "
              "https rows)" in out, out)
        world.cf.records[rec_id] = record
        logs = "".join(p.read_text() for p in (tmp / "state").rglob("*.log"))
        leaked = [s for s in all_secrets(world) if s in out + logs]
        check("no secret in the output or the run log (the access key goes only in a header)", not leaked, str(leaked))


def main() -> int:
    for test in (test_envfile, test_check_is_read_only, test_up_status_down, test_refusals, test_cii_token,
                 test_lab_end, test_status_controls_check, test_status_toggles,
                 test_down_without_record, test_preflight_gate_and_unreachable, test_failed_up_resumes,
                 test_wrong_password_and_cli, test_down_failures_are_failures, test_identity_values_and_rollback,
                 test_diff_on_long_env,
                 test_example_yaml, test_patch_ops_users, test_cloudflare_client, test_remote_helpers, test_settings_code_header,
                 test_status_victim_check,
                 test_shared_victim_refused, test_victim_clash_after_down, test_workshop_file_recorded,
                 test_victim_swap_in_progress, test_lost_session_is_a_lab5_error):
        try:
            test()
        except Exception as exc:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(f"{test.__name__} raised {type(exc).__name__}", False, str(exc))
    print("== lazy imports ==")
    check("the suite ran without importing paramiko (the app venv must not need it)", "paramiko" not in sys.modules)
    print(f"\n{len(_failures)} failure(s)" if _failures else "\nALL PASS")
    return 1 if _failures else 0


if __name__ == "__main__":
    sys.exit(main())
