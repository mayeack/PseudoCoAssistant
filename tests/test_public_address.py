#!/usr/bin/env python3
"""Regression: a box's own https address without a tunnel (backend/public_address.py).

Pins:
  - PUBLIC_BASE_URL's {ec2_instance_id} is filled in from the EC2 instance
    metadata (IMDSv2, else v1, proxies bypassed), only with a real instance ID;
    without the placeholder nothing is asked;
  - a box that cannot answer keeps the unfilled value (still "published" for
    SEC-19) and the duo_signin gate says why;
  - SSL_CERTFILE / SSL_KEYFILE become uvicorn's TLS arguments only after they
    load; a missing file or a passphrase key leaves plain http (no prompt) and
    closes the gate with the reason; uvicorn really serves HTTPS with them;
  - the app's calls to itself (demo incident, auto-generated sessions) follow
    the scheme it serves;
  - main.py fills the address before the Duo health check starts, and passes
    the TLS arguments to uvicorn.run.

Offline: the metadata service is a local stub. The TLS checks need the openssl
command line tool and are skipped without it. Run:
    venv/bin/python tests/test_public_address.py    # exit 0 = pass
"""
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("OTEL_ENABLED", "false")

from backend import host_capabilities as hc  # noqa: E402
from backend import public_address as pa  # noqa: E402
from backend.config import Settings  # noqa: E402

_fails = 0
INSTANCE = "i-0f91aeb1e183ab2b9"
TEMPLATE = "https://{ec2_instance_id}.splunk.show:8001"


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


def _duo(**kw) -> Settings:
    base = dict(duo_enabled=True, duo_client_id="DI1", duo_client_secret="sec",
                duo_api_host="api-x.duosecurity.com", public_base_url=TEMPLATE,
                ssl_certfile="", ssl_keyfile="")
    base.update(kw)
    return Settings(**base)


# --------------------------------------------------------------------------- fake IMDS
class _Imds(http.server.BaseHTTPRequestHandler):
    mode = "v2"          # v2: token required; v1: PUT refused, GET open; 404: no ID
    seen = []

    def log_message(self, *a):  # quiet
        pass

    def do_PUT(self):
        _Imds.seen.append(("PUT", self.path, self.headers.get("X-aws-ec2-metadata-token-ttl-seconds")))
        if _Imds.mode == "v2" and self.path == "/latest/api/token":
            body = b"tok-123"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_GET(self):
        _Imds.seen.append(("GET", self.path, self.headers.get("X-aws-ec2-metadata-token")))
        ok_v2 = _Imds.mode == "v2" and self.headers.get("X-aws-ec2-metadata-token") == "tok-123"
        if self.path == "/latest/meta-data/instance-id" and (ok_v2 or _Imds.mode == "v1"):
            body = INSTANCE.encode()
            self.send_response(200)
        elif _Imds.mode == "v2":
            body = b""
            self.send_response(401)
        else:
            body = b""
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_fetch_instance_id() -> None:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Imds)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    saved, saved_proxy = pa.IMDS_BASE, os.environ.get("http_proxy")
    pa.IMDS_BASE = f"http://127.0.0.1:{srv.server_address[1]}/latest"
    # A proxy that does not exist: the metadata call must not go through it.
    os.environ["http_proxy"] = "http://127.0.0.1:9"
    try:
        _Imds.mode, _Imds.seen = "v2", []
        got = pa.fetch_ec2_instance_id(timeout=2)
        check("IMDSv2: a session token, then the instance ID with it (no proxy)",
              got == INSTANCE and _Imds.seen[0][0] == "PUT" and _Imds.seen[0][2] == "60"
              and _Imds.seen[1] == ("GET", "/latest/meta-data/instance-id", "tok-123"), str(_Imds.seen))
        _Imds.mode, _Imds.seen = "v1", []
        check("IMDSv1-only: the token PUT is refused, the plain GET answers",
              pa.fetch_ec2_instance_id(timeout=2) == INSTANCE, str(_Imds.seen))
        _Imds.mode = "404"
        try:
            pa.fetch_ec2_instance_id(timeout=2)
            check("no instance ID: raises", False)
        except pa.PublicAddressError as e:
            check("no instance ID: PublicAddressError with the HTTP status, no URL",
                  str(e) == "EC2 instance metadata answered HTTP 404" and "127.0.0.1" not in str(e), str(e))
    finally:
        srv.shutdown()
        pa.IMDS_BASE = saved
        if saved_proxy is None:
            os.environ.pop("http_proxy", None)
        else:
            os.environ["http_proxy"] = saved_proxy
    pa.IMDS_BASE = f"http://127.0.0.1:{_free_port()}/latest"
    try:
        pa.fetch_ec2_instance_id(timeout=1)
        check("unreachable: raises", False)
    except pa.PublicAddressError as e:
        check("unreachable (not on EC2): PublicAddressError, named by class only",
              str(e).startswith("EC2 instance metadata unreachable (") and "127.0.0.1" not in str(e), str(e))
    finally:
        pa.IMDS_BASE = saved


# --------------------------------------------------------------------------- PUBLIC_BASE_URL
def test_resolve() -> None:
    pa.reset()
    calls = []

    def fetch():
        calls.append(1)
        return INSTANCE

    s = Settings(public_base_url="https://l5-ws-1.pseudocoassistant.com")
    check("no placeholder: unchanged, the metadata service is not asked",
          pa.resolve_public_base_url(s, fetch=fetch) == "https://l5-ws-1.pseudocoassistant.com"
          and calls == [] and pa.address_status()["state"] == "")
    s = Settings(public_base_url="")
    check("empty: unchanged, not asked", pa.resolve_public_base_url(s, fetch=fetch) == "" and calls == [])

    s = _duo()
    got = pa.resolve_public_base_url(s, fetch=fetch)
    want = f"https://{INSTANCE}.splunk.show:8001"
    check("placeholder: filled in from the instance ID", got == want and s.public_base_url == want, got)
    check("the filled address is a valid https origin; the redirect URI follows it",
          s.public_base_url_is_https and s.duo_redirect_uri == want + "/auth/duo/callback", s.duo_redirect_uri)
    check("status: filled", pa.address_status() == {"state": "filled", "detail": ""})
    check("filled: no address problem for the gate", pa.signin_problem(s) == "")

    for bad in ("i-zz", "i-0f91aeb1e183ab2b9.evil.example", "../x", "", "i-0F91AEB1E183AB2B9"):
        pa.reset()
        s = _duo()
        pa.resolve_public_base_url(s, fetch=lambda v=bad: v)
        check(f"not an instance ID ({bad!r}): left unfilled, status failed",
              s.public_base_url == TEMPLATE and pa.address_status()["state"] == "failed", s.public_base_url)

    pa.reset()
    s = _duo()

    def down():
        raise pa.PublicAddressError("EC2 instance metadata unreachable (TimeoutError)")

    pa.resolve_public_base_url(s, fetch=down)
    check("metadata down: the value stays the template", s.public_base_url == TEMPLATE)
    check("metadata down: the reason is kept",
          pa.address_status() == {"state": "failed",
                                  "detail": "EC2 instance metadata unreachable (TimeoutError)"})


def test_unfilled_still_published() -> None:
    """SEC-19: an unfilled template is still a published host."""
    from backend.config import settings as live
    from backend.middleware import access_key as mw
    saved = (live.public_base_url, live.access_key)
    try:
        live.public_base_url, live.access_key = TEMPLATE, ""
        check("an unfilled template still counts as published (no ACCESS_KEY = 503)",
              mw.published_without_key() is True)
    finally:
        live.public_base_url, live.access_key = saved


# --------------------------------------------------------------------------- duo_signin gate
def test_gate() -> None:
    hc.reset_duo_health()
    pa.reset()
    s = _duo()
    r = hc.duo_signin_gate(s)
    check("gate: an unfilled placeholder, before startup, says so",
          r == {"enabled": False,
                "reason": "PUBLIC_BASE_URL's {ec2_instance_id} is not filled in yet (it is, at startup)."}, str(r))
    pa.resolve_public_base_url(s, fetch=lambda: (_ for _ in ()).throw(
        pa.PublicAddressError("EC2 instance metadata answered HTTP 404")))
    r = hc.duo_signin_gate(s)
    check("gate: a failed fill-in gives its reason",
          r == {"enabled": False, "reason": "PUBLIC_BASE_URL's {ec2_instance_id} could not be filled in: "
                                            "EC2 instance metadata answered HTTP 404."}, str(r))
    check("gate: Web SDK keys missing still comes first",
          hc.duo_signin_gate(_duo(duo_client_id=""))["reason"].startswith("Duo Web SDK keys missing"))
    pa.reset()
    s = _duo()
    pa.resolve_public_base_url(s, fetch=lambda: INSTANCE)
    check("gate: once filled, on to the health check",
          hc.duo_signin_gate(s) == {"enabled": False, "reason": "The Duo health check has not run yet."})
    pa._tls.update(state="failed", detail="FileNotFoundError: No such file or directory")
    s_tls = _duo(public_base_url=s.public_base_url, ssl_certfile="/nope.pem")
    r = hc.duo_signin_gate(s_tls)
    check("gate: SSL_CERTFILE set but not loaded closes it, with the reason",
          r["enabled"] is False and r["reason"].startswith("SSL_CERTFILE could not be loaded (FileNotFoundError")
          and "plain http" in r["reason"], str(r))
    check("gate: a TLS failure only counts while SSL_CERTFILE is set",
          hc.duo_signin_gate(_duo(public_base_url=s.public_base_url))["reason"]
          == "The Duo health check has not run yet.")
    hc.record_duo_health(True)
    pa._tls.update(state="active", detail="")
    check("gate: filled + HTTPS loaded + healthy = open",
          hc.duo_signin_gate(s_tls) == {"enabled": True, "reason": ""}, str(hc.duo_signin_gate(s_tls)))
    hc.reset_duo_health()
    pa.reset()


# --------------------------------------------------------------------------- HTTPS
def _openssl(*args: str, cwd: str) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, stdin=subprocess.DEVNULL)


def test_ssl_kwargs() -> None:
    pa.reset()
    check("SSL_CERTFILE unset: {} (plain http), nothing recorded",
          pa.ssl_kwargs(Settings(ssl_certfile="", ssl_keyfile="")) == {} and pa.tls_status()["state"] == "")
    check("SSL_CERTFILE missing file: {} and failed",
          pa.ssl_kwargs(Settings(ssl_certfile="/nonexistent/x.pem", ssl_keyfile="")) == {}
          and pa.tls_status()["state"] == "failed"
          and pa.tls_status()["detail"].startswith("FileNotFoundError"), str(pa.tls_status()))
    if not shutil.which("openssl"):
        print("  SKIP  TLS file checks: no openssl command")
        return
    d = tempfile.mkdtemp(prefix="pa-tls-")
    try:
        _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "key.pem", "-out", "cert.pem",
                 "-days", "1", "-subj", "/CN=localhost", cwd=d)
        Path(d, "combined.pem").write_text(Path(d, "cert.pem").read_text() + Path(d, "key.pem").read_text())
        _openssl("rsa", "-aes256", "-in", "key.pem", "-out", "enc.pem", "-passout", "pass:secret", cwd=d)
        Path(d, "combined-enc.pem").write_text(Path(d, "cert.pem").read_text() + Path(d, "enc.pem").read_text())

        pa.reset()
        kw = pa.ssl_kwargs(Settings(ssl_certfile=f"{d}/combined.pem", ssl_keyfile=""))
        check("one PEM with cert and key (the Show layout): loads, keyfile None",
              kw == {"ssl_certfile": f"{d}/combined.pem", "ssl_keyfile": None}
              and pa.tls_status()["state"] == "active", str(kw))
        kw2 = pa.ssl_kwargs(Settings(ssl_certfile=f"{d}/cert.pem", ssl_keyfile=f"{d}/key.pem"))
        check("separate cert and key: both passed",
              kw2 == {"ssl_certfile": f"{d}/cert.pem", "ssl_keyfile": f"{d}/key.pem"}, str(kw2))
        check("a cert with no key: {} and failed",
              pa.ssl_kwargs(Settings(ssl_certfile=f"{d}/cert.pem", ssl_keyfile="")) == {}
              and pa.tls_status()["state"] == "failed", str(pa.tls_status()))
        t0 = time.monotonic()
        check("a passphrase key: {} and failed, without waiting for a passphrase",
              pa.ssl_kwargs(Settings(ssl_certfile=f"{d}/combined-enc.pem", ssl_keyfile="")) == {}
              and pa.tls_status()["state"] == "failed" and time.monotonic() - t0 < 5, str(pa.tls_status()))
        _serve_https(kw, f"{d}/cert.pem")
    finally:
        shutil.rmtree(d, ignore_errors=True)
        pa.reset()


def _serve_https(kw: dict, cafile: str) -> None:
    """uvicorn (the version in the venv) serves HTTPS with exactly these kwargs."""
    import uvicorn

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": scope["scheme"].encode()})

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning",
                                           lifespan="off", **kw))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        ctx = ssl.create_default_context(cafile=cafile)
        with urllib.request.urlopen(f"https://localhost:{port}/health", context=ctx, timeout=5) as r:
            body = r.read().decode()
        check("uvicorn serves HTTPS with these kwargs; the app sees scheme https",
              r.status == 200 and body == "https", body)
        import httpx
        pa._tls.update(state="active", detail="")
        with httpx.Client(timeout=5, **pa.self_client_kwargs()) as c:
            r2 = c.get(f"https://127.0.0.1:{port}/health")
        check("a self-call on loopback with self_client_kwargs reaches the HTTPS server",
              r2.status_code == 200 and r2.text == "https", r2.text)
    finally:
        server.should_exit = True
        t.join(timeout=5)


def test_self_calls() -> None:
    pa.reset()
    plain = Settings(ssl_certfile="", ssl_keyfile="", port=8001)
    tls = Settings(ssl_certfile="/opt/splunk/etc/auth/splunkweb/SplunkShow.pem", ssl_keyfile="", port=8001)
    check("self-calls: plain http when SSL_CERTFILE is empty",
          pa.self_base_url(plain) == "http://127.0.0.1:8001" and pa.self_client_kwargs(plain) == {})
    check("self-calls: https when SSL_CERTFILE is set and nothing was loaded here (dev reloader child)",
          pa.self_base_url(tls) == "https://127.0.0.1:8001" and pa.self_client_kwargs(tls) == {"verify": False})
    pa._tls.update(state="failed", detail="x")
    check("self-calls: back to http when SSL_CERTFILE failed to load (the server is on http)",
          pa.self_base_url(tls) == "http://127.0.0.1:8001" and pa.self_client_kwargs(tls) == {})
    pa._tls.update(state="active", detail="")
    check("self-calls: https once loaded; the port follows PORT",
          pa.self_base_url(Settings(ssl_certfile="/x.pem", ssl_keyfile="", port=9443)) == "https://127.0.0.1:9443")
    pa.reset()


# --------------------------------------------------------------------------- wiring
def test_wiring() -> None:
    main = (ROOT / "backend" / "main.py").read_text()
    resolve_at = main.find("public_address.resolve_public_base_url")
    health_at = main.find("identity_signin.start_health_check()")
    published_at = main.find("access_key_mw.published_without_key()")
    check("startup fills PUBLIC_BASE_URL first: before the SEC-19 check and the Duo health check",
          0 < resolve_at < published_at < health_at, f"{resolve_at} {published_at} {health_at}")
    check("startup fills it off the event loop",
          "asyncio.to_thread(public_address.resolve_public_base_url)" in main)
    run_at = main.find("uvicorn.run(")
    check("uvicorn.run gets public_address.ssl_kwargs(settings)",
          run_at > 0 and "**public_address.ssl_kwargs(settings)" in main[run_at:])
    for rel in ("backend/routers/incident.py", "backend/services/auto_prompter.py"):
        src = (ROOT / rel).read_text()
        check(f"{rel}: self-calls use public_address (no hardcoded http://127.0.0.1)",
              "http://127.0.0.1" not in src and "public_address.self_base_url()" in src
              and "**public_address.self_client_kwargs()" in src)
    env = (ROOT / ".env.example").read_text()
    check(".env.example documents SSL_CERTFILE, SSL_KEYFILE and the placeholder",
          "# SSL_CERTFILE=/opt/splunk/etc/auth/splunkweb/SplunkShow.pem" in env and "# SSL_KEYFILE=" in env
          and "# PUBLIC_BASE_URL=https://{ec2_instance_id}.splunk.show:8001" in env)


def main() -> int:
    for t in (test_fetch_instance_id, test_resolve, test_unfilled_still_published, test_gate,
              test_ssl_kwargs, test_self_calls, test_wiring):
        print(t.__name__)
        t()
    print("All public address checks passed." if not _fails else f"{_fails} check(s) FAILED.")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
