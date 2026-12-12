#!/usr/bin/env python3
"""Regression: the box's own tools reach an app that serves HTTPS
(SSL_CERTFILE; docs/identity.md, "A Show box without a tunnel").

Pins, against real TLS (a throwaway certificate, a local TLS server):
  - backend/public_address.py's local-tools helpers: the scheme and loopback
    URL, the health check, the certificate's names, the name to verify it as
    (SSL_SERVER_NAME, the PUBLIC_BASE_URL host, the first name, a wildcard on
    EC2), the public origin, and the cloudflared config rewrite (https +
    originServerName, back to http, other rules kept), plus the CLI;
  - the NemoClaw OCSF forwarder: --guard auto, unverified TLS on loopback
    only, verified everywhere else;
  - lab5-setup: TLS inside the SSH-forwarded channel, verified by the box's
    name; the name it verifies (SSL_SERVER_NAME, the box's DNS name, never an
    IP); the tunnel origin (originServerName, never noTLSVerify) and the
    ingress comparison that re-applies it.

The TLS checks need the openssl command line tool and are skipped without it.
Run:
    venv/bin/python tests/test_box_tools_https.py    # exit 0 = pass
"""
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts" / "nemoclaw"), str(ROOT / "deploy" / "lab5")]
os.environ.setdefault("OTEL_ENABLED", "false")

from backend import public_address as pa  # noqa: E402
from backend.config import Settings  # noqa: E402

_fails = 0
INSTANCE = "i-0123456789abcdef0"


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


def _s(**kw) -> Settings:
    base = dict(ssl_certfile="", ssl_keyfile="", ssl_server_name="", public_base_url="", port=8001)
    base.update(kw)
    return Settings(**base)


def _cert(d: str, name: str, sans: str) -> str:
    """A combined PEM (the Show layout) for ``sans`` in ``d``; returns its path."""
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key",
                    "-out", f"{name}.crt", "-days", "1", "-subj", "/CN=test", "-addext",
                    f"subjectAltName={sans}"], cwd=d, check=True, capture_output=True, stdin=subprocess.DEVNULL)
    pem = Path(d, f"{name}.pem")
    pem.write_text(Path(d, f"{name}.crt").read_text() + Path(d, f"{name}.key").read_text())
    return str(pem)


class _TLSServer:
    """A minimal HTTPS server on 127.0.0.1: answers /health with a version."""

    def __init__(self, pem: str) -> None:
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(pem)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            try:
                with self.ctx.wrap_socket(raw, server_side=True) as c:
                    req = c.recv(65536).decode("latin-1")
                    body = json.dumps({"status": "ok", "version": "test-https"}).encode()
                    status = "200 OK" if req.startswith("GET /health") else "404 Not Found"
                    c.sendall(f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\n"
                              f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
            except (ssl.SSLError, OSError):
                pass

    def close(self) -> None:
        self._stop = True
        self.sock.close()


# --------------------------------------------------------------------------- helpers
def test_names_and_matching() -> None:
    for pattern, host, want in (("*.splunk.show", f"{INSTANCE}.splunk.show", True),
                                ("*.splunk.show", "a.b.splunk.show", False),
                                ("*.splunk.show", "splunk.show", False),
                                ("app.example.com", "APP.example.com.", True),
                                ("app.example.com", "x.example.com", False)):
        check(f"name_matches({pattern!r}, {host!r}) is {want}", pa.name_matches(pattern, host) is want)
    check("loopback URLs", pa.is_loopback_url("https://127.0.0.1:8001") and pa.is_loopback_url("https://localhost:1")
          and not pa.is_loopback_url("https://i-x.splunk.show:8001"))
    check("ssl_context_for: none for http, unverified on https loopback, verified elsewhere",
          pa.ssl_context_for("http://127.0.0.1:8001") is None
          and pa.ssl_context_for("https://127.0.0.1:8001").verify_mode == ssl.CERT_NONE
          and pa.ssl_context_for("https://i-x.splunk.show:8001").verify_mode == ssl.CERT_REQUIRED)
    check("public_origin fills {ec2_instance_id}",
          pa.public_origin(_s(public_base_url="https://{ec2_instance_id}.splunk.show:8001"), fetch=lambda: INSTANCE)
          == f"https://{INSTANCE}.splunk.show:8001")
    for bad in ("", "http://x.example.com", "https://203.0.113.4"):
        try:
            pa.public_origin(_s(public_base_url=bad))
            check(f"public_origin({bad!r}) refused", False)
        except pa.PublicAddressError:
            check(f"public_origin({bad!r}) refused", True)


def test_tls_helpers(d: str) -> None:
    wild = _cert(d, "wild", "DNS:*.splunk.show")
    plain = _cert(d, "plain", "DNS:app.example.com,DNS:localhost")
    check("cert_dns_names reads the SANs", pa.cert_dns_names(plain) == ["app.example.com", "localhost"],
          str(pa.cert_dns_names(plain)))
    check("local_scheme: http without SSL_CERTFILE, https with one that loads, http with a missing one",
          pa.local_scheme(_s()) == "http" and pa.local_scheme(_s(ssl_certfile=wild)) == "https"
          and pa.local_scheme(_s(ssl_certfile="/nope.pem")) == "http")
    check("local_url follows the scheme and PORT",
          pa.local_url(_s(ssl_certfile=wild, port=9443)) == "https://127.0.0.1:9443"
          and pa.local_url(_s()) == "http://127.0.0.1:8001")
    tpl = "https://{ec2_instance_id}.splunk.show:8001"
    check("tls_name: SSL_SERVER_NAME wins", pa.tls_name(_s(ssl_certfile=wild, ssl_server_name="X.Example.com")) == "x.example.com")
    check("tls_name: the PUBLIC_BASE_URL host when the certificate covers it (a Show box)",
          pa.tls_name(_s(ssl_certfile=wild, public_base_url=tpl), fetch=lambda: INSTANCE) == f"{INSTANCE}.splunk.show")
    check("tls_name: else the first name without a wildcard",
          pa.tls_name(_s(ssl_certfile=plain, public_base_url="https://tunnel.example.org")) == "app.example.com")
    check("tls_name: a wildcard on EC2 with no matching PUBLIC_BASE_URL -> <instance-id>.<domain>",
          pa.tls_name(_s(ssl_certfile=wild), fetch=lambda: INSTANCE) == f"{INSTANCE}.splunk.show")

    def down():
        raise pa.PublicAddressError("EC2 instance metadata unreachable (TimeoutError)")

    for label, s in (("a wildcard off EC2", _s(ssl_certfile=wild)), ("no SSL_CERTFILE", _s())):
        try:
            pa.tls_name(s, fetch=down)
            check(f"tls_name: {label} is refused", False)
        except pa.PublicAddressError as e:
            check(f"tls_name: {label} is refused, saying what to set",
                  "SSL_SERVER_NAME" in str(e) or "SSL_CERTFILE" in str(e), str(e))


def test_health_and_cli(d: str) -> None:
    pem = _cert(d, "local", "DNS:localhost")
    srv = _TLSServer(pem)
    try:
        res = pa.check_health(f"https://127.0.0.1:{srv.port}")
        check("check_health over https loopback (certificate names localhost, not 127.0.0.1)",
              res["ok"] and res["status"] == 200 and res["version"] == "test-https", str(res))
        res = pa.check_health(f"http://127.0.0.1:{srv.port}", timeout=3)
        check("check_health over plain http to a TLS port fails", not res["ok"], str(res))
    finally:
        srv.close()
    out = io.StringIO()
    with redirect_stdout(out):
        rc_help = pa.main(["--help"])
    check("the CLI documents its commands", rc_help == 0 and "tunnel-config" in out.getvalue() and "tls-name" in out.getvalue())
    check("an unknown command exits 2", pa.main(["nonsense"]) == 2)


def test_tunnel_rewrite(d: str) -> None:
    wild = _cert(d, "wild2", "DNS:*.splunk.show")
    cfg = Path(d, "config.yml")
    cfg.write_text("tunnel: abc\ncredentials-file: /x.json\n\ningress:\n"
                   "  - hostname: box.example.org\n    service: http://localhost:8001\n"
                   "    originRequest:\n      connectTimeout: 30s\n"
                   "  - hostname: other.example.org\n    service: http://localhost:9999\n"
                   "  - service: http_status:404\n")
    cfg.chmod(0o600)
    import yaml
    s = _s(ssl_certfile=wild, public_base_url="https://{ec2_instance_id}.splunk.show:8001")
    msg = pa.rewrite_tunnel_config(str(cfg), s, fetch=lambda: INSTANCE)
    doc = yaml.safe_load(cfg.read_text())
    r0, r1 = doc["ingress"][0], doc["ingress"][1]
    check("https: this app's rule -> https://localhost:8001 with originServerName = the certificate's name",
          r0["service"] == "https://localhost:8001"
          and r0["originRequest"] == {"connectTimeout": "30s", "originServerName": f"{INSTANCE}.splunk.show"}, str(r0))
    check("https: another service's rule is left alone", r1 == {"hostname": "other.example.org",
                                                                 "service": "http://localhost:9999"}, str(r1))
    check("https: never noTLSVerify; mode kept; summary says it",
          "noTLSVerify" not in cfg.read_text() and (cfg.stat().st_mode & 0o777) == 0o600 and "1 ingress rule" in msg, msg)
    check("a second run changes nothing", pa.rewrite_tunnel_config(str(cfg), s, fetch=lambda: INSTANCE).startswith("0 "))
    pa.rewrite_tunnel_config(str(cfg), _s())
    r0 = yaml.safe_load(cfg.read_text())["ingress"][0]
    check("back to http: the rule returns to http and drops originServerName, keeping its other keys",
          r0["service"] == "http://localhost:8001" and r0["originRequest"] == {"connectTimeout": "30s"}, str(r0))
    commented = Path(d, "commented.yml")
    commented.write_text("# the Mac's own notes\ntunnel: abc\ningress:\n  - hostname: h.example.org\n"
                         "    service: http://localhost:8001\n  - service: http_status:404\n")
    pa.rewrite_tunnel_config(str(commented), _s())
    check("http with nothing to change: the file is not rewritten (its comments stay)",
          commented.read_text().startswith("# the Mac's own notes"))
    legacy = Path(d, "legacy.yml")
    legacy.write_text("tunnel: abc\nurl: http://localhost:8001\n")
    check("http and no ingress list (a legacy url: config): nothing to do, not an error",
          "nothing to change" in pa.rewrite_tunnel_config(str(legacy), _s()))
    try:
        pa.rewrite_tunnel_config(str(legacy), s, fetch=lambda: INSTANCE)
        check("https and no ingress list: refused", False)
    except pa.PublicAddressError:
        check("https and no ingress list: refused (no rule to verify by originServerName)", True)


# --------------------------------------------------------------------------- forwarder
def test_forwarder() -> None:
    import ocsf_forwarder as fwd
    check("forwarder: an explicit --guard is kept", fwd.resolve_guard("https://x.example:1") == "https://x.example:1")
    check("forwarder: --guard auto is the app on loopback in its scheme",
          fwd.resolve_guard("auto").startswith(("http://127.0.0.1:", "https://127.0.0.1:")))
    check("forwarder: unverified TLS on https loopback only",
          fwd.ssl_context("http://127.0.0.1:8001") is None
          and fwd.ssl_context("https://127.0.0.1:8001").verify_mode == ssl.CERT_NONE
          and fwd.ssl_context("https://i-x.splunk.show:8001").verify_mode == ssl.CERT_REQUIRED)


# --------------------------------------------------------------------------- lab5-setup
def test_lab5(d: str) -> None:
    import lab5_remote as remote
    import lab5_setup as setup
    from lab5_common import Lab5Error
    from lab5_cloudflare import CloudflareAPI

    pem = _cert(d, "box", "DNS:*.splunk.show")
    srv = _TLSServer(pem)
    try:
        req = remote.build_http_request("GET", "/health", srv.port, {}, None)
        sock = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        try:
            res = remote.parse_http_response(
                remote.tls_exchange(sock, req, f"{INSTANCE}.splunk.show", cafile=str(Path(d, "box.crt"))))
            check("lab5: TLS inside the forwarded channel, verified as the box's name",
                  res.status == 200 and res.json()["version"] == "test-https", str(res.status))
        finally:
            sock.close()
        sock = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
        try:
            remote.tls_exchange(sock, req, "127.0.0.1", cafile=str(Path(d, "box.crt")))
            check("lab5: a name the certificate does not carry is refused", False)
        except Lab5Error as e:
            check("lab5: a name the certificate does not carry is refused, saying to set SSL_SERVER_NAME",
                  "SSL_SERVER_NAME" in str(e), str(e))
        finally:
            sock.close()
    finally:
        srv.close()

    box = setup.BoxSpec(instance=1, host=f"{INSTANCE}.splunk.show")
    check("lab5: no SSL_CERTFILE -> http", setup.box_tls_name(box, ["ACCESS_KEY=x"]) == "")
    check("lab5: SSL_CERTFILE -> the box's DNS name",
          setup.box_tls_name(box, ["SSL_CERTFILE=/opt/x.pem"]) == f"{INSTANCE}.splunk.show")
    check("lab5: SSL_SERVER_NAME wins",
          setup.box_tls_name(box, ["SSL_CERTFILE=/opt/x.pem", "SSL_SERVER_NAME=App.Example.com"]) == "app.example.com")
    try:
        setup.box_tls_name(setup.BoxSpec(instance=2, host="203.0.113.9"), ["SSL_CERTFILE=/opt/x.pem"])
        check("lab5: an IP host with SSL_CERTFILE is refused", False)
    except Lab5Error as e:
        check("lab5: an IP host with SSL_CERTFILE is refused, naming SSL_SERVER_NAME", "SSL_SERVER_NAME" in str(e))

    facts = setup.Facts()
    check("lab5: tunnel origin over http", setup.tunnel_origin(box, facts) == ("http://localhost:8001", {}))
    facts.tls_name = f"{INSTANCE}.splunk.show"
    service, origin = setup.tunnel_origin(box, facts)
    check("lab5: tunnel origin over https verifies by originServerName (never noTLSVerify)",
          service == "https://localhost:8001" and origin == {"originServerName": f"{INSTANCE}.splunk.show"})
    old = [{"hostname": "l5.example.org", "service": "http://localhost:8001", "originRequest": {}},
           {"service": "http_status:404"}]
    new = [{"hostname": "l5.example.org", "service": service, "originRequest": dict(origin)},
           {"service": "http_status:404"}]
    check("lab5: an http ingress is re-applied once the box serves https",
          not setup._ingress_ok(old, "l5.example.org", service, origin)
          and setup._ingress_ok(new, "l5.example.org", service, origin))
    sent = []

    def transport(method, url, headers, body, timeout):
        sent.append((method, url, json.loads(body or b"null")))
        return 200, json.dumps({"success": True, "result": {}}).encode()

    CloudflareAPI("t", transport=transport).set_tunnel_ingress("acct", "tid", "l5.example.org", service, origin)
    rule = sent[-1][2]["config"]["ingress"][0]
    check("lab5: the Cloudflare ingress carries originServerName",
          rule == {"hostname": "l5.example.org", "service": "https://localhost:8001",
                   "originRequest": {"originServerName": f"{INSTANCE}.splunk.show"}}, str(rule))


def main() -> int:
    test_names_and_matching()
    test_forwarder()
    if not shutil.which("openssl"):
        print("  SKIP  TLS checks: no openssl command")
    else:
        d = tempfile.mkdtemp(prefix="box-https-")
        try:
            for t in (test_tls_helpers, test_health_and_cli, test_tunnel_rewrite, test_lab5):
                print(t.__name__)
                t(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)
    print("All box-tool HTTPS checks passed." if not _fails else f"{_fails} check(s) FAILED.")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
