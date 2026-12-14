"""This instance's own https address, for a box with no tunnel in front of it
(docs/identity.md, "A Show box without a tunnel").

Duo's sign-in needs ``PUBLIC_BASE_URL``: https on a DNS name, the only source of
the redirect URI. ``lab5-setup`` gives a box one through a Cloudflare tunnel,
which takes SSH and the facilitator's Mac. A Splunk Show box set up
automatically has neither, but it does have a trusted ``*.splunk.show``
certificate (Splunk Web serves it) and a DNS name made of its EC2 instance ID.
Two optional settings let such a box use them, so its ``.env`` can be the same
on every box:

- ``PUBLIC_BASE_URL`` may contain ``{ec2_instance_id}``, for example
  ``https://{ec2_instance_id}.splunk.show:8001``. At startup the app asks the
  EC2 instance metadata service (IMDSv2, then v1) for this instance's ID and
  puts it in. The ID comes from the instance itself, never from a request's
  Host header. A box that cannot answer (not on EC2, metadata off) keeps the
  unfilled value: the host still counts as published (SEC-19), and the
  ``duo_signin`` gate stays closed with the reason.
- ``SSL_CERTFILE`` (a PEM with the certificate chain, and the private key
  unless ``SSL_KEYFILE`` names it) makes ``python -m backend.main`` (run.sh)
  serve HTTPS on ``PORT`` instead of http. The files are loaded once before the
  server starts; a file that cannot be loaded, or a key with a passphrase,
  leaves the app on plain http with the reason logged, and the ``duo_signin``
  gate closes with it, so the rest of the labs keep working.

Nothing here is a secret: the paths and the instance ID are logged, never a
file's contents.
"""
from __future__ import annotations

import logging
import re
import ssl
import threading
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional

logger = logging.getLogger(__name__)

#: The placeholder PUBLIC_BASE_URL may hold.
EC2_PLACEHOLDER = "{ec2_instance_id}"
#: EC2 instance metadata (link-local, answered by the instance's own host).
IMDS_BASE = "http://169.254.169.254/latest"
IMDS_TIMEOUT_S = 2.0
#: An EC2 instance ID: i- and 8 or 17 hex digits.
_INSTANCE_ID_RE = re.compile(r"^i-(?:[0-9a-f]{8}|[0-9a-f]{17})$")
_DETAIL_MAX = 160

_lock = threading.Lock()
# The last fill-in of PUBLIC_BASE_URL: "" (never tried), "filled" or "failed".
_address: Dict[str, str] = {"state": "", "detail": ""}
# SSL_CERTFILE as loaded before the server started: "" (not loaded by this
# process: off, or started another way), "active" or "failed".
_tls: Dict[str, str] = {"state": "", "detail": ""}


class PublicAddressError(Exception):
    """The instance ID could not be read. The message is short and holds no URL."""


def _short(text: Any) -> str:
    return " ".join(str(text or "").split())[:_DETAIL_MAX]


def _settings(settings: Any = None) -> Any:
    if settings is None:
        from backend.config import settings as live
        return live
    return settings


# --------------------------------------------------------------------------- PUBLIC_BASE_URL
def fetch_ec2_instance_id(timeout: float = IMDS_TIMEOUT_S) -> str:
    """This instance's ID from the EC2 instance metadata service: IMDSv2 (a
    session token, then the ID), else IMDSv1. Proxies are bypassed, because the
    service is link-local. Raises :class:`PublicAddressError`."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers: Dict[str, str] = {}
    try:
        token_req = urllib.request.Request(
            IMDS_BASE + "/api/token", method="PUT", data=b"",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        with opener.open(token_req, timeout=timeout) as r:
            token = r.read(512).decode("ascii", "replace").strip()
        if token:
            headers["X-aws-ec2-metadata-token"] = token
    except (urllib.error.URLError, OSError, ValueError):
        pass  # IMDSv1-only instance, or no metadata service: the GET says which
    try:
        req = urllib.request.Request(IMDS_BASE + "/meta-data/instance-id", headers=headers)
        with opener.open(req, timeout=timeout) as r:
            value = r.read(64).decode("ascii", "replace").strip()
    except urllib.error.HTTPError as e:
        raise PublicAddressError(f"EC2 instance metadata answered HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        raise PublicAddressError(f"EC2 instance metadata unreachable ({type(reason).__name__})") from None
    if not _INSTANCE_ID_RE.match(value):
        raise PublicAddressError("EC2 instance metadata gave no instance ID")
    return value


def resolve_public_base_url(settings: Any = None,
                            fetch: Optional[Callable[[], str]] = None) -> str:
    """Fill ``{ec2_instance_id}`` in ``settings.public_base_url`` with this
    instance's ID, once, at startup (off the event loop: it makes up to two
    short metadata calls). Returns the value now in effect. Without the
    placeholder nothing is asked and nothing changes."""
    s = _settings(settings)
    template = str(getattr(s, "public_base_url", "") or "")
    if EC2_PLACEHOLDER not in template:
        return template
    try:
        instance_id = (fetch or fetch_ec2_instance_id)()
        if not _INSTANCE_ID_RE.match(str(instance_id or "")):
            raise PublicAddressError("EC2 instance metadata gave no instance ID")
    except PublicAddressError as e:
        detail = _short(e)
        with _lock:
            _address.update(state="failed", detail=detail)
        logger.error("PUBLIC_BASE_URL: %s could not be filled in: %s. Duo sign-in stays off.",
                     EC2_PLACEHOLDER, detail)
        return template
    value = template.replace(EC2_PLACEHOLDER, instance_id)
    s.public_base_url = value
    with _lock:
        _address.update(state="filled", detail="")
    logger.info("PUBLIC_BASE_URL filled in from the EC2 instance ID: %s", value)
    return value


def address_status() -> Dict[str, str]:
    with _lock:
        return dict(_address)


# --------------------------------------------------------------------------- HTTPS
def _load_error(certfile: str, keyfile: Optional[str]) -> str:
    """"" when the files load as a server certificate and key, else the reason."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # A passphrase-protected key fails here rather than prompting on a terminal.
        ctx.load_cert_chain(certfile, keyfile, password=lambda: b"")
    except (OSError, ssl.SSLError, ValueError) as e:
        return _short(f"{type(e).__name__}: {getattr(e, 'strerror', None) or getattr(e, 'reason', None) or e}")
    return ""


def ssl_kwargs(settings: Any = None) -> Dict[str, Any]:
    """uvicorn's TLS arguments for ``SSL_CERTFILE`` / ``SSL_KEYFILE``, or ``{}``
    to serve plain http. The files are loaded here first, so a bad path, a key
    that does not match, or a key with a passphrase is reported and the app
    still starts (on http) instead of failing or waiting for a passphrase."""
    s = _settings(settings)
    certfile = str(getattr(s, "ssl_certfile", "") or "").strip()
    keyfile = str(getattr(s, "ssl_keyfile", "") or "").strip() or None
    if not certfile:
        with _lock:
            _tls.update(state="", detail="")
        return {}
    detail = _load_error(certfile, keyfile)
    if detail:
        with _lock:
            _tls.update(state="failed", detail=detail)
        logger.error("SSL_CERTFILE could not be loaded (%s); serving plain http on port %s, "
                     "so Duo sign-in stays off.", detail, getattr(s, "port", ""))
        return {}
    with _lock:
        _tls.update(state="active", detail="")
    logger.info("Serving HTTPS on port %s with SSL_CERTFILE %s%s", getattr(s, "port", ""), certfile,
                f" and SSL_KEYFILE {keyfile}" if keyfile else "")
    return {"ssl_certfile": certfile, "ssl_keyfile": keyfile}


def tls_status() -> Dict[str, str]:
    with _lock:
        return dict(_tls)


def serving_https(settings: Any = None) -> bool:
    """Whether this app answers HTTPS on PORT: as loaded before the server
    started, or (a process that did not load it, such as the dev reloader's
    child) as configured."""
    state = tls_status()["state"]
    if state in ("active", "failed"):
        return state == "active"
    return bool(str(getattr(_settings(settings), "ssl_certfile", "") or "").strip())


def self_base_url(settings: Any = None) -> str:
    """The app's own API on loopback, for the calls it makes to itself (the demo
    incident's load, auto-generated sessions), in the scheme it serves."""
    s = _settings(settings)
    port = getattr(s, "port", 8001)
    return f"{'https' if serving_https(s) else 'http'}://127.0.0.1:{port}"


def self_client_kwargs(settings: Any = None) -> Dict[str, Any]:
    """httpx client arguments for :func:`self_base_url`. Over HTTPS the
    certificate names the public host, not 127.0.0.1, and the peer is this
    same process on loopback, so the certificate is not checked there (and
    only there)."""
    return {"verify": False} if serving_https(settings) else {}


# --------------------------------------------------------------------------- duo_signin gate
def signin_problem(settings: Any = None) -> str:
    """Why this address cannot take Duo's redirect, or ``""``. Read by the
    ``duo_signin`` gate (backend/host_capabilities.py); no network call."""
    s = _settings(settings)
    if EC2_PLACEHOLDER in str(getattr(s, "public_base_url", "") or ""):
        status = address_status()
        if status["state"] == "failed":
            return (f"PUBLIC_BASE_URL's {EC2_PLACEHOLDER} could not be filled in: "
                    f"{status['detail']}.")
        return f"PUBLIC_BASE_URL's {EC2_PLACEHOLDER} is not filled in yet (it is, at startup)."
    status = tls_status()
    if status["state"] == "failed" and str(getattr(s, "ssl_certfile", "") or "").strip():
        return (f"SSL_CERTFILE could not be loaded ({status['detail']}), so this app serves "
                "plain http and Duo's redirect to PUBLIC_BASE_URL would fail.")
    return ""


# --------------------------------------------------------------------------- local tools
# The box's own tools reach the app in the scheme it serves, so one .env
# (SSL_CERTFILE set or not) drives all of them (docs/identity.md, "A Show box
# without a tunnel"). `python -m backend.public_address <command>` is their
# single source: the EC2 bootstrap, run-nemoclaw.sh, run-openclaw.sh, the
# NemoClaw event forwarder, the Cloudflare tunnel scripts and the container
# health check all ask it instead of assuming http://localhost:8001.
#
# - On loopback (health checks, the forwarder) the peer is this host's own
#   listener, and the certificate names the public host, not 127.0.0.1, so
#   the certificate is not checked there (loopback_ssl_context).
# - Across a network boundary (the OpenClaw container, the NemoClaw sandbox)
#   the guard is called at the public origin, so the certificate is verified.
# - A Cloudflare tunnel's origin is https://localhost:PORT with
#   originServerName set to the certificate's own name, so cloudflared
#   verifies it too (rewrite_tunnel_config).
_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]")


def local_scheme(settings: Any = None) -> str:
    """``https`` when SSL_CERTFILE is set and loads (what the server will
    serve: a file that does not load leaves it on http), else ``http``."""
    s = _settings(settings)
    certfile = str(getattr(s, "ssl_certfile", "") or "").strip()
    if not certfile:
        return "http"
    keyfile = str(getattr(s, "ssl_keyfile", "") or "").strip() or None
    return "http" if _load_error(certfile, keyfile) else "https"


def local_url(settings: Any = None) -> str:
    """The app on loopback, in the scheme it serves: ``http(s)://127.0.0.1:PORT``."""
    s = _settings(settings)
    return f"{local_scheme(s)}://127.0.0.1:{getattr(s, 'port', 8001)}"


def is_loopback_url(url: str) -> bool:
    from urllib.parse import urlsplit
    try:
        host = (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return False
    return host in _LOOPBACK_HOSTS or host.startswith("127.")


def loopback_ssl_context() -> ssl.SSLContext:
    """TLS for a call to this host's own listener on loopback only: the
    certificate names the public host, and the peer is this host."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def ssl_context_for(url: str) -> Optional[ssl.SSLContext]:
    """The context for a call to ``url``: unverified on https loopback, the
    default (verified) context for any other https URL, None for http."""
    if not str(url or "").lower().startswith("https://"):
        return None
    return loopback_ssl_context() if is_loopback_url(url) else ssl.create_default_context()


def check_health(url: Optional[str] = None, timeout: float = 5.0,
                 settings: Any = None) -> Dict[str, Any]:
    """GET <url or local_url()>/health: ``{"ok", "status", "version", "url", "error"}``."""
    import json
    base = (url or local_url(settings)).rstrip("/")
    out: Dict[str, Any] = {"ok": False, "status": None, "version": "", "url": base, "error": ""}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl_context_for(base)))
    try:
        with opener.open(base + "/health", timeout=timeout) as r:
            out["status"] = r.status
            try:
                out["version"] = str((json.loads(r.read(65536) or b"{}") or {}).get("version") or "")
            except ValueError:
                pass
    except urllib.error.HTTPError as e:
        out["status"] = e.code
    except (urllib.error.URLError, OSError, ValueError) as e:
        out["error"] = type(getattr(e, "reason", e)).__name__
    out["ok"] = out["status"] == 200
    return out


def public_origin(settings: Any = None, fetch: Optional[Callable[[], str]] = None) -> str:
    """PUBLIC_BASE_URL as an https origin, its ``{ec2_instance_id}`` filled in
    (settings are not changed). Raises :class:`PublicAddressError`."""
    from backend.config import https_origin
    value = str(getattr(_settings(settings), "public_base_url", "") or "").strip()
    if not value:
        raise PublicAddressError("PUBLIC_BASE_URL is not set")
    if EC2_PLACEHOLDER in value:
        instance_id = (fetch or fetch_ec2_instance_id)()
        if not _INSTANCE_ID_RE.match(str(instance_id or "")):
            raise PublicAddressError("EC2 instance metadata gave no instance ID")
        value = value.replace(EC2_PLACEHOLDER, instance_id)
    origin = https_origin(value)
    if not origin:
        raise PublicAddressError("PUBLIC_BASE_URL is not https on a DNS name")
    return origin


def cert_dns_names(certfile: str) -> list:
    """The DNS names of the first certificate in ``certfile`` (its
    subjectAltName, else its common name)."""
    try:
        decoded = ssl._ssl._test_decode_cert(certfile)  # noqa: SLF001 - stdlib, no cryptography dependency
    except (AttributeError, OSError, ssl.SSLError, ValueError) as e:
        raise PublicAddressError(f"the certificate could not be read ({type(e).__name__})") from None
    names = [v for k, v in decoded.get("subjectAltName", ()) if k == "DNS"]
    if not names:
        names = [v for rdn in decoded.get("subject", ()) for k, v in rdn if k == "commonName"]
    return [str(n).lower() for n in names if n]


def name_matches(pattern: str, host: str) -> bool:
    """RFC 6125 matching: exact, or ``*.`` standing for exactly one leftmost label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if not pattern.startswith("*."):
        return pattern == host
    first, _, rest = host.partition(".")
    return bool(first) and rest == pattern[2:]


def tls_name(settings: Any = None, fetch: Optional[Callable[[], str]] = None) -> str:
    """The host name to verify this app's certificate as when connecting to it
    on loopback (a tunnel's originServerName). In order: SSL_SERVER_NAME; the
    PUBLIC_BASE_URL host when the certificate covers it; the certificate's
    first name without a wildcard; ``<instance-id>.<domain>`` for a wildcard
    certificate on EC2 (a Splunk Show box). Raises :class:`PublicAddressError`."""
    from urllib.parse import urlsplit
    s = _settings(settings)
    explicit = str(getattr(s, "ssl_server_name", "") or "").strip().lower()
    if explicit:
        return explicit
    certfile = str(getattr(s, "ssl_certfile", "") or "").strip()
    if not certfile:
        raise PublicAddressError("SSL_CERTFILE is not set")
    names = cert_dns_names(certfile)
    if not names:
        raise PublicAddressError("the certificate names no DNS host; set SSL_SERVER_NAME")
    try:
        host = urlsplit(public_origin(s, fetch)).hostname or ""
    except PublicAddressError:
        host = ""
    if host and any(name_matches(n, host) for n in names):
        return host
    plain = [n for n in names if not n.startswith("*.")]
    if plain:
        return plain[0]
    try:
        candidate = f"{(fetch or fetch_ec2_instance_id)()}.{names[0][2:]}"
    except PublicAddressError:
        candidate = ""
    if candidate and _INSTANCE_ID_RE.match(candidate.split(".", 1)[0]) and name_matches(names[0], candidate):
        return candidate
    raise PublicAddressError(f"no single host name for the wildcard certificate {names[0]}; set SSL_SERVER_NAME")


def _is_local_app_service(service: Any, port: int) -> bool:
    return bool(re.match(rf"^https?://(localhost|127\.0\.0\.1):{port}/?$", str(service or "").strip()))


def rewrite_tunnel_config(path: str, settings: Any = None,
                          fetch: Optional[Callable[[], str]] = None) -> str:
    """Point every ingress rule of a cloudflared ``config.yml`` that targets
    this app (``http(s)://localhost:PORT`` or ``127.0.0.1``) at the scheme the
    app serves. Over https the rule gets ``originRequest.originServerName``
    (the certificate's own name, so cloudflared verifies it); over http that
    key is removed again. Other rules and keys are kept; a file with nothing
    to change is not rewritten (a rewritten one loses its comments). Returns a
    one-line summary. Raises :class:`PublicAddressError`."""
    import os
    import tempfile
    try:
        import yaml
    except ImportError:
        raise PublicAddressError("PyYAML is not installed in this venv") from None
    s = _settings(settings)
    port = int(getattr(s, "port", 8001))
    scheme = local_scheme(s)
    server_name = tls_name(s, fetch) if scheme == "https" else ""
    try:
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        raise PublicAddressError(f"{path} could not be read ({type(e).__name__})") from None
    rules = doc.get("ingress") if isinstance(doc, dict) else None
    if not isinstance(rules, list):
        if scheme == "http":
            return f"{path} has no ingress list: nothing to change for plain http"
        raise PublicAddressError(f"{path} has no ingress list")
    changed = 0
    for rule in rules:
        if not isinstance(rule, dict) or not _is_local_app_service(rule.get("service"), port):
            continue
        before = (rule.get("service"), dict(rule.get("originRequest") or {}))
        rule["service"] = f"{scheme}://localhost:{port}"
        origin_request = dict(rule.get("originRequest") or {})
        if scheme == "https":
            origin_request["originServerName"] = server_name
        else:
            origin_request.pop("originServerName", None)
        if origin_request:
            rule["originRequest"] = origin_request
        else:
            rule.pop("originRequest", None)
        changed += (rule.get("service"), dict(rule.get("originRequest") or {})) != before
    target = f"{scheme}://localhost:{port}" + (f" (originServerName {server_name})" if server_name else "")
    if not changed:
        # Untouched: the file keeps its comments and layout.
        return f"0 ingress rule(s) changed; this app's rules -> {target}"
    text = yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)
    mode = os.stat(path).st_mode & 0o777
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return f"{changed} ingress rule(s) changed; this app's rules -> {target}"


# --------------------------------------------------------------------------- CLI
_USAGE = """usage: python -m backend.public_address COMMAND   (run from the checkout, so .env is read)
  scheme                      http or https: what this app serves (SSL_CERTFILE that loads)
  local-url                   http(s)://127.0.0.1:PORT
  health [--url U] [--timeout S] [--wait S]
                              GET /health on loopback (or U); exit 0 on 200
  origin                      PUBLIC_BASE_URL as an https origin, {ec2_instance_id} filled in
  tls-name                    the name to verify the certificate as (a tunnel's originServerName)
  tunnel-config PATH          match a cloudflared config.yml's rules for this app to its scheme"""


def main(argv: Optional[list] = None) -> int:
    import sys
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(_USAGE)
        return 0 if args else 2
    cmd, rest = args[0], args[1:]

    def opt(name: str, default: str = "") -> str:
        return rest[rest.index(name) + 1] if name in rest and rest.index(name) + 1 < len(rest) else default

    try:
        if cmd == "scheme":
            print(local_scheme())
        elif cmd == "local-url":
            print(local_url())
        elif cmd == "health":
            import time
            deadline = time.monotonic() + float(opt("--wait", "0") or 0)
            while True:
                res = check_health(opt("--url") or None, timeout=float(opt("--timeout", "5") or 5))
                if res["ok"] or time.monotonic() >= deadline:
                    break
                time.sleep(2)
            print(f"health {res['status'] or res['error'] or 'no answer'} {res['version']} at {res['url']}".rstrip())
            return 0 if res["ok"] else 1
        elif cmd == "origin":
            print(public_origin())
        elif cmd == "tls-name":
            print(tls_name())
        elif cmd == "tunnel-config" and rest:
            print(rewrite_tunnel_config(rest[0]))
        else:
            print(_USAGE, file=sys.stderr)
            return 2
    except PublicAddressError as e:
        print(f"public_address {cmd}: {e}", file=sys.stderr)
        return 2
    return 0


def reset() -> None:
    """Back to "never tried" (tests)."""
    with _lock:
        _address.update(state="", detail="")
        _tls.update(state="", detail="")


if __name__ == "__main__":
    raise SystemExit(main())
