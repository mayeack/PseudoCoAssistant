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
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # A passphrase-protected key fails here rather than prompting on a terminal.
        ctx.load_cert_chain(certfile, keyfile, password=lambda: b"")
    except (OSError, ssl.SSLError, ValueError) as e:
        detail = _short(f"{type(e).__name__}: {getattr(e, 'strerror', None) or getattr(e, 'reason', None) or e}")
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


def reset() -> None:
    """Back to "never tried" (tests)."""
    with _lock:
        _address.update(state="", detail="")
        _tls.update(state="", detail="")
