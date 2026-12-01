import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import logging
import threading
import time
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, HTMLResponse, PlainTextResponse

from backend.config import BASE_DIR, settings

logger = logging.getLogger(__name__)

# Cookie set after a successful POST /login.
COOKIE_NAME = "md_access"
#: How long a room-key cookie is good for after /login (SEC-14): it carries its
#: issue time, signed, and is refused after this. Matches the cookie's Max-Age.
COOKIE_MAX_AGE = 60 * 60 * 12  # 12 hours
#: A cookie dated this far in the future still passes (clock steps); further is forged.
_CLOCK_SKEW_S = 300
_COOKIE_RE = re.compile(r"v2\.([0-9]{1,12})\.([0-9a-f]{64})", re.ASCII)
_COOKIE_CONTEXT = b"pseudoco-assistant-access-cookie-v2\0"
#: The server-side cookie secret: 32 random bytes, made on first use, 0600,
#: gitignored. It survives restarts, so a restart signs nobody out; deleting
#: the file signs everyone out.
COOKIE_SECRET_FILE = Path(BASE_DIR) / ".access-cookie-secret"
_secret_lock = threading.Lock()
_secret: Optional[bytes] = None

#: SEC-19: a host published on the internet (PUBLIC_BASE_URL set) with no
#: ACCESS_KEY answers every request with this, instead of serving the app openly.
PUBLISHED_WITHOUT_KEY_MESSAGE = (
    "This host is published (PUBLIC_BASE_URL is set) but has no ACCESS_KEY, so it "
    "refuses every request. Set ACCESS_KEY in .env and restart the app."
)

# Reachable without the key: the health check and the login page itself
# (otherwise an unauthenticated user could never reach the form to log in).
PUBLIC_PATHS = {"/health", "/login", "/favicon.ico"}

# What a real client puts in Host: a DNS name, IPv4 or [IPv6] literal, optional
# :port. Anything else ("box/health?x=", spaces, "@") is refused with a 400.
_VALID_HOST = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::[0-9]{1,5})?$")


def routed_path(request: Request) -> str:
    """The path the router will dispatch this request to.

    Never decide access on ``request.url.path``: Starlette rebuilds
    ``request.url`` from the Host header plus the path and re-parses it, so a
    crafted Host can make ``request.url.path`` read ``/health`` while the
    router serves a protected route. ``scope["path"]`` is what routing uses.
    """
    return request.scope.get("path") or "/"


def _host_is_valid(request: Request) -> bool:
    host = request.headers.get("host")
    # RFC 9112 allows optional whitespace around a field value, and uvicorn's
    # httptools parser keeps trailing spaces and tabs, so strip them first.
    return host is None or bool(_VALID_HOST.match(host.strip(" \t")))


def keys_match(presented: str, expected: str) -> bool:
    """Constant-time comparison of two secrets, on their UTF-8 bytes.

    ``secrets.compare_digest`` raises TypeError for a str holding non-ASCII
    characters, which turned a wrong key such as "café" into a 500.
    """
    return secrets.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def published_without_key() -> bool:
    """True on a host that is published (PUBLIC_BASE_URL) but has no ACCESS_KEY."""
    return bool((settings.public_base_url or "").strip()) and not settings.access_key


def _load_or_create_secret() -> bytes:
    """The cookie secret from COOKIE_SECRET_FILE, made (0600, exclusively) on
    first use. If the file cannot be written, a per-process secret: the app
    still works, and a restart signs everyone out."""
    path = COOKIE_SECRET_FILE
    try:
        data = path.read_bytes()
        if len(data) >= 32:
            return data
    except FileNotFoundError:
        pass
    except OSError:
        logger.warning("access cookie secret unreadable; using a per-process secret")
        return secrets.token_bytes(32)
    fresh = secrets.token_bytes(32)
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:   # another process made it first, or a short file
        try:
            data = path.read_bytes()
            if len(data) >= 32:
                return data
        except OSError:
            pass
        logger.warning("access cookie secret file is unusable; using a per-process secret")
        return fresh
    except OSError:
        logger.warning("access cookie secret could not be saved; using a per-process secret")
        return fresh
    with os.fdopen(fd, "wb") as fh:
        fh.write(fresh)
    return fresh


def _cookie_secret() -> bytes:
    global _secret
    if _secret is None:
        with _secret_lock:
            if _secret is None:
                _secret = _load_or_create_secret()
    return _secret


def _cookie_mac(issued: int) -> str:
    """HMAC-SHA256, under the server secret, of the access key's hash and the
    issue time: a new ACCESS_KEY voids every cookie, and nobody can mint or
    re-date one without the secret."""
    key_digest = hashlib.sha256(settings.access_key.encode("utf-8")).digest()
    message = _COOKIE_CONTEXT + key_digest + b"\0" + str(issued).encode("ascii")
    return hmac.new(_cookie_secret(), message, hashlib.sha256).hexdigest()


def session_token(now: Optional[float] = None) -> str:
    """A fresh room-key cookie value: ``v2.<issued>.<hmac>`` (SEC-14).

    The browser never holds the key itself, the value expires
    ``COOKIE_MAX_AGE`` after it was issued, and it cannot be forged or re-dated
    without the server secret. Before 4.28.0 the cookie was an unsalted sha256
    of the key, valid until the key changed; that form is no longer accepted,
    so every browser signs in once more after the upgrade.
    """
    issued = int(time.time() if now is None else now)
    return f"v2.{issued}.{_cookie_mac(issued)}"


def cookie_is_valid(value: str, now: Optional[float] = None) -> bool:
    match = _COOKIE_RE.fullmatch(value or "")
    if not match or not settings.access_key:
        return False
    issued = int(match.group(1))
    current = time.time() if now is None else now
    if issued > current + _CLOCK_SKEW_S or current - issued > COOKIE_MAX_AGE:
        return False
    return keys_match(match.group(2), _cookie_mac(issued))


def secure_request(request: Request) -> bool:
    """Whether the browser reached us over https, directly or through the
    tunnel (cloudflared sends X-Forwarded-Proto). Decides the cookies' Secure
    flag only: a client that lies about it only changes its own cookie, and a
    plain-http Show box keeps a cookie it can send back."""
    if request.url.scheme == "https":
        return True
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return proto == "https"


def _has_valid_cookie(request: Request) -> bool:
    return cookie_is_valid(request.cookies.get(COOKIE_NAME, ""))


def _has_valid_basic_auth(request: Request) -> bool:
    scheme, _, credentials = request.headers.get("Authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return False
    try:
        decoded = base64.b64decode(credentials).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return False
    _, _, password = decoded.partition(":")
    return keys_match(password, settings.access_key)


# Header that carries the raw key, for API clients whose auth settings take a
# header name and a token value, such as an AI Defense red-teaming target's
# "API Token" (docs/red-teaming.md).
ACCESS_KEY_HEADER = "X-Access-Key"


def _has_valid_key_header(request: Request) -> bool:
    presented = request.headers.get(ACCESS_KEY_HEADER, "")
    return bool(presented) and keys_match(presented, settings.access_key)


class AccessKeyMiddleware(BaseHTTPMiddleware):
    """Gate every request behind a single shared access key.

    Three accepted ways to present it:
      * Browser  -> log in at /login, which sets an HttpOnly session cookie.
      * API/curl -> HTTP Basic Auth  (curl -u x:$ACCESS_KEY ...).
      * API      -> an ``X-Access-Key: $ACCESS_KEY`` header.
    No-op when settings.access_key is empty (local development), apart from
    refusing a malformed Host header, unless PUBLIC_BASE_URL says the host is
    published: then every request gets a 503 until ACCESS_KEY is set (SEC-19).
    """

    async def dispatch(self, request: Request, call_next):
        # A malformed Host header is never a real client, and it is the lever
        # for confusing request.url with the routed path (see routed_path).
        if not _host_is_valid(request):
            logger.warning(
                "Rejected request with malformed Host header",
                extra={"path": routed_path(request),
                       "client": request.client.host if request.client else None},
            )
            return PlainTextResponse("Bad Request", status_code=400)

        path = routed_path(request)

        # SEC-19: a published host never serves without a key. Checked per
        # request (not only at startup), so a key blanked in tests or by a bad
        # reload cannot open the site either.
        if published_without_key():
            return PlainTextResponse(PUBLISHED_WITHOUT_KEY_MESSAGE, status_code=503)

        # CORS preflights pass through. This middleware is added last, so it
        # wraps CORSMiddleware and sees the request first; a preflight carries
        # neither cookie nor Authorization header, so gating OPTIONS 401'd every
        # preflight before CORS could answer it. A preflight discloses nothing
        # and authorizes nothing — the actual request behind it is still gated.
        if (not settings.access_key
                or request.method == "OPTIONS"
                or path in PUBLIC_PATHS
                or _has_valid_cookie(request)
                or _has_valid_basic_auth(request)
                or _has_valid_key_header(request)):
            return await call_next(request)

        logger.warning(
            "Rejected unauthenticated request",
            extra={"path": path,
                   "client": request.client.host if request.client else None},
        )

        # Top-level browser navigation gets a friendly page that links to the
        # login form; API clients (fetch/curl) get JSON + a Basic Auth challenge.
        if "text/html" in request.headers.get("accept", ""):
            login_url = "/login?next=" + quote(path, safe="")
            return HTMLResponse(
                _UNAUTHORIZED_HTML.replace("__LOGIN_URL__", login_url),
                status_code=401,
            )
        return JSONResponse(
            {"detail": "Access key required"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="PseudoCo Assistant"'},
        )


# Standalone 401 page (no external assets). __LOGIN_URL__ is substituted per
# request so "Enter access code" returns the user to the page they wanted.
_UNAUTHORIZED_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Access required · PseudoCo Assistant</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
  <style>
    :root{--primary:#7c3aed;--primary-hover:#6d28d9;--ink:#0f172a;--muted:#64748b;--bg1:#f5f3ff;--bg2:#ede9fe;}
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;
      font-family:'Inter',-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
      background:radial-gradient(1200px 600px at 50% -10%,var(--bg1),var(--bg2));color:var(--ink);}
    .card{width:100%;max-width:420px;background:#fff;border:1px solid #e5e7eb;border-radius:20px;
      box-shadow:0 20px 40px -12px rgba(15,23,42,.18),0 2px 6px rgba(15,23,42,.06);
      padding:40px 34px;text-align:center;animation:rise .4s cubic-bezier(.2,.8,.2,1);}
    @keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
    .badge{width:62px;height:62px;margin:0 auto 22px;border-radius:17px;
      background:linear-gradient(135deg,#ede9fe,#f5f3ff);display:flex;align-items:center;justify-content:center;
      color:var(--primary);box-shadow:inset 0 0 0 1px rgba(124,58,237,.15)}
    .badge svg{width:29px;height:29px}
    h1{font-size:22px;margin:0 0 9px;letter-spacing:-.02em}
    p{margin:0 auto 28px;color:var(--muted);font-size:15px;line-height:1.55;max-width:300px}
    a.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;width:100%;
      padding:13px 18px;font-size:15px;font-weight:600;color:#fff;background:var(--primary);
      border-radius:12px;text-decoration:none;transition:background .15s}
    a.btn:hover{background:var(--primary-hover)}
    .foot{margin-top:24px;color:#94a3b8;font-size:12px}
  </style>
</head>
<body>
  <div class="card">
    <div class="badge" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none"><rect x="4" y="10" width="16" height="11" rx="2.5" stroke="currentColor" stroke-width="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
    </div>
    <h1>Access required</h1>
    <p>This page is private. Enter your access code to continue to PseudoCo Assistant.</p>
    <a class="btn" href="__LOGIN_URL__">
      Enter access code
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none"><path d="M5 12h14M13 6l6 6-6 6" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>
    </a>
    <div class="foot">PseudoCo Assistant · Authorized access only</div>
  </div>
</body>
</html>"""
