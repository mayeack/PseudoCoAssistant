"""Second access gate, in front of the Settings page and the AI Trust Console.

The app-wide `ACCESS_KEY` (`backend/middleware/access_key.py`) lets an audience
into the demo. The settings code keeps that same audience out of
`/settings-ui`, where the provider / HEC / guardrail credentials are edited,
and out of `/trust-console-ui` (docs/trust-console.md). It is a deliberately
separate secret, so handing the room key to a workshop does not hand over
either page.

The code comes only from `SETTINGS_ACCESS_CODE` in `.env`, never from source:
the repository is public. `scripts/settings_code.py` generates one (a random
code, written to `.env`), and the app reads it at start. A host without one
keeps Settings locked: no code unlocks it, and the login page says why.

Since 4.28.0 it is also the boundary for the credential routes behind the
page (docs/settings-code.md): ``require_settings_access`` guards
``PUT /api/settings``, ``PUT /api/settings/integration-creds``,
``PUT /api/settings/provider-creds``, a ``PUT /api/settings/ai-provider`` that
carries credential ``fields``, and every ``/api/hec/*`` route, reads included.
A browser passes with the ``md_settings`` cookie; a script sends the code
itself in the ``X-Settings-Code`` header. The room key alone gets a 403. The
toggles the chat page drives (ai-provider without fields, emit-model,
mcp-thrash, demo-controls, blueprint) and its reads stay on the room key.

On a host with NO Settings code those routes stay on the room key, as they
were before 4.28.0: older Splunk Show boxes have none, and presenter scripts
seed their HEC through this API. The app logs one warning at startup
(``warn_if_unconfigured``).

For the AI Trust Console it is the boundary too: every console route checks
this cookie itself (`backend/trust_console/guard.py`); the header does not open
the console.
"""
import hashlib
import logging
import secrets

from fastapi import HTTPException, Request

from backend.config import settings

logger = logging.getLogger(__name__)

# Cookie set after a successful POST /settings-login. Separate from the app
# gate's `md_access`, so unlocking one never unlocks the other.
COOKIE_NAME = "md_settings"
COOKIE_MAX_AGE = 60 * 60 * 12  # 12 hours, matching the app gate's session

#: Header a script sends the Settings code in (constant-time compare on bytes).
HEADER_NAME = "X-Settings-Code"

#: The 403 a credential route answers without Settings access. It names the
#: header so a presenter script's failure says what to add.
FORBIDDEN_DETAIL = (
    "Settings access required: unlock Settings at /settings-login in this browser, "
    "or send this host's Settings code in the X-Settings-Code header "
    "(presenter scripts read it from PSEUDOCO_SETTINGS_CODE)."
)

#: A shorter SETTINGS_ACCESS_CODE is treated as unset (Settings stays locked).
#: scripts/settings_code.py makes 24-character codes.
MIN_CODE_LENGTH = 12

_COOKIE_CONTEXT = b"pseudoco-assistant-settings\0"


def configured_code() -> str:
    """The settings code this host accepts, or "" when none is usable."""
    code = (settings.settings_access_code or "").strip()
    return code if len(code) >= MIN_CODE_LENGTH else ""


def is_configured() -> bool:
    return bool(configured_code())


def session_token() -> str:
    """Opaque cookie value derived from the code, so the browser never holds it.

    A new code (scripts/settings_code.py) changes it, so every browser that
    unlocked Settings with the old code is locked out again. "" when no code is
    set: then no cookie matches.
    """
    code = configured_code()
    if not code:
        return ""
    return hashlib.sha256(_COOKIE_CONTEXT + code.encode("utf-8")).hexdigest()


def has_settings_access(request: Request) -> bool:
    expected = session_token()
    cookie = request.cookies.get(COOKIE_NAME, "")
    return bool(expected) and bool(cookie) and secrets.compare_digest(
        cookie.encode("utf-8"), expected.encode("utf-8"))


def code_is_valid(code: str) -> bool:
    expected = configured_code()
    return bool(expected) and secrets.compare_digest(
        (code or "").strip().encode("utf-8"), expected.encode("utf-8"))


def header_has_settings_access(request: Request) -> bool:
    """True when the request carries this host's code in ``X-Settings-Code``."""
    headers = getattr(request, "headers", None) or {}
    presented = headers.get(HEADER_NAME, "")
    return bool(presented) and code_is_valid(presented)


def request_has_settings_access(request: Request) -> bool:
    """The md_settings cookie, or the code in the ``X-Settings-Code`` header."""
    return has_settings_access(request) or header_has_settings_access(request)


def credentials_open(request: Request) -> bool:
    """Whether this request may use the credential routes: always on a host
    without a Settings code (the routes stay on the room key there), else only
    with Settings access."""
    return not is_configured() or request_has_settings_access(request)


def require_settings_access(request: Request) -> None:
    """FastAPI dependency for the credential routes: 403 without Settings
    access on a host that has a Settings code; a no-op on one without."""
    if not credentials_open(request):
        raise HTTPException(status_code=403, detail=FORBIDDEN_DETAIL)


def warn_if_unconfigured() -> bool:
    """Log once (at startup) that the credential routes are on the room key
    because this host has no usable Settings code. Returns True if it warned."""
    if is_configured():
        return False
    logger.warning(
        "No usable SETTINGS_ACCESS_CODE on this host: the credential routes "
        "(PUT /api/settings, /api/settings/integration-creds, /api/settings/provider-creds, "
        "/api/hec/*) stay on the room access key. Run scripts/settings_code.py to set one."
    )
    return True
