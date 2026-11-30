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

For the Settings page it is a speed bump: the `/api/settings*` and `/api/hec/*`
endpoints the page drives stay reachable with the app access key alone (the
chat UI needs some of them). For the AI Trust Console it is the boundary: every
console route checks this cookie itself (`backend/trust_console/guard.py`).
"""
import hashlib
import secrets

from fastapi import Request

from backend.config import settings

# Cookie set after a successful POST /settings-login. Separate from the app
# gate's `md_access`, so unlocking one never unlocks the other.
COOKIE_NAME = "md_settings"
COOKIE_MAX_AGE = 60 * 60 * 12  # 12 hours, matching the app gate's session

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
