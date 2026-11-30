"""Keeps the AI Trust Console to browsers that unlocked Settings.

The console issues real Duo passcodes, starts real sign-ins and sets the
workshop code, so the room access key is not enough: every attendee holds it.
Since 4.26.0 the console is part of the live app, reachable wherever the app
is (this computer's browser and the public URL alike), behind the Settings
code: every request must carry the Settings cookie
(``backend/middleware/settings_gate.py``), which only the host's own
``SETTINGS_ACCESS_CODE`` sets. There is no built-in code, so a host without one
has no way in. (Up to 4.25.0 the rule was this computer's own browser only.)

In order, every console request needs:

- a console on this host: the switch is on and the tools folder is there.
  Otherwise the page and every route answer the 404 an unknown path gets;
- the Settings unlock. The page sends a browser without it to
  ``/settings-login``, and the API answers 403;
- for the API, the per-launch token the page carries (another site cannot
  read it) and, when the browser sends an ``Origin``, the page's own origin.

The room access key stays the outer gate in front of all of it.
"""
from __future__ import annotations

import secrets
from typing import Optional
from urllib.parse import quote, urlsplit

from fastapi import HTTPException, Request

from backend.config import settings
from backend.middleware import settings_gate

TOKEN_HEADER = "X-Console-Token"
PAGE_PATH = "/trust-console-ui"
SETTINGS_LOCKED = "Settings is locked: unlock Settings, then reload this page"

# One token per app process, embedded in the page when it is served.
_TOKEN = secrets.token_urlsafe(24)


def token() -> str:
    return _TOKEN


def origin_ok(origin: Optional[str], host: Optional[str]) -> bool:
    """No Origin (a same-origin GET), or exactly the origin of the host serving the page."""
    if not origin:
        return True
    parts = urlsplit(origin.strip().lower())
    return parts.scheme in ("http", "https") and bool(host) and parts.netloc == host.strip().lower()


def installed() -> bool:
    """The switch is on and this host has a console to serve."""
    if not settings.trust_console_enabled:
        return False
    from backend.trust_console import engine

    return not engine.get().unavailable_reason()


def reachable(request: Optional[Request]) -> bool:
    """Whether this browser may open the console: what server-info tells the page menus."""
    if request is None or not settings_gate.has_settings_access(request):
        return False
    return installed()


def require_page(request: Request) -> None:
    """The page itself: 404 without a console, the Settings login without the unlock."""
    if not installed():
        raise HTTPException(status_code=404, detail="Not Found")
    if not settings_gate.has_settings_access(request):
        raise HTTPException(status_code=303, detail="unlock Settings first",
                            headers={"Location": f"/settings-login?next={quote(PAGE_PATH, safe='')}"})


def require_api(request: Request) -> None:
    """Every console API route: a console, the Settings unlock, the page's token, its own Origin."""
    if not installed():
        raise HTTPException(status_code=404, detail="Not Found")
    if not settings_gate.has_settings_access(request):
        raise HTTPException(status_code=403, detail=SETTINGS_LOCKED)
    presented = request.headers.get(TOKEN_HEADER, "")
    if not secrets.compare_digest(presented.encode("utf-8"), _TOKEN.encode("utf-8")):
        raise HTTPException(status_code=403, detail="missing or stale console token: reload the page")
    if not origin_ok(request.headers.get("origin"), request.headers.get("host")):
        raise HTTPException(status_code=403, detail="cross-origin request refused")
