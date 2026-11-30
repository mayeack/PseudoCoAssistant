"""Keeps the AI Trust Console to this computer's own browser.

The console issues real Duo passcodes and starts real sign-ins, so the room
access key is not enough: every attendee holds it, and the app is also served
through a public tunnel. The standalone console had its own listener on
127.0.0.1. Inside the app it shares the listener the tunnel forwards to, so
each request has to prove it did not come through a proxy:

- the peer address is loopback;
- the ``Host`` header is ``localhost`` or ``127.0.0.1`` on the port this
  process listens on (a tunnel sends its public name, and a DNS-rebinding page
  sends the attacker's);
- no forwarding header is present (cloudflared and every reverse proxy add at
  least one, and a client behind them cannot remove it).

All three must hold. A request that fails gets the same 404 an unknown path
gets, so the console is not advertised to the room. A local request then needs
the per-launch token the page carries (another site cannot read it) and, when
the browser sends an ``Origin``, a local one.
"""
from __future__ import annotations

import secrets
from typing import Mapping, Optional, Set

from fastapi import HTTPException, Request

from backend.config import settings

LOOPBACK = frozenset({"127.0.0.1", "::1"})
LOCAL_NAMES = ("127.0.0.1", "localhost", "[::1]")
# Any one of these means a proxy handled the request. cloudflared sets
# Cf-Connecting-Ip, Cf-Ray, Cdn-Loop and X-Forwarded-For/-Proto on every request.
PROXY_HEADERS = ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
                 "x-real-ip", "true-client-ip", "via", "cdn-loop", "cf-connecting-ip", "cf-connecting-ipv6",
                 "cf-ray", "cf-visitor", "cf-ipcountry", "cf-warp-tag-id")
TOKEN_HEADER = "X-Console-Token"

# One token per app process, embedded in the page when it is served.
_TOKEN = secrets.token_urlsafe(24)


def token() -> str:
    return _TOKEN


def allowed_hosts(port: int) -> Set[str]:
    hosts = {f"{name}:{port}" for name in LOCAL_NAMES}
    if port == 80:
        hosts |= set(LOCAL_NAMES)
    return hosts


def is_local(client_host: Optional[str], headers: Mapping[str, str], port: int) -> bool:
    """True only for a request this computer's own browser sent straight to the app."""
    if client_host not in LOOPBACK:
        return False
    if (headers.get("host") or "").lower() not in allowed_hosts(port):
        return False
    return not any(h in headers for h in PROXY_HEADERS)


def origin_ok(origin: Optional[str], port: int) -> bool:
    return not origin or origin.lower() in {f"http://{h}" for h in allowed_hosts(port)}


def _port(request: Request) -> int:
    server = request.scope.get("server")
    return int(server[1]) if server and server[1] else int(settings.port)


def _client_host(request: Request) -> Optional[str]:
    return request.client.host if request.client else None


def installed() -> bool:
    """The switch is on and this host has a console to serve."""
    if not settings.trust_console_enabled:
        return False
    from backend.trust_console import engine

    return not engine.get().unavailable_reason()


def reachable(request: Optional[Request]) -> bool:
    """Whether this request may open the console: what server-info tells the page menus."""
    if request is None or not is_local(_client_host(request), request.headers, _port(request)):
        return False
    return installed()


def require_page(request: Request) -> None:
    """The page itself: local or 404."""
    if not reachable(request):
        raise HTTPException(status_code=404, detail="Not Found")


def require_api(request: Request) -> None:
    """Every console API route: local or 404, then the page's token and a local Origin."""
    require_page(request)
    presented = request.headers.get(TOKEN_HEADER, "")
    if not secrets.compare_digest(presented.encode("utf-8"), _TOKEN.encode("utf-8")):
        raise HTTPException(status_code=403, detail="missing or stale console token: reload the page")
    if not origin_ok(request.headers.get("origin"), _port(request)):
        raise HTTPException(status_code=403, detail="cross-origin request refused")
