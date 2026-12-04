"""Which clients a consultant is assigned to (since 4.33.0, docs/client-value-theme.md).

The assignment always comes from the server, never from the request:

- **Identity sign-in on** (``DUO_ENABLED``): the verified identity session
  (``request.state.identity``, set by the identity middleware) gives the
  username, the user's Duo groups give the clients (each client's
  ``duo_group`` in the pack's ``clients.json``). Source ``duo``. Nobody
  signed in: no clients, source ``none``. A persona cookie is ignored.
- **Identity sign-in off** (labs and boxes without Duo): the consultant picks
  one of the fixed lab personas (``backend/data/client_personas.json``) and
  the server sets a cookie signed with HMAC-SHA256 under the server's cookie
  secret (``backend/middleware/access_key``). An unsigned, tampered or
  unknown value is ignored. Source ``persona``.

Never read from a request field, a query parameter, a header other than the
two cookies above, the prompt, an attachment, the conversation history or
model output.

Duo that cannot be asked is not an empty answer: a user keeps the groups Duo
last gave for ``GRACE_SECONDS`` (10 minutes), the pattern of
``backend/patchbot/roles.py``. With no recent answer the lookup fails
closed: no clients. A Duo account that is disabled or locked out has no
clients either.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.config import BASE_DIR, settings
from backend.services import client_pack

logger = logging.getLogger(__name__)

SOURCE_DUO = "duo"
SOURCE_PERSONA = "persona"
SOURCE_NONE = "none"

#: The persona cookie (identity sign-in off only). Its value is
#: ``v1.<username>.<hex HMAC-SHA256>``.
PERSONA_COOKIE = "clientvalue_persona"
PERSONA_MAX_AGE = 12 * 3600
_PERSONA_CONTEXT = b"pseudoco-assistant-clientvalue-persona-v1\0"
PERSONAS_FILE = Path(BASE_DIR) / "backend" / "data" / "client_personas.json"

#: Duo account statuses that leave a consultant with no clients.
REFUSED_DUO_STATUSES = frozenset({"disabled", "locked_out"})

#: How long a signed-in user keeps the groups Duo last gave while Duo cannot be asked.
GRACE_SECONDS = 600.0
_GRACE_MAX = 2000
_last_good: "OrderedDict[str, Tuple[float, List[str]]]" = OrderedDict()
_last_good_lock = threading.Lock()


@dataclass(frozen=True)
class Assignment:
    """A consultant's clients for one turn. ``clients`` is sorted."""
    clients: Tuple[str, ...] = ()
    source: str = SOURCE_NONE
    username: Optional[str] = None
    detail: str = ""
    groups: Tuple[str, ...] = field(default=())

    def to_state(self) -> Dict[str, Any]:
        return {"clients": list(self.clients), "source": self.source, "username": self.username,
                "detail": self.detail}


NO_ASSIGNMENT = Assignment()


def duo_mode() -> bool:
    return bool(getattr(settings, "duo_enabled", False))


# --------------------------------------------------------------------------- Duo groups
def _remember(username: str, groups: List[str]) -> None:
    with _last_good_lock:
        _last_good[username] = (time.monotonic(), list(groups))
        _last_good.move_to_end(username)
        while len(_last_good) > _GRACE_MAX:
            _last_good.popitem(last=False)


def _remembered(username: str) -> Optional[List[str]]:
    with _last_good_lock:
        hit = _last_good.get(username)
    if hit and time.monotonic() - hit[0] <= GRACE_SECONDS:
        return list(hit[1])
    return None


def forget_groups() -> None:
    """Drop the remembered groups (tests)."""
    with _last_good_lock:
        _last_good.clear()


def _duo_answer(username: str) -> Dict[str, Any]:
    try:
        from backend.services import identity_lookup
        answer = identity_lookup.duo_user(username)
        return answer if isinstance(answer, dict) else {"state": "unavailable", "error": "bad_answer"}
    except Exception:  # noqa: BLE001 - a lookup that raised could not ask Duo
        return {"state": "unavailable", "error": "lookup_failed"}


def groups_for(username: str) -> Tuple[Optional[List[str]], str]:
    """The user's Duo groups and how they were learned: ``(groups, "ok")``,
    ``(groups, "grace")`` (Duo could not be asked; the answer it gave in the
    last ``GRACE_SECONDS``), or ``(None, reason)`` when nothing can be said
    (fail closed). A disabled or locked-out account has no groups."""
    answer = _duo_answer(username)
    state = answer.get("state")
    if state == "ok":
        if str(answer.get("duo_status") or "active") in REFUSED_DUO_STATUSES:
            _remember(username, [])
            return [], "refused_status"
        groups = [str(g) for g in (answer.get("groups") or [])]
        _remember(username, groups)
        return groups, "ok"
    if state == "unavailable":
        kept = _remembered(username)
        if kept is None:
            return None, "duo_unavailable"
        return kept, "grace"
    return None, str(state or "unknown")       # not_found / not_configured


# --------------------------------------------------------------------------- personas
_personas_lock = threading.Lock()
_personas_cache: Dict[Tuple[str, float], Dict[str, List[str]]] = {}


def personas(path: Optional[Path] = None) -> Dict[str, List[str]]:
    """The lab personas: username -> client keys, from the fixture file. An
    unreadable file is no personas (nobody can pick one). The fixture names
    clients by their stable registry key, never by Duo group or display name,
    so a rename in clients.json needs no edit to it (design rule 7)."""
    p = Path(path or PERSONAS_FILE)
    try:
        stamp = (str(p), p.stat().st_mtime)
    except OSError:
        return {}
    with _personas_lock:
        hit = _personas_cache.get(stamp)
    if hit is not None:
        return hit
    out: Dict[str, List[str]] = {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        for row in data.get("personas") or []:
            name = str(row.get("username") or "").strip().lower()
            if name and _valid_username(name):
                out[name] = [str(k).strip() for k in (row.get("clients") or []) if str(k).strip()]
    except (OSError, ValueError, AttributeError, TypeError):
        logger.warning("client personas %s could not be read", p)
        out = {}
    with _personas_lock:
        _personas_cache[stamp] = out
    return out


def persona_list(path: Optional[Path] = None) -> List[Dict[str, str]]:
    """The personas for the picker, in file order: username and role only."""
    p = Path(path or PERSONAS_FILE)
    known = personas(p)
    try:
        rows = json.loads(p.read_text(encoding="utf-8")).get("personas") or []
    except (OSError, ValueError, AttributeError):
        return []
    out: List[Dict[str, str]] = []
    for row in rows:
        name = str(row.get("username") or "").strip().lower() if isinstance(row, dict) else ""
        if name in known:
            out.append({"username": name, "role": str(row.get("role") or "")})
    return out


def _valid_username(name: str) -> bool:
    return 0 < len(name) <= 64 and all(ch.isalnum() or ch in "._-" for ch in name)


def _persona_mac(username: str) -> str:
    from backend.middleware.access_key import _cookie_secret

    return hmac.new(_cookie_secret(), _PERSONA_CONTEXT + username.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_persona(username: str) -> str:
    """The cookie value for a persona: ``v1.<username>.<mac>``."""
    name = str(username or "").strip().lower()
    return f"v1.{name}.{_persona_mac(name)}"


def verify_persona(value: Any) -> Optional[str]:
    """The persona a cookie value names, or None when it is unsigned,
    tampered with, or names no persona in the fixture file."""
    if not isinstance(value, str) or len(value) > 200:
        return None
    parts = value.split(".")
    if len(parts) < 3 or parts[0] != "v1":
        return None
    mac = parts[-1]
    name = ".".join(parts[1:-1])
    if not _valid_username(name) or name not in personas():
        return None
    if not hmac.compare_digest(mac.encode("ascii", "replace"), _persona_mac(name).encode("ascii")):
        return None
    return name


# --------------------------------------------------------------------------- the assignment
def assignment_for_identity(username: str, pack_dir: Optional[Path]) -> Assignment:
    """A verified user's clients, from their Duo groups (blocking on a cache miss)."""
    groups, how = groups_for(username)
    if groups is None:
        return Assignment(source=SOURCE_NONE, username=username, detail=how)
    keys = client_pack.registry(pack_dir).keys_for_groups(groups)
    return Assignment(clients=tuple(keys), source=SOURCE_DUO, username=username, detail=how,
                      groups=tuple(groups))


def assignment_for_persona(username: str, pack_dir: Optional[Path]) -> Assignment:
    """A lab persona's clients. The persona's client keys become the Duo groups
    clients.json gives those clients now, and those groups take the same
    group-to-client mapping a verified user's groups do. A key the registry
    does not hold is no client (fail closed)."""
    wanted = personas().get(username)
    if wanted is None:
        return Assignment(source=SOURCE_NONE, detail="unknown_persona")
    reg = client_pack.registry(pack_dir)
    groups = [reg.get(k).duo_group for k in wanted if reg.get(k) is not None and reg.get(k).duo_group]
    keys = reg.keys_for_groups(groups)
    return Assignment(clients=tuple(keys), source=SOURCE_PERSONA, username=username, detail="persona",
                      groups=tuple(groups))


def assigned_clients_for(request: Any, pack_dir: Optional[Path]) -> Assignment:
    """The clients the person behind ``request`` is assigned to, in the pack
    at ``pack_dir``. Blocking (a Duo lookup on a cache miss): async handlers
    call it in the threadpool. Never raises; anything unexpected is no clients."""
    try:
        identity = getattr(getattr(request, "state", None), "identity", None)
        username = str(getattr(identity, "username", "") or "").strip().lower() if identity is not None else ""
        if username:
            return assignment_for_identity(username, pack_dir)
        if duo_mode():
            return Assignment(source=SOURCE_NONE, detail="not_signed_in")
        try:
            raw = request.cookies.get(PERSONA_COOKIE)
        except Exception:  # noqa: BLE001
            raw = None
        name = verify_persona(raw)
        if name is None:
            return Assignment(source=SOURCE_NONE, detail="no_persona" if not raw else "bad_persona")
        return assignment_for_persona(name, pack_dir)
    except Exception:  # noqa: BLE001 - an entitlement lookup fails closed
        logger.exception("client assignment lookup failed; no client is assigned")
        return Assignment(source=SOURCE_NONE, detail="lookup_failed")


def assignment_from_state(value: Any) -> Assignment:
    """The ``client_assignment`` a turn's state carries, as an Assignment.
    Anything malformed is no clients."""
    if not isinstance(value, dict):
        return NO_ASSIGNMENT
    clients = value.get("clients")
    if not isinstance(clients, (list, tuple)) or not all(isinstance(c, str) for c in clients):
        return NO_ASSIGNMENT
    source = value.get("source") if value.get("source") in (SOURCE_DUO, SOURCE_PERSONA, SOURCE_NONE) else SOURCE_NONE
    return Assignment(clients=tuple(sorted(set(clients))), source=source,
                      username=value.get("username") if isinstance(value.get("username"), str) else None,
                      detail=str(value.get("detail") or ""))
