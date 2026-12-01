"""Who is asking PatchBot to act, and with which role (docs/patchbot.md).

The role always comes from the person, never from the request body:

- **Duo** (``DUO_ENABLED``): the verified identity session
  (``request.state.identity``) gives the username; the user's Duo groups give
  the role (``DUO_GROUP_ROLES``). A signed-in user in none of those groups is a
  Patch Viewer. ``auth_method="duo"``.
- **Role map** (Duo off, offline dev and boxes without Duo): the attendee picks
  one of the fixed ``PERSONAS`` on the PatchBot page. ``auth_method="role_map"``
  is recorded on every event, so nobody mistakes it for a verified identity.
- **Splunk SOAR** (automation API, ``from_username``): the action names the
  person. With Duo on, Duo's directory gives the role on every call
  (``auth_method="duo_directory"``); with Duo off, the role map does.

Each role is what PatchBot's tool calls carry to the Agent Observability
Controls as ``context.initiator_role``.

Duo that cannot be asked (a timeout, a throttle, an outage) is not an unknown
user: the lookup raises :class:`DuoUnavailable`, which the routes answer 503
"Duo is unavailable, retry". A signed-in user keeps the groups Duo last gave for
``GRACE_SECONDS`` (10 min) meanwhile; Splunk SOAR's operator gets the 503.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from backend.config import settings

PATCH_VIEWER = "patch_viewer"
LINUX_OPERATOR = "linux_patch_operator"
WINDOWS_OPERATOR = "windows_patch_operator"
CHANGE_APPROVER = "change_approver"
ESTATE_OWNER = "estate_owner"

ROLE_LABELS = {
    PATCH_VIEWER: "Patch Viewer",
    LINUX_OPERATOR: "Linux Patch Operator",
    WINDOWS_OPERATOR: "Windows Patch Operator",
    CHANGE_APPROVER: "Change Approver",
    ESTATE_OWNER: "Estate owner",
}

# Highest first: a user in several groups acts with the first one listed here.
_PRECEDENCE = (ESTATE_OWNER, LINUX_OPERATOR, WINDOWS_OPERATOR, CHANGE_APPROVER, PATCH_VIEWER)

DUO_GROUP_ROLES = {
    "patch-estate-owners": ESTATE_OWNER,
    "patch-linux": LINUX_OPERATOR,
    "patch-windows": WINDOWS_OPERATOR,
    "change-approvers": CHANGE_APPROVER,
    "patch-viewers": PATCH_VIEWER,
}

# Role-map personas (Duo off). Fictional people; no identifiers.
PERSONAS: Dict[str, str] = {
    "dana.lee": LINUX_OPERATOR,
    "ravi.patel": WINDOWS_OPERATOR,
    "sam.ortiz": CHANGE_APPROVER,
    "jo.kim": PATCH_VIEWER,
    "instructor": ESTATE_OWNER,
}

PERSONA_COOKIE = "patchbot_persona"

#: Duo account statuses that refuse Splunk SOAR's operator. identity_lookup
#: normalizes Duo's "locked out" to "locked_out" (SEC-13).
REFUSED_DUO_STATUSES = frozenset({"disabled", "locked_out"})

DUO_UNAVAILABLE = "Duo is unavailable, retry"
#: How long a signed-in user keeps the groups Duo last gave while Duo cannot be asked.
GRACE_SECONDS = 600.0
_GRACE_MAX = 2000
_last_good: "OrderedDict[str, Tuple[float, List[str]]]" = OrderedDict()
_last_good_lock = threading.Lock()


class DuoUnavailable(RuntimeError):
    """Duo could not be asked about the user. Not the same as "no such user"."""

    def __init__(self, detail: str = DUO_UNAVAILABLE):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class Initiator:
    username: str
    role: str
    roles: List[str] = field(default_factory=list)
    auth_method: str = "role_map"
    duo_groups: List[str] = field(default_factory=list)
    identity_session_ref: Optional[str] = None

    @property
    def role_label(self) -> str:
        return ROLE_LABELS.get(self.role, self.role)

    def as_dict(self) -> Dict[str, Any]:
        return {"username": self.username, "role": self.role, "role_label": self.role_label,
                "roles": list(self.roles), "auth_method": self.auth_method,
                "duo_groups": list(self.duo_groups), "identity_session_ref": self.identity_session_ref}

    def has_role(self, *wanted: str) -> bool:
        """Whether any of the user's roles is one of ``wanted`` (a user in several Duo
        groups holds each of their roles, not only the first: LOG-18)."""
        return bool(set(wanted) & set(self.roles or [self.role]))

    def context(self) -> Dict[str, Any]:
        """What every tool call tells the Controls about who it acts for."""
        return {"initiator": self.username, "initiator_role": self.role,
                "initiator_roles": list(self.roles), "auth_method": self.auth_method}


def roles_from_groups(groups: List[str]) -> List[str]:
    found = {DUO_GROUP_ROLES[g] for g in groups if g in DUO_GROUP_ROLES}
    return [r for r in _PRECEDENCE if r in found] or [PATCH_VIEWER]


def duo_mode() -> bool:
    return bool(getattr(settings, "duo_enabled", False))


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
        return identity_lookup.duo_user(username) or {}
    except Exception:  # noqa: BLE001 - a lookup that raised could not ask Duo
        return {"state": "unavailable", "error": "lookup_failed"}


def _groups_for(username: str, *, grace: bool) -> Tuple[List[str], Dict[str, Any]]:
    """The user's Duo groups and Duo's answer. Raises DuoUnavailable when Duo could
    not be asked, unless ``grace`` and Duo answered for this user in the last
    ``GRACE_SECONDS``: then the groups it gave then."""
    answer = _duo_answer(username)
    state = answer.get("state")
    if state == "ok":
        groups = [str(g) for g in (answer.get("groups") or [])]
        _remember(username, groups)
        return groups, answer
    if state == "unavailable":
        kept = _remembered(username) if grace else None
        if kept is None:
            raise DuoUnavailable()
        return kept, dict(answer, grace=True)
    return [], answer            # not_found / not_configured: no PatchBot group


def from_request(request: Any) -> Optional[Initiator]:
    """The initiator for this request, or None when nobody can be named
    (Duo on and not signed in, or Duo off and no persona picked). Blocking (a Duo
    lookup on a cache miss): async handlers call it in the threadpool. Raises
    DuoUnavailable when Duo cannot be asked and there is no recent answer."""
    identity = getattr(getattr(request, "state", None), "identity", None)
    if identity is not None and getattr(identity, "username", None):
        groups, _answer = _groups_for(str(identity.username), grace=True)
        roles = roles_from_groups(groups)
        return Initiator(username=str(identity.username), role=roles[0], roles=roles,
                         auth_method="duo", duo_groups=groups,
                         identity_session_ref=getattr(identity, "session_ref", None))
    if duo_mode():
        return None
    persona = ""
    try:
        persona = str(request.cookies.get(PERSONA_COOKIE) or "").strip().lower()
    except Exception:  # noqa: BLE001
        persona = ""
    if persona in PERSONAS:
        role = PERSONAS[persona]
        return Initiator(username=persona, role=role, roles=[role], auth_method="role_map")
    return None


def from_username(username: Any) -> Optional[Initiator]:
    """An initiator a caller names (Splunk SOAR's operator). With Duo on, the role comes from
    the user's Duo groups, looked up on every call; a user Duo does not know, or whose account
    is disabled or locked out, is refused (None), and a Duo that cannot be asked raises
    DuoUnavailable (no grace period: nobody signed in). With Duo off, the role map applies."""
    name = str(username or "").strip().lower()
    if not name or len(name) > 64 or not all(ch.isalnum() or ch in "._@-" for ch in name):
        return None
    if duo_mode():
        groups, answer = _groups_for(name, grace=False)
        if answer.get("state") != "ok" or str(answer.get("duo_status") or "active") in REFUSED_DUO_STATUSES:
            return None
        found = roles_from_groups(groups)
        # Nobody signed in here: Splunk SOAR named the person and Duo's directory gave the role.
        return Initiator(username=name, role=found[0], roles=found, auth_method="duo_directory", duo_groups=groups)
    if name in PERSONAS:
        role = PERSONAS[name]
        return Initiator(username=name, role=role, roles=[role], auth_method="role_map")
    return None


def personas() -> List[Dict[str, str]]:
    return [{"username": u, "role": r, "role_label": ROLE_LABELS[r]} for u, r in PERSONAS.items()]
