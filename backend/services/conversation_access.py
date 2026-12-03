"""Who may read a conversation served by a client-workspace theme (Client Value,
since 4.36.0; docs/client-value-theme.md, "Who can read a conversation").

The routes that return, summarise or list a conversation:
``GET /api/chat/session/{id}``, ``GET /admin/governance/session/{id}``,
``GET /api/analytics/sessions``, ``/api/analytics/session/summary``,
``/api/analytics/session/conversation`` and ``POST /api/analytics/feedback/{kind}``.
A Client Value conversation holds one consultant's client content. On those
routes it is read:

- Duo sign-in ON: by its owner, by the rule the chat router applies
  (``routers/chat._owner_conflict``: only the signed-in owner), and by a caller
  with Settings access (the facilitator: the ``md_settings`` cookie or the
  ``X-Settings-Code`` header, ``settings_gate.request_has_settings_access``),
  who sees every session. A conversation with no stored owner is for
  Settings-access holders only. On a host with no Settings code nobody holds
  Settings access, so there only the owner reads it. Anyone else gets the
  answer an unknown session gets (404, absent from lists), so its existence is
  not revealed.
- Duo sign-in OFF: by any caller who passes the room key, on every route,
  exactly as the chat router allows. With sign-in off the persona picker lets
  anyone in the room be any consultant, so the room is one trust domain, and a
  host without a Settings code must still be able to open the governance page
  for a Client Value session.

A conversation of any other theme is read exactly as before.

A conversation is a client-workspace one when the chat router recorded the
serving theme on it (``WORKSPACE_THEME_KEY`` in ``conversation_metadata``,
``routers/chat._mark_workspace``), or when an answer in it carries a client record
(``client_history.EXCHANGE_KEY``).
"""
from __future__ import annotations

from typing import Any, Optional

#: The conversation_metadata key naming the client-workspace theme that served
#: a turn of this conversation (set once, by the chat router).
WORKSPACE_THEME_KEY = "workspace_theme"


def is_workspace_conversation(conversation: Any) -> bool:
    """Whether any turn of ``conversation`` (a ``Conversation`` row) was served
    by a theme with a client workspace."""
    if conversation is None:
        return False
    meta = getattr(conversation, "conversation_metadata", None)
    if isinstance(meta, dict) and meta.get(WORKSPACE_THEME_KEY):
        return True
    from backend.agents.client_history import EXCHANGE_KEY

    for message in getattr(conversation, "messages", None) or []:
        if isinstance(message, dict) and isinstance(message.get("metadata"), dict) \
                and EXCHANGE_KEY in message["metadata"]:
            return True
    return False


def has_facilitator_access(request: Any) -> bool:
    """The caller holds Settings access on this host (cookie or header)."""
    from backend.middleware.settings_gate import request_has_settings_access

    try:
        return bool(request_has_settings_access(request))
    except Exception:  # noqa: BLE001 - an unreadable request is no access
        return False


def may_read(request: Any, conversation: Any) -> bool:
    """Whether the caller may read ``conversation`` on a route that returns,
    summarises or lists it. Always True for a conversation no client-workspace
    theme served, and for every conversation while Duo sign-in is off."""
    if conversation is None:
        return False
    if not is_workspace_conversation(conversation):
        return True
    from backend.config import settings

    if not getattr(settings, "duo_enabled", False):
        return True
    if has_facilitator_access(request):
        return True
    from backend.middleware.identity import current_identity
    from backend.routers.chat import _owner_conflict, _stored_owner

    owner = _stored_owner(conversation)
    if not owner:
        return False
    return _owner_conflict(owner, current_identity(request)) is None


def workspace_theme_of(theme: Optional[str]) -> Optional[str]:
    """The registry key of the theme serving ``theme`` when it has a client
    workspace, else None."""
    from backend.agents.themes import get_theme

    cfg = get_theme(theme)
    return cfg.key if cfg.workspace else None
