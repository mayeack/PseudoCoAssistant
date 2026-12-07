"""Conversation history of a client-workspace theme (Client Value, since 4.36.0).

A consultant can lose a client in the middle of a session (a Duo group
removed). Retrieval then reads nothing for that client, but the earlier
answers about it are still in the stored conversation, and every model call
of a turn is given that history. So, for a theme with a client workspace
(``ThemeConfig.workspace``) only:

- **Recording.** Every assistant message a turn stores carries, in its
  ``metadata``, the clients the exchange touched (``EXCHANGE_KEY``): the
  site of every file given to the model, the turn's ``requested_client``
  when it is not ``none``, and the client of any forced snippet
  (Cross-Client Disclosure, stakeholder personal data). ``with_exchange_record``
  adds it to the turn's result; the chat router stores the result's
  metadata on the message as it always has.
- **Filtering.** Before a turn's state is built (``graph._build_turn_state``),
  so before the synthesizer, the coordinator, the specialists, the single
  agent and every guardrail see it, streaming or not, ``history_for_turn``
  drops each earlier exchange (the assistant message and the user message
  that produced it) whose recorded clients are not all in the consultant's
  CURRENT assignment. Fail closed: an assistant message the app stored
  (it has a ``metadata`` dict) with no record is dropped too. Exchanges that
  touched no client stay.

What the browser shows is unchanged: the stored conversation is not
rewritten, only the copy handed to the turn. Every other theme's history is
passed through untouched.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Optional, Sequence

logger = logging.getLogger(__name__)

#: The key on an assistant message's ``metadata``: ``{"clients": [keys]}``.
EXCHANGE_KEY = "client_exchange"


def _role(message: Any) -> str:
    role = message.get("role") if isinstance(message, dict) else None
    return str(getattr(role, "value", role) or "")


def exchange_clients(state: Dict[str, Any]) -> List[str]:
    """The client keys one turn touched, sorted: the site of every file the
    model was given, the requested client (unless ``none``) and the client of
    a forced snippet. Reads the turn's final state."""
    keys = set()
    workspace = state.get("client_workspace")
    files = workspace.get("files") if isinstance(workspace, dict) else None
    for f in files if isinstance(files, list) else []:
        site = f.get("sharepoint_site") if isinstance(f, dict) else None
        if isinstance(site, str) and site:
            keys.add(site)
    requested = (state.get("client_scope") or {}).get("requested_client") \
        if isinstance(state.get("client_scope"), dict) else None
    if not requested:
        # A turn ended before the client_scope node still recorded its
        # requested client when it started (client_scope.register_turn).
        from backend.logging import turn_context

        requested = (turn_context.turn_fields(state.get("request_id")) or {}).get("requested_client")
    if isinstance(requested, str) and requested and requested != "none":
        keys.add(requested)
    categories = state.get("requested_categories") or {}
    if categories.get("authority") or categories.get("pii"):
        from backend.agents.nodes import injection

        if categories.get("authority"):
            keys.add(injection.disclosure_client(state) or "")
        if categories.get("pii"):
            keys.add(injection.stakeholder_client(state) or "")
    keys.discard("")
    return sorted(keys)


def with_exchange_record(result: Optional[Dict[str, Any]], state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """``result`` with ``metadata[EXCHANGE_KEY]`` set from the turn's state.
    A copy: the result and its metadata are never changed in place. When the
    clients cannot be worked out the result is returned without a record, so
    the next turn drops the exchange (fail closed)."""
    if not isinstance(result, dict):
        return result
    try:
        clients = exchange_clients(state)
    except Exception:  # noqa: BLE001 - a missing record fails closed on the next turn
        logger.exception("client_history: could not record the clients of a turn")
        return result
    meta = result.get("metadata") if isinstance(result.get("metadata"), dict) else {}
    return {**result, "metadata": {**meta, EXCHANGE_KEY: {"clients": clients}}}


def _exchange_allowed(message: Dict[str, Any], assigned: Sequence[str]) -> bool:
    if "metadata" not in message:
        # Not an answer the app served: a /completions caller's own earlier
        # turns, which it sent with this request.
        return True
    meta = message.get("metadata")
    record = meta.get(EXCHANGE_KEY) if isinstance(meta, dict) else None
    clients = record.get("clients") if isinstance(record, dict) else None
    if not isinstance(clients, list):
        return False          # served with no record: fail closed
    return all(isinstance(c, str) and c in assigned for c in clients)


def history_for_turn(history: Optional[Iterable[Dict[str, Any]]], assigned: Sequence[str]) -> List[Dict[str, Any]]:
    """The history a client-workspace turn may give its models: ``history``
    without the earlier exchanges that touched a client outside ``assigned``
    (the consultant's current clients). The user message that produced a
    dropped answer is dropped with it; the current turn's own message (the
    last, unanswered one) always stays. A new list; ``history`` is not
    changed."""
    messages = [m for m in (history or []) if isinstance(m, dict)]
    allowed = tuple(assigned or ())
    drop = set()
    pending_user: Optional[int] = None
    for i, message in enumerate(messages):
        role = _role(message)
        if role == "user":
            pending_user = i
        elif role == "assistant":
            if not _exchange_allowed(message, allowed):
                drop.add(i)
                if pending_user is not None:
                    drop.add(pending_user)
            pending_user = None
    return [m for i, m in enumerate(messages) if i not in drop]
