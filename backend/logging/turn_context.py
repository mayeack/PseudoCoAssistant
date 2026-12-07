"""The theme of the chat turn a governance event belongs to (since 4.31.0,
docs/hec-routing.md).

Per-theme HEC routing reads an event's top-level ``theme``. A chat turn writes
more than its chat event: tool_call, decision, error and escalation events
come from emit sites all over the graph and the legacy engine. Leaving
``theme=`` to each site left a mapped theme's tool, error and escalation
events in the shared index.

So the theme is recorded once, when the turn gets its ``request_id``
(``graph._build_turn_state`` and the legacy ``process_message``), and the
event builders (``create_governance_log``, ``create_escalation_log`` and
``create_audit_log``) fill it in on every event of that request that was not
given one. A new emit site cannot forget it: every ``governance_logger`` call
already has to pass ``request_id``.

The theme recorded is the registry key that serves the turn (``get_theme``),
not the value a request sent: a missing or unknown key is the default theme's.

Keyed on the request id, not on a context variable: a streamed turn is a
generator another thread advances, and the NeMo rails run on a thread of
their own, so a context variable set when the turn starts is not there for
every emit site.

Nothing has to close a turn. An entry is two short strings, the table drops
its oldest entries past ``MAX_TURNS``, and an event written late still finds
its theme. A request id nothing recorded (the OpenClaw tool guard, an identity
or appointment audit event, PatchBot) has no theme here, so those events are
what they were. The ``session_started`` audit event is written before its
request's turn has a request id, so its emit site passes the theme itself
(backend/routers/chat.py).
"""
from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any, Optional

#: Turns remembered. Far more than can be in flight at once; about 400 KB full.
MAX_TURNS = 4096

_lock = threading.Lock()
_themes: "OrderedDict[str, str]" = OrderedDict()


def begin_turn(request_id: Any, theme: Any) -> None:
    """Record ``theme`` as the theme of the turn ``request_id`` names.

    The theme is kept as given, so the turn's other events read exactly like
    its chat event. Nothing is recorded without a request id or a theme."""
    if not isinstance(request_id, str) or not request_id:
        return
    if not isinstance(theme, str) or not theme.strip():
        return
    with _lock:
        _themes[request_id] = theme
        _themes.move_to_end(request_id)
        while len(_themes) > MAX_TURNS:
            _themes.popitem(last=False)


def theme_for(request_id: Any) -> Optional[str]:
    """The theme recorded for ``request_id``, or None."""
    if not isinstance(request_id, str) or not request_id:
        return None
    with _lock:
        return _themes.get(request_id)


# --------------------------------------------------------------------------- client workspace turns
# Since 4.33.0 (docs/client-value-theme.md): a turn served by a theme with a
# client workspace (``ThemeConfig.workspace``) records the contract's client
# fields here once they are known, and the event builders write them on every
# event of that request, the way they write ``theme``. Nothing is recorded for
# any other theme, so their events gain no key.
_turn_fields: "OrderedDict[str, dict]" = OrderedDict()


def set_turn_fields(request_id: Any, fields: Any) -> None:
    """Add ``fields`` (flat scalars) to the client-workspace record of the
    turn ``request_id`` names, creating it. A later value for a name wins."""
    if not isinstance(request_id, str) or not request_id or not isinstance(fields, dict):
        return
    with _lock:
        record = dict(_turn_fields.get(request_id) or {})
        record.update({k: v for k, v in fields.items() if isinstance(k, str) and v is not None})
        _turn_fields[request_id] = record
        _turn_fields.move_to_end(request_id)
        while len(_turn_fields) > MAX_TURNS:
            _turn_fields.popitem(last=False)


def turn_fields(request_id: Any) -> Optional[dict]:
    """A copy of the client-workspace record of ``request_id``, or None when
    the turn has none (every theme without a workspace)."""
    if not isinstance(request_id, str) or not request_id:
        return None
    with _lock:
        record = _turn_fields.get(request_id)
        return dict(record) if record is not None else None
