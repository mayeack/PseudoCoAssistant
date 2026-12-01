"""PatchBot persistence: estates, Change Board records and the activity feed.

Thin SQLAlchemy helpers over the three PatchBot tables. Every function opens
its own short session (``get_db_context`` commits or rolls back), so callers on
the event loop wrap them in ``run_in_threadpool``. A per-owner lock serializes
read-modify-write of one estate document.
"""
from __future__ import annotations

import threading
from datetime import datetime
from typing import Any, Dict, List, Optional

from backend.database.db import get_db_context
from backend.models.db_models import PatchbotActivity, PatchbotChange, PatchbotEstate
from backend.patchbot import estate as est

_locks: Dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()
_change_guard = threading.Lock()


def owner_lock(owner: str) -> threading.RLock:
    with _locks_guard:
        lock = _locks.get(owner)
        if lock is None:
            lock = _locks[owner] = threading.RLock()
        return lock


# --------------------------------------------------------------------------- estates

def load_estate(owner: str) -> Dict[str, Any]:
    """The owner's estate, seeded on first use."""
    with get_db_context() as db:
        row = db.get(PatchbotEstate, owner)
        if row is None:
            state = est.seed_state()
            db.add(PatchbotEstate(owner=owner, state=state))
            return state
        state = est.ensure_schema(row.state)
        if state is not row.state:
            row.state = state
        return state


def peek_estate(owner: str) -> Optional[Dict[str, Any]]:
    """The owner's estate if it exists; never seeds one (for unauthenticated reads)."""
    with get_db_context() as db:
        row = db.get(PatchbotEstate, owner)
        return dict(row.state) if row is not None else None


def save_estate(owner: str, state: Dict[str, Any]) -> None:
    with get_db_context() as db:
        row = db.get(PatchbotEstate, owner)
        if row is None:
            db.add(PatchbotEstate(owner=owner, state=state))
        else:
            row.state = state
            row.updated_at = datetime.utcnow()


# Kept across an estate reset: a scan holds only for the catalogue it scanned
# (mcp_scan.scan_is_current compares the catalogue hash), so a stale one voids itself.
_KEPT_ON_RESET = ("mcp_scans",)


def reset_estate(owner: str) -> Dict[str, Any]:
    """The owner's estate back to its seeded, vulnerable state, under the owner lock
    (a patch or a block committing at the same time cannot be half undone).

    Returns ``{"state", "withdrawn", "blocks"}``: the new state, the changes the reset
    withdrew (as they read afterwards) and the perimeter blocks it cleared, so the
    caller can tell Splunk about each one. Scan results (``mcp_scans``) are kept."""
    with owner_lock(owner):
        with get_db_context() as db:
            row = db.get(PatchbotEstate, owner)
            old = dict(row.state) if row is not None and isinstance(row.state, dict) else {}
        state = est.seed_state()
        for key in _KEPT_ON_RESET:
            if old.get(key):
                state[key] = old[key]
        save_estate(owner, state)
        with get_db_context() as db:
            db.query(PatchbotActivity).filter(PatchbotActivity.owner == owner).delete()
            rows = db.query(PatchbotChange).filter(PatchbotChange.owner == owner,
                                                   PatchbotChange.status.in_(OPEN_STATUSES)).all()
            now = datetime.utcnow()
            for r in rows:
                r.status = "withdrawn"
                r.updated_at = now
            db.flush()
            withdrawn = [_change_dict(r) for r in rows]
    blocks = sorted((old.get("perimeter_blocks") or {}).values(), key=lambda r: r.get("blocked_at") or "")
    return {"state": state, "withdrawn": withdrawn, "blocks": blocks}


# --------------------------------------------------------------------------- activity

def add_activity(owner: str, kind: str, text: str, *, actor: Optional[str] = None,
                 actor_type: str = "agent", finding_id: Optional[str] = None,
                 data: Optional[Dict[str, Any]] = None) -> None:
    with get_db_context() as db:
        db.add(PatchbotActivity(owner=owner, kind=kind, text=text[:1000], actor=actor,
                                actor_type=actor_type, finding_id=finding_id, data=data or {}))


def list_activity(owner: str, *, finding_id: Optional[str] = None, kind: Optional[str] = None,
                  limit: int = 60) -> List[Dict[str, Any]]:
    with get_db_context() as db:
        q = db.query(PatchbotActivity).filter(PatchbotActivity.owner == owner)
        if finding_id:
            q = q.filter(PatchbotActivity.finding_id == finding_id)
        if kind:
            q = q.filter(PatchbotActivity.kind == kind)
        rows = q.order_by(PatchbotActivity.created_at.desc(), PatchbotActivity.id.desc()).limit(limit).all()
        return [{"id": r.id, "kind": r.kind, "text": r.text, "actor": r.actor, "actor_type": r.actor_type,
                 "finding_id": r.finding_id, "data": r.data or {},
                 "at": r.created_at.replace(microsecond=0).isoformat() + "Z"} for r in rows]


# --------------------------------------------------------------------------- changes

#: A change that is not finished: it can still be approved or applied.
OPEN_STATUSES = ("draft", "awaiting_approval", "approved")


def _change_dict(r: PatchbotChange) -> Dict[str, Any]:
    iso = lambda d: (d.replace(microsecond=0).isoformat() + "Z") if d else None  # noqa: E731
    return {"id": r.id, "owner": r.owner, "requested_by": r.requested_by, "requester_role": r.requester_role,
            "status": r.status, "cve": r.cve, "finding_id": r.finding_id, "servers": list(r.servers or []),
            "environment": r.environment, "window_start": iso(r.window_start), "window_end": iso(r.window_end),
            # An approved change whose window has closed: steer-outside-window refuses its production
            # patches, and the next patch servers run replaces it (service.expire_passed_windows).
            "window_expired": bool(r.status == "approved" and r.window_end is not None
                                   and r.window_end < datetime.utcnow()),
            "plan": r.plan, "priority": r.priority, "investigation_id": r.investigation_id,
            "approver": r.approver, "approver_role": r.approver_role, "decided_at": iso(r.decided_at),
            "decision_note": r.decision_note, "created_at": iso(r.created_at), "updated_at": iso(r.updated_at),
            "change_model": r.change_model or ("standard" if r.approver_role == "standard_change" else "normal"),
            "template": r.template, "auto_execute": bool(r.auto_execute),
            "es_finding_id": r.es_finding_id, "es_requested_by": r.es_requested_by,
            "template_title": _template(r.template, "title"), "template_criteria": _template(r.template, "criteria")}


def _template(template_id: Optional[str], key: str) -> Optional[str]:
    return est.STANDARD_CHANGE_TEMPLATE[key] if template_id == est.STANDARD_CHANGE_TEMPLATE["id"] else None


def create_change(**fields: Any) -> Dict[str, Any]:
    with _change_guard:
        with get_db_context() as db:
            n = db.query(PatchbotChange).count()
            change_id = f"CHG-{1001 + n}"
            while db.get(PatchbotChange, change_id) is not None:
                n += 1
                change_id = f"CHG-{1001 + n}"
            row = PatchbotChange(id=change_id, **fields)
            db.add(row)
            db.flush()
            return _change_dict(row)


def get_change(change_id: str) -> Optional[Dict[str, Any]]:
    with get_db_context() as db:
        row = db.get(PatchbotChange, change_id)
        return _change_dict(row) if row else None


def transition(change_id: str, from_statuses: Any, **fields: Any) -> Optional[Dict[str, Any]]:
    """Change a change only while its status is one of ``from_statuses``: one
    ``UPDATE ... WHERE id = ? AND status IN (...)`` with a row-count check, so of two
    racing decisions exactly one wins. Returns the updated change, or None when the
    status had already moved on (or there is no such change)."""
    froms = (from_statuses,) if isinstance(from_statuses, str) else tuple(from_statuses)
    values = dict(fields)
    values["updated_at"] = datetime.utcnow()
    with get_db_context() as db:
        n = db.query(PatchbotChange).filter(PatchbotChange.id == change_id,
                                            PatchbotChange.status.in_(froms)) \
            .update(values, synchronize_session=False)
        if n != 1:
            return None
        db.expire_all()
        row = db.get(PatchbotChange, change_id)
        return _change_dict(row) if row else None


def update_change(change_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
    with get_db_context() as db:
        row = db.get(PatchbotChange, change_id)
        if row is None:
            return None
        for k, v in fields.items():
            setattr(row, k, v)
        row.updated_at = datetime.utcnow()
        db.flush()
        return _change_dict(row)


def list_changes(*, owner: Optional[str] = None, statuses: Optional[List[str]] = None,
                 limit: int = 100) -> List[Dict[str, Any]]:
    with get_db_context() as db:
        q = db.query(PatchbotChange)
        if owner:
            q = q.filter(PatchbotChange.owner == owner)
        if statuses:
            q = q.filter(PatchbotChange.status.in_(statuses))
        return [_change_dict(r) for r in q.order_by(PatchbotChange.created_at.desc()).limit(limit).all()]


def window_passed(change: Optional[Dict[str, Any]], now: Optional[datetime] = None) -> bool:
    """An approved change whose change window has closed."""
    if not change or change.get("status") != "approved" or not change.get("window_end"):
        return False
    try:
        end = datetime.fromisoformat(str(change["window_end"]).replace("Z", ""))
    except ValueError:
        return False
    return end < (now or datetime.utcnow())


def open_changes(owner: str, cve: Optional[str] = None,
                 environment: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every unfinished change of this estate (for this CVE and environment), newest first."""
    return [c for c in list_changes(owner=owner, statuses=list(OPEN_STATUSES))
            if (cve is None or c["cve"] == cve) and (environment is None or c["environment"] == environment)]


def open_change_for(owner: str, cve: str, environment: str = "production", *,
                    covering: Optional[List[str]] = None,
                    include_expired: bool = False) -> Optional[Dict[str, Any]]:
    """The newest change for this CVE that is not finished.

    An approved change whose window has passed does not count (the next patch servers
    run replaces it) unless ``include_expired``: the Controls still see it, so a patch
    under it is steered back to its window (steer-outside-window). With ``covering``,
    only a change that lists every one of those servers counts."""
    for c in open_changes(owner, cve, environment):
        if not include_expired and window_passed(c):
            continue
        if covering and not set(covering) <= set(c.get("servers") or []):
            continue
        return c
    return None
