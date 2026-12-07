"""Startup check for the agentic engine (since 4.31.0).

With ``LEGACY_FALLBACK_ENABLED`` off (the default) a chat turn the agentic
engine cannot serve returns an error instead of quietly re-running through the
legacy ``RecommendationEngine`` (backend/routers/chat.py). That safety net used
to hide a broken deploy: a missing dependency or a theme that no longer builds
showed up only as a log line per turn. This check makes the same fault loud
before the first turn: the app builds the active blueprint's workflow graph
once at startup, logs at CRITICAL if that fails, and reports the outcome as
``agentic_engine`` on ``GET /health``.

The graph it builds is the one chat turns use (``get_agentic_runner`` caches
it), so the check also absorbs the first turn's compile. It makes no model
call and no network request.

This module imports nothing from LangGraph at import time, so ``status()``
answers even when the agentic dependencies are what is missing.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Any, Dict

from backend.config import settings

logger = logging.getLogger(__name__)

#: The values ``agentic_engine`` takes on GET /health.
OK = "ok"                # the graph built
FAILED = "failed"        # the graph did not build; see the CRITICAL log line
PENDING = "pending"      # the check has not finished (or has not run)
DISABLED = "disabled"    # USE_AGENTIC_ENGINE is off: the legacy engine serves turns

#: How long startup waits for the check before serving anyway (it normally
#: takes a fraction of a second).
TIMEOUT_S = 30.0

_lock = threading.Lock()
_state: Dict[str, Any] = {"status": PENDING, "error": None, "blueprint": None, "checked_at": None}


def _record(status: str, *, error: str = "", blueprint: str = "") -> str:
    with _lock:
        _state.update(status=status, error=error or None, blueprint=blueprint or None,
                      checked_at=datetime.now(timezone.utc).isoformat())
    return status


def status() -> str:
    """The check's outcome for ``GET /health``: ``ok``, ``failed``, ``pending``
    or ``disabled``. One word and nothing else: /health is public, so the
    reason for a failure stays in the log."""
    if not settings.use_agentic_engine:
        return DISABLED
    with _lock:
        return _state["status"]


def detail() -> Dict[str, Any]:
    """The last check's full record (status, error, blueprint, checked_at)."""
    with _lock:
        return dict(_state)


def run() -> str:
    """Build the active blueprint's workflow graph once and record the outcome.

    Never raises. Blocking (imports LangGraph and compiles the graph), so the
    startup hook calls it off the event loop."""
    if not settings.use_agentic_engine:
        logger.info("Agentic engine startup check skipped: USE_AGENTIC_ENGINE is off, "
                    "the legacy RecommendationEngine serves chat turns")
        return _record(DISABLED)
    blueprint = ""
    try:
        from backend.agents.graph import active_blueprint_key, get_agentic_runner

        blueprint = active_blueprint_key()
        get_agentic_runner(blueprint)
    except Exception as exc:  # noqa: BLE001 - reported, never fatal to startup
        consequence = (
            "LEGACY_FALLBACK_ENABLED is on, so chat turns are served by the legacy "
            "RecommendationEngine, without the agentic chain"
            if settings.legacy_fallback_enabled else
            "LEGACY_FALLBACK_ENABLED is off, so EVERY CHAT TURN WILL RETURN AN ERROR until this is fixed"
        )
        logger.critical(
            "AGENTIC ENGINE STARTUP CHECK FAILED: the workflow graph did not build "
            "(blueprint %s): %s: %s. %s. GET /health reports agentic_engine=failed.",
            blueprint or "?", type(exc).__name__, exc, consequence, exc_info=exc,
        )
        return _record(FAILED, error=f"{type(exc).__name__}: {exc}", blueprint=blueprint)
    logger.info("Agentic engine startup check passed: workflow graph built (blueprint %s)", blueprint)
    return _record(OK, blueprint=blueprint)
