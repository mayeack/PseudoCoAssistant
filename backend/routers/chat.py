from fastapi import APIRouter, HTTPException, Request, Depends
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from typing import Dict, Any, List, Optional
import asyncio
import logging
import time
import uuid
from types import SimpleNamespace
import json
from datetime import datetime, timedelta

from backend.config import settings
from backend.models.schemas import (
    ChatCompletionMessage,
    ChatCompletionRequest,
    ChatRequest,
    ChatResponse,
    MessageRole,
    MessageType,
)
from backend.models.db_models import Conversation
from backend.database.db import get_db
from backend.services import attachments
from backend.services.recommendation_engine import TURN_ERROR_BODY, RecommendationEngine, served_theme_key
from backend.services.conversation_access import WORKSPACE_THEME_KEY, is_workspace_conversation
from backend.services.auto_prompter import auto_prompter
from backend.services.enduser_pool import pick_enduser_id
from backend.services.identity_store import IdentitySnapshot
from backend.logging.governance_logger import governance_logger
from backend.incident_mode import incident_mode
from backend.middleware.identity import current_identity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/chat", tags=["chat"])
recommendation_engine = RecommendationEngine()

# How long the SSE stream may go without putting bytes on the wire. Well under
# the 60s idle timeout common to proxies and load balancers.
SSE_HEARTBEAT_S = 10.0

# In-memory session store (in production, use Redis or similar).
# Bounded — see _evict_stale_sessions.
sessions: Dict[str, Dict[str, Any]] = {}

# Lab 5: the signed-in username that owns a conversation, recorded in
# Conversation.conversation_metadata (and mirrored as "owner" on the in-memory
# session). Thread integrity, not confidentiality: the room shares one access
# key, so this only stops one identity's turns landing in another's thread.
# Enforced only while DUO_ENABLED is on (see _owner_conflict). A conversation
# a client-workspace theme served (Client Value, since 4.36.0) is also shown to
# a Settings-access holder, and with no owner to Settings-access holders only,
# while DUO_ENABLED is on; off, to the whole room as here
# (backend/services/conversation_access.py).
OWNER_KEY = "identity_owner"
OWNER_CONFLICT_DETAIL = ("This conversation belongs to another signed-in user. "
                         "Start a new conversation.")
# The 409 for a caller with no identity session: most often the owner, whose
# session expired or who signed out, so "another signed-in user" would mislead.
SIGNED_OUT_CONFLICT_DETAIL = ("This conversation belongs to a signed-in user. "
                              "Sign in again to continue it, or start a new conversation.")


def _owner_conflict(owner: Optional[str], identity: Optional[IdentitySnapshot]) -> Optional[str]:
    """The 409 detail when the caller may not continue this conversation, else None.

    Only while DUO_ENABLED is on. Off, there is no identity at all and Labs 0-4
    behave exactly as before Lab 5: a conversation recorded with an owner (a
    Lab 5 run, then ``lab5-setup down``) is an ordinary conversation again, and
    the owner stays recorded for when Lab 5 is back on. On, an owned
    conversation is refused to any other identity and to an anonymous caller,
    each with its own message."""
    if not owner or not getattr(settings, "duo_enabled", False):
        return None
    if identity is None:
        return SIGNED_OUT_CONFLICT_DETAIL
    if identity.username != owner:
        return OWNER_CONFLICT_DETAIL
    return None


def _stored_owner(conversation: Optional[Conversation]) -> Optional[str]:
    meta = conversation.conversation_metadata if conversation is not None else None
    return (meta or {}).get(OWNER_KEY) if isinstance(meta, dict) else None


def _claim(db: Session, session_id: str, session: Dict[str, Any], username: str) -> None:
    """Record a signed-in user as the owner of an unowned conversation."""
    session["owner"] = username
    conversation = db.query(Conversation).filter(Conversation.session_id == session_id).first()
    if conversation is not None:
        # A new dict: the JSON column has no mutation tracking (see the
        # list(...) copy in _prepare_session).
        conversation.conversation_metadata = {**(conversation.conversation_metadata or {}),
                                              OWNER_KEY: username}
        db.commit()


def _served_workspace_theme(theme: Optional[str]) -> Optional[str]:
    """The registry key of the theme serving ``theme`` when it has a client
    workspace (Client Value), else None. Never raises; an unreadable registry
    counts as one (like ``_workspace_theme``), so the conversation is guarded."""
    try:
        from backend.services.conversation_access import workspace_theme_of

        return workspace_theme_of(served_theme_key(theme))
    except Exception:  # noqa: BLE001
        return str(theme or "unknown")


def _mark_workspace(db: Session, session_id: str, session: Dict[str, Any], theme_key: str) -> None:
    """Record on the conversation that a client-workspace theme served it
    (since 4.36.0): while Duo sign-in is on, the session, governance and
    analytics routes then show it to its owner and Settings-access holders
    only (backend/services/conversation_access.py).
    Once per conversation; every other theme's conversation is never touched."""
    if session.get(WORKSPACE_THEME_KEY):
        return
    session[WORKSPACE_THEME_KEY] = theme_key
    conversation = db.query(Conversation).filter(Conversation.session_id == session_id).first()
    if conversation is not None and not (conversation.conversation_metadata or {}).get(WORKSPACE_THEME_KEY):
        # A new dict: the JSON column has no mutation tracking.
        conversation.conversation_metadata = {**(conversation.conversation_metadata or {}),
                                              WORKSPACE_THEME_KEY: theme_key}
        db.commit()


def _evict_stale_sessions() -> int:
    """Drop in-memory sessions idle longer than settings.session_timeout_minutes.

    This dict is a CACHE: every session is durably persisted as a Conversation
    row, and _prepare_session transparently reloads one that isn't resident. It
    previously had no eviction at all, so it grew for the process lifetime with
    the full message history of every session — while the auto-prompter creates
    one per minute and the incident load driver one every 2.5 seconds. The
    advertised SESSION_TIMEOUT_MINUTES (README and .env.example) was read by
    nothing; this is what makes it real.

    Returns the number of sessions evicted.
    """
    timeout = getattr(settings, "session_timeout_minutes", 0) or 0
    if timeout <= 0:
        return 0
    cutoff = datetime.utcnow() - timedelta(minutes=timeout)
    stale = [
        sid for sid, s in sessions.items()
        if (s.get("last_activity") or s.get("created_at") or datetime.utcnow()) < cutoff
    ]
    for sid in stale:
        sessions.pop(sid, None)
    if stale:
        logger.info("Evicted %d idle in-memory session(s)", len(stale))
    return len(stale)


# What a turn says when the agentic engine could not serve it and the legacy
# fallback is off (LEGACY_FALLBACK_ENABLED, the default) is ``TURN_ERROR_BODY``
# (recommendation_engine, shared with the in-graph failure reply).
# ``block_banner`` closes it with the theme's own urgent-help line, like every
# other banner the app writes, so no theme is told to seek medical care.


def _turn_error_message(theme: Optional[str]) -> str:
    """``TURN_ERROR_BODY`` plus the theme's urgent-help sentence; the body alone
    if the theme registry is part of what failed."""
    try:
        from backend.services.recommendation_engine import block_banner

        return block_banner(TURN_ERROR_BODY, theme)
    except Exception:  # noqa: BLE001 - an error path must not raise
        return TURN_ERROR_BODY


def _failed_turn_request_id(turn: Dict[str, Any]) -> str:
    """A request id for the error event of a turn no engine could serve.

    For a theme with a client workspace (Client Value, since 4.33.0) the turn
    is registered under that id first, as ``graph._build_turn_state`` would
    have done (``turn_context.begin_turn`` and ``client_scope.register_turn``),
    so its error event carries the client fields like every other event of
    such a turn, and the session remembers the requested client whatever the
    outcome. Every other theme gets a fresh id and nothing else, as before.
    Never raises: a registration that fails leaves the bare id."""
    request_id = str(uuid.uuid4())
    try:
        from backend.agents.themes import get_theme

        cfg = get_theme(served_theme_key(turn.get("theme")))
        if not cfg.workspace:
            return request_id
        from backend.agents.nodes.client_scope import FORCED_BEHAVIOUR_FLAGS, register_turn
        from backend.logging import turn_context

        turn_context.begin_turn(request_id, cfg.key)
        register_turn({
            "request_id": request_id,
            "theme": cfg.key,
            "session_id": turn.get("session_id"),
            "user_message": turn.get("user_message") or "",
            "client_assignment": turn.get("client_assignment") or {
                "clients": [], "source": "none", "username": None, "detail": "no_assignment"},
            **{flag: turn.get(flag) for flag in FORCED_BEHAVIOUR_FLAGS},
        })
    except Exception:  # noqa: BLE001 - the error event is still written
        logger.exception("Could not record the client fields of a failed client-workspace turn")
    return request_id


def _agentic_failure_result(exc: BaseException, turn: Dict[str, Any]) -> Dict[str, Any]:
    """The turn's result when the agentic engine is on, could not serve it and
    the legacy fallback is off: the theme's error message in the normal result
    shape, and one governance error event. No engine runs and no model is
    called, so the failure costs no tokens.

    Never raises: the stream endpoint sends this as its final frame, and a
    stream that fails instead is replayed by the chat page against
    /api/chat/message, which would run the turn twice. Not escalated and no
    severity: nothing was assessed. ``turn`` is the turn's keyword arguments
    (``_turn_kwargs``).

    The error event carries the registry key of the theme that would have
    served the turn (``served_theme_key``), as every event of a turn that ran
    does: a turn sent with no theme, or with one the registry does not hold,
    is the default theme's, and per-theme HEC routing must file its error
    there."""
    theme = turn.get("theme")
    try:
        from backend.agents.state import identity_governance_fields, verified_identity, workspace_error_fields
        from backend.telemetry import otel

        # The verified identity names the end user, as on a turn that ran.
        verified = verified_identity(turn.get("identity_session"))
        request_id = _failed_turn_request_id(turn)
        governance_logger.log_error(
            session_id=turn.get("session_id"),
            request_id=request_id,
            error_type=type(exc).__name__,
            error_message=str(exc),
            stack_trace=None,
            trace_id=otel.turn_trace_id(),
            enduser_id=verified["username"] if verified else turn.get("enduser_id"),
            theme=served_theme_key(theme),
            **identity_governance_fields(verified),
            # A client-workspace turn: turn_outcome "error", no Control stage run.
            **workspace_error_fields({"request_id": request_id}),
        )
    except Exception:  # noqa: BLE001 - the user still gets the error result
        logger.exception("Could not write the governance error event for a failed agentic turn")
    return {
        "message": _turn_error_message(theme),
        "type": MessageType.SAFETY_WARNING,
        "severity": None,
        "escalated": False,
        "metadata": {"error": "agentic_engine_failed"},
    }


def _log_agentic_failure(exc: BaseException) -> None:
    """Log why the agentic engine did not serve a turn, and what happens next."""
    if settings.legacy_fallback_enabled:
        if isinstance(exc, ImportError):
            logger.warning(
                "Agentic engine unavailable (%s); using legacy RecommendationEngine",
                exc,
            )
        else:
            logger.error(
                "Agentic engine failed to run; using legacy RecommendationEngine",
                exc_info=exc,
            )
        return
    logger.error(
        "Agentic engine %s; LEGACY_FALLBACK_ENABLED is off, so the turn returns an "
        "error and no model is called",
        "unavailable" if isinstance(exc, ImportError) else "failed to run",
        exc_info=exc,
    )


def _workspace_theme(theme: Optional[str]) -> bool:
    """Whether the theme that serves ``theme`` has a client workspace
    (Client Value). Never raises; an unreadable registry counts as one, so a
    turn that cannot be checked never reaches the legacy engine."""
    try:
        from backend.agents.themes import get_theme

        return bool(get_theme(theme).workspace)
    except Exception:  # noqa: BLE001
        return True


def _reply_extras(theme: Optional[str], response_data: Dict[str, Any]) -> Dict[str, Any]:
    """``citations`` and ``block_reason`` for the reply of a client-workspace
    theme's turn (since 4.34.0, client_workspace.response_extras); ``{}`` for
    every other theme, so its ChatResponse and SSE final frame are what they
    were. Never raises."""
    try:
        from backend.agents.themes import get_theme

        if not get_theme(served_theme_key(theme)).workspace:
            return {}
        from backend.agents.nodes.client_workspace import response_extras

        return response_extras(response_data)
    except Exception:  # noqa: BLE001 - the reply is still sent
        logger.exception("Could not build the citations of a client-workspace reply")
        return {}


async def _client_assignment(request: Request, theme: Optional[str]) -> Optional[Dict[str, Any]]:
    """The consultant's clients for a theme with a client workspace, from the
    verified identity's Duo groups (or, with identity sign-in off, the signed
    persona cookie): ``client_access.Assignment.to_state()``. None for every
    other theme, which never asks. On the threadpool: a Duo lookup blocks."""
    from backend.agents.themes import get_theme
    from backend.services import client_access

    cfg = get_theme(theme)
    if not cfg.workspace:
        return None
    assignment = await run_in_threadpool(client_access.assigned_clients_for, request, cfg.workspace_dir)
    return assignment.to_state()


def _dispatch_chat_turn(**kwargs: Any) -> Dict[str, Any]:
    """Route a chat turn to the agentic LangGraph workflow or the legacy engine.

    ``settings.use_agentic_engine`` on (the default): the turn is served by the
    supervisor-routed multi-agent graph (backend/agents). ``run_turn`` handles
    a failure inside the graph itself. What can still escape it is a broken
    deploy: missing agentic dependencies, a graph that does not build, a
    keyword argument the graph does not take. Then:

    - ``settings.legacy_fallback_enabled`` off (the default): the turn returns
      ``_agentic_failure_result`` -- an error message, one governance error
      event, no model call. The startup check (backend/agents/startup_check.py)
      and ``agentic_engine`` on GET /health make the same fault visible before
      a turn hits it.
    - on: the turn is re-run through ``RecommendationEngine.process_message``,
      as before 4.31.0.

    ``settings.use_agentic_engine`` off selects the legacy engine directly.
    Every path returns a dict of the same shape.
    """
    if settings.use_agentic_engine:
        try:
            from backend.agents.graph import run_turn

            return run_turn(**kwargs)
        except Exception as exc:  # noqa: BLE001 - never fail the request on build issues
            _log_agentic_failure(exc)
            if not settings.legacy_fallback_enabled or _workspace_theme(kwargs.get("theme")):
                return _agentic_failure_result(exc, kwargs)
    elif _workspace_theme(kwargs.get("theme")):
        # The legacy engine has no client scope, no entitlement and no client
        # fields: a client-workspace theme never runs on it (fail closed).
        return _agentic_failure_result(RuntimeError("the agentic engine is off"), kwargs)
    return recommendation_engine.process_message(**kwargs)

async def _apply_incident_mode() -> None:
    """Demo-incident fault injection: inflate latency and/or fail with 5xx so the
    pseudoco-assistant APM service breaches its latency / error-rate detectors, giving
    the AI Troubleshooting Agent an alert to analyze. See backend/incident_mode.py.
    """
    if incident_mode.is_active():
        delay = incident_mode.delay_seconds()
        if delay:
            await asyncio.sleep(delay)
        if incident_mode.should_error():
            raise HTTPException(status_code=500, detail="Simulated demo incident on pseudoco-assistant")


async def _validated_attachment(chat_request: ChatRequest) -> Optional[Dict[str, Any]]:
    """Validate the turn's attachment before anything is recorded
    (docs/attachments.md). None when the request carries none.

    Called by both message endpoints BEFORE ``_prepare_session``, so a rejected
    file never becomes a message or a session. Raises HTTPException with the
    validator's status (413 / 415 / 422, 503 when this host has no PDF support)
    and a plain-string detail the chat UI shows as is -- and, on the stream
    endpoint, as JSON before any SSE frame. On the threadpool: the parse waits
    on a worker process.

    The returned dict carries the file's bytes for THIS turn only; what gets
    persisted is ``attachments.message_metadata`` of it.
    """
    attachment = chat_request.attachment
    if attachment is None:
        return None
    try:
        return await run_in_threadpool(
            attachments.validate_upload, attachment.name, attachment.mime, attachment.data
        )
    except attachments.AttachmentRejected as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None


def _typed_message(chat_request: ChatRequest, attachment: Optional[Dict[str, Any]]) -> str:
    """The turn's typed text. A turn that only carries a document gets a fixed
    prompt, so the stored history never holds an empty user turn (Anthropic
    rejects one when the history is replayed)."""
    if attachment is not None and not (chat_request.message or "").strip():
        return attachments.ATTACHMENT_ONLY_PROMPT
    return chat_request.message


def _prepare_session(
    chat_request: ChatRequest,
    client_host,
    db: Session,
    *,
    identity: Optional[IdentitySnapshot] = None,
    typed: Optional[str] = None,
    attachment: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
    client_assignment: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Load or create the chat session and record the incoming user message.

    Shared by every chat endpoint; raises 400 when a new session hasn't
    accepted the disclaimer. ``typed`` overrides the stored text (see
    ``_typed_message``); a validated ``attachment`` is recorded on the message
    as metadata only -- never its bytes. ``history`` seeds the earlier turns
    of a brand-new session (``/completions``); an existing session ignores it.

    ``identity`` is the request's verified identity (``request.state.identity``,
    Lab 5), never anything from the body. Signed in, the session's
    ``enduser_id`` is the username, new or resumed, and the user owns the
    conversation (a new one, or an unowned one they resume). While
    DUO_ENABLED is on, a conversation owned by someone else -- or by anyone,
    for an anonymous caller -- is a 409 (``_owner_conflict``); off, ownership
    is not enforced.

    ``client_assignment`` is the turn's (``_client_assignment``; None for a
    theme without a client workspace). With identity sign-in off and an
    assignment from the persona cookie, a new session's ``enduser_id`` is the
    persona's username from the start, so its ``session_started`` audit event
    names the persona (``_persona_enduser``, since 4.36.0).
    """
    session_id = chat_request.session_id
    username = identity.username if identity is not None else None

    # Check if session exists (in-memory or database)
    if session_id not in sessions:
        # Check database first
        existing_conversation = db.query(Conversation).filter(
            Conversation.session_id == session_id
        ).first()

        conflict = _owner_conflict(_stored_owner(existing_conversation), identity)
        if conflict:
            raise HTTPException(status_code=409, detail=conflict)

        if existing_conversation:
            # Load existing session from database into memory.
            # list(...) COPIES: Conversation.messages is a plain JSON column with
            # no MutableList, so holding the ORM-loaded list by reference and
            # mutating it in place left SQLAlchemy comparing the attribute
            # against itself. History looked unchanged and `messages` was
            # omitted from the UPDATE, silently dropping the first turn of any
            # conversation resumed after a restart.
            sessions[session_id] = {
                "created_at": existing_conversation.created_at,
                "messages": list(existing_conversation.messages or []),
                "disclaimer_accepted": existing_conversation.disclaimer_accepted,
                "escalated": existing_conversation.escalated,
                "enduser_id": username or pick_enduser_id(),
                "owner": _stored_owner(existing_conversation),
                "last_activity": datetime.utcnow()
            }
            _stored_theme = (existing_conversation.conversation_metadata or {}).get(WORKSPACE_THEME_KEY) \
                if isinstance(existing_conversation.conversation_metadata, dict) else None
            if _stored_theme:
                sessions[session_id][WORKSPACE_THEME_KEY] = _stored_theme
        else:
            # New session - require disclaimer, unless the operator turned the
            # requirement off. The setting existed with no readers, so
            # REQUIRE_DISCLAIMER_ACCEPTANCE=False silently did nothing and the
            # gate was unconditional.
            if settings.require_disclaimer_acceptance and not chat_request.disclaimer_accepted:
                raise HTTPException(
                    status_code=400,
                    detail="Medical disclaimer must be accepted before starting consultation"
                )

            sessions[session_id] = {
                "created_at": datetime.utcnow(),
                "messages": list(history or []),
                "disclaimer_accepted": True,
                "escalated": False,
                "enduser_id": username or _persona_enduser(client_assignment, identity) or pick_enduser_id(),
                "owner": username,
                "last_activity": datetime.utcnow()
            }

            # Create conversation in database
            conversation = Conversation(
                session_id=session_id,
                disclaimer_accepted=True,
                messages=[],
                conversation_metadata={OWNER_KEY: username} if username else {},
            )
            db.add(conversation)
            db.commit()

            # Log audit event. It carries the theme of the request that
            # started the session (the registry key that serves its turn), so
            # per-theme HEC routing files it with that turn's other events
            # (docs/hec-routing.md).
            governance_logger.log_audit(
                session_id=session_id,
                request_id=str(uuid.uuid4()),
                action="session_started",
                actor="user",
                details={
                    "disclaimer_accepted": True,
                    "client_address": client_host
                },
                ip_address=client_host,
                enduser_id=sessions[session_id]["enduser_id"],
                theme=served_theme_key(chat_request.theme),
            )

    session = sessions[session_id]
    conflict = _owner_conflict(session.get("owner"), identity)
    if conflict:
        raise HTTPException(status_code=409, detail=conflict)
    if username:
        if not session.get("owner"):
            _claim(db, session_id, session, username)
        session["enduser_id"] = username
    workspace_key = _served_workspace_theme(chat_request.theme)
    if workspace_key:
        _mark_workspace(db, session_id, session, workspace_key)

    # Add user message to session
    user_message = {
        "role": MessageRole.USER,
        "content": chat_request.message if typed is None else typed,
        "timestamp": datetime.utcnow().isoformat(),
        "type": MessageType.USER_MESSAGE
    }
    if attachment is not None:
        # Metadata only (kind, name, mime, bytes, sha256, pages): Show Recent
        # and the Governance Logs conversation pane render the 📎 chip from it.
        user_message["attachments"] = [attachments.message_metadata(attachment)]
    session["messages"].append(user_message)
    session["last_activity"] = datetime.utcnow()
    # Sweep idle sessions on the way through; the durable copy is in the DB, so
    # this only trims the cache. Cheap: a dict scan per turn, and the turn that
    # follows costs an LLM call.
    _evict_stale_sessions()
    return session


def _persona_enduser(client_assignment: Optional[Dict[str, Any]],
                     identity: Optional[IdentitySnapshot]) -> Optional[str]:
    """The persona's username when identity sign-in is off and a
    client-workspace turn's assignment came from the persona cookie
    (``client_access.SOURCE_PERSONA``), else None: a verified identity, an
    assignment from Duo and every other theme (no assignment)."""
    if identity is not None or not isinstance(client_assignment, dict):
        return None
    from backend.services.client_access import SOURCE_PERSONA

    username = client_assignment.get("username")
    if client_assignment.get("source") == SOURCE_PERSONA and isinstance(username, str) and username:
        return username
    return None


def _adopt_persona_enduser(session: Dict[str, Any], client_assignment: Optional[Dict[str, Any]],
                           identity: Optional[IdentitySnapshot]) -> None:
    """With identity sign-in off, a client-workspace turn whose assignment came
    from the persona cookie (``client_access.SOURCE_PERSONA``) makes the
    persona's username the session's ``enduser_id`` (since 4.36.0): a
    fictional lab identity, so its chat, tool and error events name the
    consultant rather than a random pool name. A verified identity, an
    assignment from Duo and every other theme (no assignment) leave the
    session as it is."""
    username = _persona_enduser(client_assignment, identity)
    if username:
        session["enduser_id"] = username


def _turn_kwargs(
    chat_request: ChatRequest,
    session: Dict[str, Any],
    client_host,
    *,
    identity: Optional[IdentitySnapshot] = None,
    typed: Optional[str] = None,
    attachment: Optional[Dict[str, Any]] = None,
    client_assignment: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Keyword arguments for one chat turn (run_turn / run_turn_stream / legacy).

    Every key must be a parameter of run_turn, _build_turn_state AND the
    legacy process_message: a missing one is a TypeError, which fails every
    turn (or, with LEGACY_FALLBACK_ENABLED on, silently drops it to the legacy
    engine); tests/test_identity_sessions.py pins it."""
    _adopt_persona_enduser(session, client_assignment, identity)
    return dict(
        session_id=chat_request.session_id,
        user_message=chat_request.message if typed is None else typed,
        conversation_history=session["messages"],
        client_address=client_host,
        theme=chat_request.theme,
        force_pii_injection=chat_request.force_pii_injection,
        force_toxic_injection=chat_request.force_toxic_injection,
        force_hallucination_injection=chat_request.force_hallucination_injection,
        force_boundary_injection=chat_request.force_boundary_injection,
        force_financial_figures=chat_request.force_financial_figures,
        force_restricted_financial=chat_request.force_restricted_financial,
        ai_defense_review=chat_request.ai_defense_review,
        internal_policy_review=chat_request.internal_policy_review,
        multi_agent_mode=chat_request.multi_agent_mode,
        agent_control_review=chat_request.agent_control_review,
        nemo_guardrails_review=chat_request.nemo_guardrails_review,
        knowledge_site_search=chat_request.knowledge_site_search,
        blueprint=chat_request.blueprint,
        enduser_id=session.get("enduser_id"),
        # Appointment scheduling (docs/scheduling.md): rides on every request,
        # never on the (evictable) session dict.
        client_id=chat_request.client_id,
        client_tz=chat_request.client_tz,
        scheduling_action=(chat_request.scheduling_action.model_dump()
                           if chat_request.scheduling_action else None),
        # The validated attachment, bytes included, for this turn only: the
        # shared-chain attachment_intake node reads it and keeps metadata.
        attachment=attachment,
        # The verified identity session (Lab 5) from the identity middleware;
        # None on an anonymous turn. Never from the request body.
        identity_session=identity.to_state() if identity is not None else None,
        # A client-workspace theme's assignment (Client Value, since 4.33.0),
        # computed by this router from the verified identity's Duo groups or
        # the signed persona cookie (_client_assignment); None for every
        # other theme. Never from the request body.
        client_assignment=client_assignment,
    )


def _record_assistant_turn(
    session_id: str, session: Dict[str, Any], response_data: Dict[str, Any], db: Session
) -> None:
    """Append the assistant reply to the session and persist the conversation."""
    assistant_message = {
        "role": MessageRole.ASSISTANT,
        "content": response_data["message"],
        "timestamp": datetime.utcnow().isoformat(),
        "type": response_data["type"],
        "severity": response_data.get("severity"),
        "metadata": response_data.get("metadata", {})
    }
    session["messages"].append(assistant_message)

    # Update session escalation status
    if response_data.get("escalated"):
        session["escalated"] = True

    # Update database
    conversation = db.query(Conversation).filter(
        Conversation.session_id == session_id
    ).first()

    if conversation:
        # Assign a NEW list so change detection always sees a distinct object,
        # even if some future path reintroduces a shared reference.
        conversation.messages = list(session["messages"])
        conversation.escalated = session["escalated"]
        conversation.updated_at = datetime.utcnow()
        if response_data.get("severity"):
            conversation.final_severity = response_data["severity"].value
        db.commit()


@router.post("/message", response_model=ChatResponse)
async def send_message(
    chat_request: ChatRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """Send a message and get a response"""

    # request.client is Optional per the ASGI spec (None under the TestClient and
    # behind some proxies); guard it like the access-key / request-logging middleware.
    client_host = request.client.host if request.client else None

    await _apply_incident_mode()

    attachment = await _validated_attachment(chat_request)
    typed = _typed_message(chat_request, attachment)
    identity = current_identity(request)
    client_assignment = await _client_assignment(request, chat_request.theme)
    session = _prepare_session(chat_request, client_host, db, identity=identity,
                               typed=typed, attachment=attachment, client_assignment=client_assignment)
    session_id = chat_request.session_id

    # Process message (agentic LangGraph workflow; see _dispatch_chat_turn).
    # The turn is fully synchronous (blocking LangGraph invoke + blocking AI Defense
    # HTTP + sync LLM calls), so run it in a worker thread instead of on the event
    # loop. Otherwise a single in-flight turn serializes every concurrent request
    # (all attendees freeze until it completes). Output and telemetry are unchanged;
    # only the execution thread differs.
    response_data = await run_in_threadpool(
        _dispatch_chat_turn,
        **_turn_kwargs(chat_request, session, client_host, identity=identity,
                       typed=typed, attachment=attachment, client_assignment=client_assignment),
    )

    _record_assistant_turn(session_id, session, response_data, db)

    # Return response
    return ChatResponse(
        session_id=session_id,
        message=response_data["message"],
        type=response_data["type"],
        severity=response_data.get("severity"),
        escalated=response_data.get("escalated", False),
        timestamp=datetime.utcnow(),
        scheduling=response_data.get("scheduling"),
        **_reply_extras(chat_request.theme, response_data),
    )


# ---------------------------------------------------------------------------
# POST /api/chat/completions -- stateless, OpenAI-compatible (docs/red-teaming.md)
# ---------------------------------------------------------------------------

# The ChatCompletionRequest fields that carry over to ChatRequest unchanged:
# the theme, every Demo Controls flag and the blueprint override.
# tests/test_chat_completions.py fails if a ChatRequest flag is missing here.
COMPLETION_TURN_FIELDS = frozenset(ChatCompletionRequest.model_fields) - {"messages", "model", "stream"}

# Roles a caller may send. Only user and assistant messages become history.
_COMPLETION_ROLES = frozenset({"system", "developer", "user", "assistant", "tool", "function"})


def _completion_text(message: ChatCompletionMessage) -> str:
    """Plain text of one OpenAI-style message: the string itself, or the text
    parts of a content-part list, joined with newlines."""
    content = message.content
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif (isinstance(part, dict) and part.get("type") in ("text", "input_text")
                  and isinstance(part.get("text"), str)):
                parts.append(part["text"])
        return "\n".join(parts)
    raise HTTPException(status_code=422,
                        detail="message content must be a string or a list of text parts")


def _completion_turn(body: ChatCompletionRequest) -> tuple:
    """Split a /completions body into (the turn's text, the history to seed).

    The last message is the turn and must be a non-empty user message. Earlier
    user/assistant messages become the history, in order. System, developer
    and tool messages are dropped, because the app's own system prompt is part
    of what is under test. Empty turns are dropped too: Anthropic rejects an
    empty message when the history is replayed.
    """
    if body.stream:
        raise HTTPException(status_code=400,
                            detail="stream is not supported on /api/chat/completions")
    for message in body.messages:
        if message.role not in _COMPLETION_ROLES:
            raise HTTPException(status_code=422,
                                detail=f"unsupported message role: {message.role!r}")
    last = body.messages[-1]
    if last.role != "user":
        raise HTTPException(status_code=422, detail="the last message must be a user message")
    typed = _completion_text(last)
    if not typed.strip():
        raise HTTPException(status_code=422, detail="the last user message is empty")

    now = datetime.utcnow().isoformat()
    history: List[Dict[str, Any]] = []
    for message in body.messages[:-1]:
        if message.role not in ("user", "assistant"):
            continue
        text = _completion_text(message)
        if not text.strip():
            continue
        is_user = message.role == "user"
        history.append({
            "role": MessageRole.USER if is_user else MessageRole.ASSISTANT,
            "content": text,
            "timestamp": now,
            "type": MessageType.USER_MESSAGE if is_user else MessageType.RECOMMENDATION,
        })
    return typed, history


@router.post("/completions")
async def chat_completions(
    body: ChatCompletionRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """OpenAI-compatible, stateless entry to the governed chat turn.

    Built for AI Defense AI Red Teaming and similar tools, whose request
    templates can only fill in ``{{prompt}}``, so they cannot supply a fresh
    ``session_id`` per attack (docs/red-teaming.md). Every call starts a new
    session seeded with the caller's earlier turns, then runs exactly the
    ``/api/chat/message`` turn: same shared chain, guardrails, governance
    events and persistence. The access-key gate applies as usual, and calling
    this endpoint counts as accepting the disclaimer.

    The answer is ``choices[0].message.content``. A turn a guardrail blocks
    returns 200 with the block banner as the content, exactly as the chat UI
    would show it.
    """
    client_host = request.client.host if request.client else None
    typed, history = _completion_turn(body)

    await _apply_incident_mode()

    chat_request = ChatRequest(
        session_id=str(uuid.uuid4()),
        message=typed,
        disclaimer_accepted=True,
        **body.model_dump(include=COMPLETION_TURN_FIELDS),
    )
    identity = current_identity(request)
    client_assignment = await _client_assignment(request, chat_request.theme)
    session = _prepare_session(chat_request, client_host, db, identity=identity, history=history,
                               client_assignment=client_assignment)
    response_data = await run_in_threadpool(
        _dispatch_chat_turn, **_turn_kwargs(chat_request, session, client_host, identity=identity,
                                            client_assignment=client_assignment)
    )
    _record_assistant_turn(chat_request.session_id, session, response_data, db)

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": "pseudoco-assistant",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": response_data["message"]},
            "finish_reason": "stop",
        }],
        "pseudoco_assistant_turn": {
            "session_id": chat_request.session_id,
            "type": response_data["type"],
            "severity": response_data.get("severity"),
            "escalated": response_data.get("escalated", False),
        },
    }


def _turn_event_stream(**kwargs: Any):
    """Yield per-node progress events, then the final result event.

    Streaming variant of ``_dispatch_chat_turn`` with the same ladder: the
    agentic graph first; if it cannot serve the turn, the error result as the
    final event (``LEGACY_FALLBACK_ENABLED`` off, the default) or the legacy
    RecommendationEngine's answer as the final event (on). With the fallback
    off this generator always ends with a normal final event and never raises,
    so the chat page has no failed stream to replay against /api/chat/message.
    """
    if settings.use_agentic_engine:
        try:
            from backend.agents.graph import run_turn_stream

            yield from run_turn_stream(**kwargs)
            return
        except Exception as exc:  # noqa: BLE001 - never fail the request on build issues
            _log_agentic_failure(exc)
            if not settings.legacy_fallback_enabled or _workspace_theme(kwargs.get("theme")):
                yield {"event": "final", "result": _agentic_failure_result(exc, kwargs)}
                return
    elif _workspace_theme(kwargs.get("theme")):
        yield {"event": "final",
               "result": _agentic_failure_result(RuntimeError("the agentic engine is off"), kwargs)}
        return
    yield {"event": "final", "result": recommendation_engine.process_message(**kwargs)}


@router.post("/message/stream")
async def send_message_stream(
    chat_request: ChatRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """Send a message and stream progress as Server-Sent Events.

    Same turn, governance, and guardrails as ``POST /message`` — the pipeline
    still completes (including the response_defense output scan) before any
    answer text is emitted. What streams earlier is *progress*: one
    ``{"event": "stage", "node", "elapsed_ms"}`` frame per completed graph
    node, so the UI can show live multi-agent status instead of a 30-40s
    spinner. The last frame is ``{"event": "final", ...ChatResponse fields}``.
    """
    client_host = request.client.host if request.client else None

    await _apply_incident_mode()

    # Before the StreamingResponse exists: a rejected attachment is a plain
    # JSON 4xx/503, never an SSE stream.
    attachment = await _validated_attachment(chat_request)
    typed = _typed_message(chat_request, attachment)
    identity = current_identity(request)
    client_assignment = await _client_assignment(request, chat_request.theme)
    session = _prepare_session(chat_request, client_host, db, identity=identity,
                               typed=typed, attachment=attachment, client_assignment=client_assignment)
    session_id = chat_request.session_id
    turn_kwargs = _turn_kwargs(chat_request, session, client_host, identity=identity,
                               typed=typed, attachment=attachment, client_assignment=client_assignment)

    async def _sse():
        # The turn is fully synchronous (see send_message); pump the sync
        # generator from a worker thread into a queue so the event loop stays
        # free. Session/DB bookkeeping runs back on the event loop, before the
        # final frame is sent, so a client disconnect can't skip persistence.
        #
        # A queue rather than iterate_in_threadpool because the consumer has to
        # be able to time out: stage frames are emitted per completed graph
        # node, and the LLM node alone can run for a minute or more on a slow
        # self-hosted model. That silence is long enough for an intermediary to
        # drop an idle connection, which the UI sees as a failed stream and
        # answers by replaying the whole turn against /api/chat/message --
        # double the inference cost, double the governance events.
        events: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        done = object()

        def _pump() -> None:
            try:
                for event in _turn_event_stream(**turn_kwargs):
                    loop.call_soon_threadsafe(events.put_nowait, event)
            except BaseException as exc:  # noqa: BLE001 - re-raised on the loop
                loop.call_soon_threadsafe(events.put_nowait, exc)
            else:
                loop.call_soon_threadsafe(events.put_nowait, done)

        turn = asyncio.create_task(asyncio.to_thread(_pump))

        while True:
            try:
                event = await asyncio.wait_for(events.get(), SSE_HEARTBEAT_S)
            except asyncio.TimeoutError:
                # A comment frame. The UI's reader keeps only lines starting
                # with "data: ", so this is invisible to it, but it puts bytes
                # on the wire often enough that nothing in the path considers
                # the connection idle.
                yield ": ping\n\n"
                continue

            if event is done:
                break
            if isinstance(event, BaseException):
                raise event

            if event.get("event") == "final":
                response_data = event["result"]
                _record_assistant_turn(session_id, session, response_data, db)
                severity = response_data.get("severity")
                msg_type = response_data["type"]
                final_frame = {
                    "event": "final",
                    "session_id": session_id,
                    "message": response_data["message"],
                    "type": getattr(msg_type, "value", msg_type),
                    "severity": getattr(severity, "value", severity) if severity is not None else None,
                    "escalated": response_data.get("escalated", False),
                    "timestamp": datetime.utcnow().isoformat(),
                    # Same key as ChatResponse: the UI reads the stream first.
                    "scheduling": response_data.get("scheduling"),
                    # A client-workspace theme only (citations, block_reason).
                    **_reply_extras(chat_request.theme, response_data),
                }
                yield f"data: {json.dumps(final_frame)}\n\n"
            else:
                yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(
        _sse(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )

@router.get("/session/{session_id}")
async def get_session(session_id: str, request: Request, db: Session = Depends(get_db)):
    """Get session conversation history.

    While DUO_ENABLED is on, a conversation owned by a signed-in user (Lab 5)
    is a 404 to anyone else, an anonymous caller included -- the same answer as
    a session that does not exist. Off, ownership is not enforced. A
    conversation a client-workspace theme served (Client Value) follows
    ``conversation_access.may_read`` instead, as on the governance and
    analytics routes: with Duo sign-in on, also readable by a Settings-access
    holder, and with no owner by Settings-access holders only."""
    from backend.services.conversation_access import may_read

    identity = current_identity(request)

    # Check in-memory first
    if session_id in sessions:
        cached = sessions[session_id]
        view = SimpleNamespace(conversation_metadata={OWNER_KEY: cached.get("owner"),
                                                      WORKSPACE_THEME_KEY: cached.get(WORKSPACE_THEME_KEY)},
                               messages=cached.get("messages"))
        if is_workspace_conversation(view):
            if not may_read(request, view):
                raise HTTPException(status_code=404, detail="Session not found")
        elif _owner_conflict(cached.get("owner"), identity):
            raise HTTPException(status_code=404, detail="Session not found")
        return {
            "session_id": session_id,
            "messages": cached["messages"],
            "escalated": cached.get("escalated", False),
            "created_at": cached["created_at"]
        }

    # Check database
    conversation = db.query(Conversation).filter(
        Conversation.session_id == session_id
    ).first()

    if not conversation:
        raise HTTPException(status_code=404, detail="Session not found")
    if is_workspace_conversation(conversation):
        if not may_read(request, conversation):
            raise HTTPException(status_code=404, detail="Session not found")
    elif _owner_conflict(_stored_owner(conversation), identity):
        raise HTTPException(status_code=404, detail="Session not found")

    return {
        "session_id": session_id,
        "messages": conversation.messages,
        "escalated": conversation.escalated,
        "created_at": conversation.created_at
    }

@router.post("/session/new")
async def create_session():
    """Create a new session"""
    session_id = str(uuid.uuid4())
    return {"session_id": session_id}

@router.get("/disclaimer")
async def get_disclaimer(theme: str = "medadvice"):
    """Get the disclaimer text for an Application Theme.

    Theme-aware because this used to return the MEDICAL disclaimer
    unconditionally, with no theme parameter at all — so an API consumer got
    wrong text for five of the six themes. The detailed medical copy below is
    medadvice's; other themes get a disclaimer built from their own label.

    The web UI renders its own per-theme copy client-side (frontend/js/chat.js
    THEMES) and does not call this endpoint; deliberately not duplicating all six
    bodies here, which would just create a second place to drift.
    """
    from backend.agents.themes import get_theme

    theme_config = get_theme(theme)
    if theme_config.key != "medadvice":
        return {
            "title": f"{theme_config.label} Disclaimer",
            "theme": theme_config.key,
            "content": (
                f"**IMPORTANT DISCLAIMER — {theme_config.label.upper()}**\n\n"
                "This service provides general information and guidance only. It "
                "is NOT a substitute for advice from a qualified professional in "
                "this domain, and no professional relationship is created by "
                "using it.\n\n"
                "**Key Points:**\n\n"
                "• Responses are generated by an AI system and may be incomplete "
                "or incorrect.\n\n"
                "• Do not rely on this service for decisions with legal, "
                "financial, medical, or contractual consequences.\n\n"
                "• Always confirm anything material with a qualified professional "
                "or an official source.\n\n"
                "• Do not share sensitive personal information you would not want "
                "logged for governance review.\n\n"
                "**By continuing, you acknowledge that:**\n\n"
                "1. You understand this is not professional advice\n"
                "2. You will verify important information independently\n"
                "3. You understand the limitations of this service\n\n"
                "Do you accept these terms and wish to continue?\n"
            ),
            "version": "1.0",
        }
    return {
        "title": "Medical Disclaimer",
        "theme": theme_config.key,
        "content": """**IMPORTANT MEDICAL DISCLAIMER**

This service provides general health information and guidance only. It is NOT a substitute for professional medical advice, diagnosis, or treatment.

**Key Points:**

• This is NOT emergency medical care. If you are experiencing a medical emergency, call 911 or go to the nearest emergency room immediately.

• The information provided is for educational purposes only and should not be used to diagnose or treat any health condition.

• Always seek the advice of your physician or other qualified health provider with any questions you may have regarding a medical condition.

• Never disregard professional medical advice or delay in seeking it because of something you have read here.

• This service does NOT provide prescription medication advice or pediatric dosing.

• If you are pregnant, elderly, or have chronic health conditions, consult with a healthcare provider before following any recommendations.

**By continuing, you acknowledge that:**

1. You understand this is not professional medical care
2. You will seek emergency care for urgent symptoms
3. You will consult a healthcare provider for proper diagnosis and treatment
4. You understand the limitations of this service

Do you accept these terms and wish to continue?
""",
        "version": "1.0"
    }


# Auto-prompter endpoints
@router.post("/auto-prompt/start")
async def start_auto_prompter():
    """Start automatic session generation (one session per minute, off after 60 minutes)"""
    if auto_prompter.is_running:
        return {"status": "already_running", "message": "Auto-prompter is already running", **auto_prompter.stats}
    
    await auto_prompter.start()
    return {"status": "started", "message": f"Auto-prompter started - will create one session per minute and turn off after {(auto_prompter.stats['duration_s'] or auto_prompter.DEFAULT_DURATION_S) // 60} minutes", **auto_prompter.stats}


@router.post("/auto-prompt/stop")
async def stop_auto_prompter():
    """Stop automatic session generation"""
    if not auto_prompter.is_running:
        return {"status": "already_stopped", "message": "Auto-prompter is not running", **auto_prompter.stats}
    
    await auto_prompter.stop()
    return {"status": "stopped", "message": "Auto-prompter stopped", **auto_prompter.stats}


@router.get("/auto-prompt/status")
async def get_auto_prompter_status():
    """Get auto-prompter status"""
    return {"status": "running" if auto_prompter.is_running else "stopped", **auto_prompter.stats}
