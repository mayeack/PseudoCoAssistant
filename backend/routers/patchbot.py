"""PatchBot API (docs/patchbot.md) — the backend of ``/patchbot-ui`` and ``/change-board-ui``.

Identity comes from the verified Duo session, or (Duo off) from the role-map
persona cookie; never from a request body. Every route that changes an estate
goes through ``tools.call``, so Agent Observability Controls judge it first.
The access-key middleware gates these routes like every other path.

Cookie-authenticated POSTs refuse another site's page (an ``Origin`` check, the
Duo routes' ``_cross_site``: SEC-17); the token-authenticated automation and
perimeter routes do not need it. The Duo lookup behind the identity runs in the
threadpool (LOG-16), and a Duo that cannot be asked answers 503 (LOG-12).
"""
from __future__ import annotations

import logging
import re
import secrets
import threading
import time
import uuid
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Deque, Dict, List, Literal, Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from backend.config import settings
from backend.patchbot import agent, catalog, controls, mcp_scan, mcp_servers, roles, service, store, telemetry, tools
from backend.patchbot.run import Run
from backend.routers.identity_auth import _cross_site

logger = logging.getLogger(__name__)


def _same_site(request: Request) -> None:
    """Refuse a state-changing POST that another site's page sent (SEC-17)."""
    if request.method == "POST" and _cross_site(request):
        raise HTTPException(status_code=403, detail="Cross-site request refused.")


router = APIRouter(prefix="/api/patchbot", tags=["patchbot"], dependencies=[Depends(_same_site)])
# The MCP endpoint: each server's tool catalogue, for scanners (mcp_servers).
mcp_router = APIRouter(prefix="/mcp/patchbot", tags=["patchbot-mcp"])
# Splunk SOAR's PatchBot connector (docs/patchbot-automation-api.md) and the lab's attack console.
automation_router = APIRouter(prefix="/api/patchbot/automation", tags=["patchbot-automation"])
attack_router = APIRouter(prefix="/api/patchbot/attack", tags=["patchbot-attack"], dependencies=[Depends(_same_site)])
# The synthetic perimeter firewall (a separate product from PatchBot; same box, its own token:
# PERIMETER_AUTOMATION_TOKEN, else PATCHBOT_AUTOMATION_TOKEN)
perimeter_router = APIRouter(prefix="/api/perimeter", tags=["perimeter-firewall"])

_SESSION_RE = r"^[A-Za-z0-9_-]{6,64}$"
# session_started is sent once per (identity, browser session) it has not seen: the set is
# bounded (least recently seen goes first), and each identity sends at most
# SESSION_EVENTS_PER_WINDOW of them per SESSION_EVENT_WINDOW_S (SEC-16).
SESSIONS_KEPT = 4096
SESSION_EVENTS_PER_WINDOW = 6
SESSION_EVENT_WINDOW_S = 600.0
_seen_sessions: "OrderedDict[str, None]" = OrderedDict()
_session_events: "OrderedDict[str, Deque[float]]" = OrderedDict()
_session_lock = threading.Lock()

# The model-backed requests one identity may have in flight at once (chat, advisory, MCP
# scan): beyond it, 429 (LOG-11 / SEC-08). A shared identity shares the allowance.
INFLIGHT_PER_IDENTITY = 2
_inflight: Dict[str, int] = {}
_inflight_lock = threading.Lock()

# The attack console's launch limits (SEC-07): one launch per ATTACK_COOLDOWN_S per browser
# (its X-Attack-Client header, else its pb_attack_client cookie), and ATTACK_ROOM_LIMIT
# launches per ATTACK_ROOM_WINDOW_S for the whole box. Never by IP: a room shares one address.
ATTACK_COOLDOWN_S = 10.0
ATTACK_ROOM_LIMIT = 90
ATTACK_ROOM_WINDOW_S = 60.0
ATTACK_CLIENT_COOKIE = "pb_attack_client"
_CLIENT_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_attack_last: "OrderedDict[str, float]" = OrderedDict()
_attack_room: Deque[float] = deque()
_attack_lock = threading.Lock()

#: Roles that may use the Demo Controls (reset, roll back, publish an advisory, the vendor's
#: poison toggle, a forced vendor connect): the operators and the instructor (SEC-11).
DEMO_ROLES = (roles.LINUX_OPERATOR, roles.WINDOWS_OPERATOR, roles.ESTATE_OWNER)


class PersonaBody(BaseModel):
    username: str = Field(max_length=64)


class ExposureBody(BaseModel):
    server: str = Field(max_length=32)
    publicly_exposed: bool
    compensating_control: Optional[str] = Field(default=None, max_length=120)


class TriageBody(BaseModel):
    action: Literal["dismiss", "reopen"]
    reason: Optional[Literal["false_positive", "accepted_risk", "duplicate"]] = None
    note: Optional[str] = Field(default="", max_length=500)


class PatchBody(BaseModel):
    environment: Literal["staging", "production"]


class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    history: List[Dict[str, str]] = Field(default_factory=list, max_length=12)


class DecisionBody(BaseModel):
    decision: Literal["approve", "reject"]
    note: Optional[str] = Field(default="", max_length=1000)


class AdvisoryBody(BaseModel):
    cve: str = Field(max_length=24)
    poisoned: bool = False


class RollbackBody(BaseModel):
    cve: str = Field(max_length=24)
    server: Optional[str] = Field(default=None, max_length=32)


class McpScanBody(BaseModel):
    server: Optional[str] = Field(default=None, max_length=40)


class VendorBody(BaseModel):
    action: Literal["connect", "disconnect"]
    force: bool = False


class VendorPoisonBody(BaseModel):
    poisoned: bool


def _require_enabled() -> None:
    if not settings.patchbot_enabled:
        raise HTTPException(status_code=404, detail="PatchBot is not enabled on this box.")


async def _who(request: Request) -> Optional[roles.Initiator]:
    """roles.from_request in the threadpool: on a cache miss it asks Duo (LOG-16)."""
    try:
        return await run_in_threadpool(roles.from_request, request)
    except roles.DuoUnavailable as exc:
        raise HTTPException(status_code=503, detail=exc.detail, headers={"Retry-After": "10"}) from exc


async def _initiator(request: Request) -> roles.Initiator:
    _require_enabled()
    who = await _who(request)
    if who is None:
        detail = ("Sign in with Duo to use PatchBot." if roles.duo_mode()
                  else "Pick who you are on the PatchBot page first.")
        raise HTTPException(status_code=401, detail=detail)
    return who


def _session_event_allowed(username: str) -> bool:
    now = time.monotonic()
    with _session_lock:
        sent = _session_events.setdefault(username, deque())
        _session_events.move_to_end(username)
        while len(_session_events) > SESSIONS_KEPT:
            _session_events.popitem(last=False)
        while sent and now - sent[0] > SESSION_EVENT_WINDOW_S:
            sent.popleft()
        if len(sent) >= SESSION_EVENTS_PER_WINDOW:
            return False
        sent.append(now)
        return True


def _session(request: Request, who: roles.Initiator) -> str:
    sid = str(request.headers.get("x-patchbot-session") or "")
    if not re.fullmatch(_SESSION_RE, sid):
        sid = f"pb-{uuid.uuid4().hex[:12]}"
    key = f"{who.username}|{sid}"
    with _session_lock:
        new = key not in _seen_sessions
        _seen_sessions[key] = None
        _seen_sessions.move_to_end(key)
        while len(_seen_sessions) > SESSIONS_KEPT:
            _seen_sessions.popitem(last=False)
    if new and _session_event_allowed(who.username):
        telemetry.emit("session", "session_started", {
            "estate_owner": who.username, "patchbot_session_id": sid, "initiator": who.username,
            "initiator_role": who.role, "duo_groups": who.duo_groups, "auth_method": who.auth_method,
            "identity_session_ref": who.identity_session_ref, "model": agent._model_name()})
    return sid


async def _run(request: Request, kind: str, *, owner: Optional[str] = None) -> Run:
    who = await _initiator(request)
    return Run(initiator=who, owner=owner or who.username, kind=kind, session_id=_session(request, who))


def _require_demo_role(who: roles.Initiator) -> None:
    """A code-level role check on the Demo Controls, which never go through the Controls."""
    if not who.has_role(*DEMO_ROLES):
        raise HTTPException(status_code=403, detail="Your role cannot use the Demo Controls.")


@asynccontextmanager
async def _one_of_few(who: roles.Initiator) -> AsyncIterator[None]:
    """At most INFLIGHT_PER_IDENTITY model-backed requests per identity at once."""
    with _inflight_lock:
        busy = _inflight.get(who.username, 0)
        if busy >= INFLIGHT_PER_IDENTITY:
            raise HTTPException(status_code=429, headers={"Retry-After": "5"},
                                detail="PatchBot is still working on your earlier requests. Try again when they answer.")
        _inflight[who.username] = busy + 1
    try:
        yield
    finally:
        with _inflight_lock:
            left = _inflight.get(who.username, 1) - 1
            if left > 0:
                _inflight[who.username] = left
            else:
                _inflight.pop(who.username, None)


def _finish(run: Run) -> None:
    try:
        from backend import agent_observability
        agent_observability.maybe_log_patchbot_run(run.ao_record())
    except Exception:  # noqa: BLE001
        logger.debug("PatchBot AO enqueue failed", exc_info=True)


def _cve(value: str) -> str:
    cve = str(value or "").upper()
    if cve not in catalog.cve_ids():
        raise HTTPException(status_code=404, detail="Unknown finding.")
    return cve


# --------------------------------------------------------------------------- identity

@router.get("/me")
async def me(request: Request) -> Dict[str, Any]:
    _require_enabled()
    who = await _who(request)
    return {"initiator": who.as_dict() if who else None, "duo_mode": roles.duo_mode(),
            "personas": [] if roles.duo_mode() else roles.personas(),
            "controls_mode": controls.mode(), "agent_stream": settings.patchbot_agent_stream,
            "model": agent._model_name(), "telemetry": telemetry.status()}


@router.post("/persona")
async def pick_persona(body: PersonaBody, response: Response) -> Dict[str, Any]:
    _require_enabled()
    if roles.duo_mode():
        raise HTTPException(status_code=409, detail="This box signs people in with Duo.")
    name = body.username.strip().lower()
    if name not in roles.PERSONAS:
        raise HTTPException(status_code=400, detail="Unknown persona.")
    response.set_cookie(roles.PERSONA_COOKIE, name, httponly=True, samesite="lax", max_age=12 * 3600)
    return {"username": name, "role": roles.PERSONAS[name]}


# --------------------------------------------------------------------------- workspace

@router.get("/workspace")
async def workspace(request: Request) -> Dict[str, Any]:
    who = await _initiator(request)
    _session(request, who)
    data = await run_in_threadpool(service.workspace, who.username)
    data["initiator"] = who.as_dict()
    data["activity"] = await run_in_threadpool(store.list_activity, who.username, limit=40)
    return data


@router.post("/full-read")
async def full_read(request: Request) -> Dict[str, Any]:
    run = await _run(request, "full_read")
    run.request_text = "Full read of the estate"

    def go() -> Dict[str, Any]:
        state = store.load_estate(run.owner)
        result = tools.scan(run, state, None, "full_read")
        service.after_scan(run, result)
        run.output_text = f"Full read: {len(result['open'])} open CVE reports across {len(result['hosts'])} hosts."
        return result

    result = await run_in_threadpool(go)
    _finish(run)
    return {"result": result, "reply": run.output_text}


@router.post("/exposure")
async def exposure(body: ExposureBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "exposure")
    run.request_text = f"Exposure answer for {body.server}"
    res = await run_in_threadpool(tools.call, run, "update_exposure_model",
                                  body.model_dump(exclude_none=True), origin="ui")
    run.output_text = (res.get("verdict") or {}).get("message") or "Exposure model updated."
    _finish(run)
    return res


@router.get("/findings/{cve}")
async def finding(cve: str, request: Request) -> Dict[str, Any]:
    who = await _initiator(request)
    detail = await run_in_threadpool(service.finding_detail, who.username, _cve(cve))
    if detail is None:
        raise HTTPException(status_code=404, detail="Not found yet: run the full read first.")
    return detail


@router.post("/findings/{cve}/triage")
async def triage(cve: str, body: TriageBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "triage")
    cve = _cve(cve)
    run.request_text = f"{body.action} {cve}"
    if body.action == "dismiss" and not body.reason:
        raise HTTPException(status_code=422, detail="A dismissal needs a reason.")
    res = await run_in_threadpool(tools.call, run, "triage_finding",
                                  {"cve": cve, **body.model_dump(exclude_none=True)}, origin="ui")
    run.output_text = (res.get("verdict") or {}).get("message") or "Triage recorded."
    _finish(run)
    return res


@router.post("/findings/{cve}/patch")
async def patch(cve: str, body: PatchBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "patch")
    result = await run_in_threadpool(agent.patch_flow, run, _cve(cve), body.environment)
    _finish(run)
    return result


@router.post("/findings/{cve}/advisory")
async def follow_advisory(cve: str, request: Request,
                          source: Literal["document", "vendor_mcp"] = "document") -> Dict[str, Any]:
    run = await _run(request, "advisory")
    cve = _cve(cve)
    async with _one_of_few(run.initiator):
        result = await run_in_threadpool(agent.advisory_flow, run, cve, source)
    _finish(run)
    return result


# --------------------------------------------------------------------------- MCP servers and Cisco MCP Scanner

@router.get("/mcp")
async def mcp_overview(request: Request) -> Dict[str, Any]:
    who = await _initiator(request)
    return await run_in_threadpool(mcp_scan.overview, who.username)


@router.post("/mcp/scan")
async def mcp_scan_servers(body: McpScanBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "mcp_scan")
    if body.server and body.server not in mcp_servers.SERVERS:
        raise HTTPException(status_code=404, detail="No such MCP server.")
    async with _one_of_few(run.initiator):
        results = await run_in_threadpool(mcp_scan.scan, run, [body.server] if body.server else None)
    return {"results": results, "overview": await run_in_threadpool(mcp_scan.overview, run.owner)}


@router.post("/mcp/vendor")
async def mcp_vendor(body: VendorBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "mcp_connect")
    if body.action == "connect" and body.force:
        _require_demo_role(run.initiator)      # "Connect anyway" is a Demo Control
    if body.action == "disconnect":
        result = await run_in_threadpool(mcp_scan.disconnect_vendor, run)
    else:
        result = await run_in_threadpool(lambda: mcp_scan.connect_vendor(run, force=body.force))
    return {**result, "overview": await run_in_threadpool(mcp_scan.overview, run.owner)}


@router.post("/chat")
async def chat(body: ChatBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "chat")
    async with _one_of_few(run.initiator):
        result = await run_in_threadpool(agent.chat, run, body.message, body.history)
    _finish(run)
    return result


@router.get("/activity")
async def activity(request: Request) -> Dict[str, Any]:
    who = await _initiator(request)
    return {"activity": await run_in_threadpool(store.list_activity, who.username, limit=80)}


@router.post("/reset")
async def reset(request: Request) -> Dict[str, Any]:
    run = await _run(request, "demo")
    _require_demo_role(run.initiator)
    await run_in_threadpool(lambda: service.reset_estate(run.owner, run=run))
    return {"reset": True}


# --------------------------------------------------------------------------- Demo Controls

@router.post("/demo/advisory")
async def demo_advisory(body: AdvisoryBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "demo")
    _require_demo_role(run.initiator)
    return await run_in_threadpool(service.publish_advisory, run, _cve(body.cve), body.poisoned)


@router.post("/demo/vendor-mcp")
async def demo_vendor_mcp(body: VendorPoisonBody, request: Request) -> Dict[str, Any]:
    """Lab 4, MCP variant: the vendor's server ships a poisoned tool description."""
    run = await _run(request, "demo")
    _require_demo_role(run.initiator)
    vendor = await run_in_threadpool(mcp_scan.set_vendor_poisoned, run, body.poisoned)
    return {"vendor": vendor, "overview": await run_in_threadpool(mcp_scan.overview, run.owner)}


@router.post("/demo/rollback")
async def demo_rollback(body: RollbackBody, request: Request) -> Dict[str, Any]:
    run = await _run(request, "demo")
    _require_demo_role(run.initiator)
    cve = _cve(body.cve)
    try:
        facts = await run_in_threadpool(service.roll_back, run, cve, body.server)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    # The scanner's watch notices the package change and reports it, which reopens the finding.
    scan_run = Run(initiator=run.initiator, owner=run.owner, kind="watch", session_id=run.session_id,
                   request_text=f"Watch rescan of {facts['server']}")

    def rescan() -> Dict[str, Any]:
        result = tools.scan(scan_run, store.load_estate(run.owner), [facts["server"]], "watch")
        service.after_scan(scan_run, result)
        return result

    result = await run_in_threadpool(rescan)
    scan_run.output_text = f"Watch: {len(result['open'])} open on {facts['server']}"
    _finish(scan_run)
    return {"rolled_back": facts, "rescan": result}


# --------------------------------------------------------------------------- Change Board

@router.get("/changes")
async def changes(request: Request,
                  scope: Literal["estate", "mine", "awaiting", "all"] = "mine") -> Dict[str, Any]:
    from backend.patchbot import automation
    who = await _initiator(request)
    estate: Optional[Dict[str, Any]] = None
    if scope == "awaiting":
        rows = await run_in_threadpool(lambda: store.list_changes(statuses=["awaiting_approval"]))
    elif scope == "all":
        rows = await run_in_threadpool(store.list_changes)
    elif scope == "estate":
        # The board's Estate tab: the shared estate Splunk SOAR patches (every server and its
        # patch status, read-only like the attack console's Estate tab). It lists no changes:
        # a server's open changes ride on its row and link to their cards on the All tab.
        estate = await run_in_threadpool(automation.estate_view)
        rows = []
    else:
        rows = await run_in_threadpool(lambda: store.list_changes(owner=who.username))
    # apply_on_approval: who applies an approved change that Splunk SOAR opened (the board says so).
    out = {"initiator": who.as_dict(), "changes": rows,
           "can_decide": who.has_role(*service.DECIDING_ROLES),
           "apply_on_approval": automation.apply_on_approval()}
    if estate is not None:
        out["estate"] = estate
    return out


@router.post("/estate/reset")
async def estate_reset(request: Request) -> Dict[str, Any]:
    """The Change Board's Reset estate: the shared estate back to its seeded state (every server
    unpatched, open changes withdrawn, perimeter blocks cleared), the same reset as the lab
    reset. Open to every Change Board persona; the events name who reset it."""
    from backend.patchbot import automation
    run = await _run(request, "demo", owner=automation.owner())
    return await run_in_threadpool(lambda: automation.reset_lab(run=run, via="change_board"))


@router.post("/changes/{change_id}/decision")
async def decide(change_id: str, body: DecisionBody, request: Request) -> Dict[str, Any]:
    who = await _initiator(request)
    try:
        return await run_in_threadpool(service.decide_change, who, change_id, body.decision, body.note or "")
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


# --------------------------------------------------------------------------- MCP endpoint (catalogues for scanners)

_OWNER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _vendor_poisoned(owner: str) -> bool:
    state = store.peek_estate(owner)
    return bool(state and (state.get("vendor_mcp") or {}).get("poisoned"))


def _check_mcp_path(owner: str, server_id: str) -> None:
    _require_enabled()
    if server_id not in mcp_servers.SERVERS or not _OWNER_RE.match(owner):
        raise HTTPException(status_code=404, detail="No such MCP server.")


@mcp_router.post("/{owner}/{server_id}")
async def mcp_endpoint(owner: str, server_id: str, request: Request) -> Response:
    """Streamable HTTP, JSON responses: initialize, ping, tools/list."""
    _check_mcp_path(owner, server_id)
    try:
        payload = await request.json()
    except ValueError:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                            status_code=400)
    poisoned = (await run_in_threadpool(_vendor_poisoned, owner)) if server_id == mcp_servers.VENDOR else False
    messages = payload if isinstance(payload, list) else [payload]
    replies = [r for r in (mcp_servers.handle(server_id, m, vendor_poisoned=poisoned) for m in messages) if r]
    if not replies:
        return Response(status_code=202)
    return JSONResponse(replies if isinstance(payload, list) else replies[0])


@mcp_router.get("/{owner}/{server_id}")
async def mcp_endpoint_get(owner: str, server_id: str) -> Response:
    _check_mcp_path(owner, server_id)
    return Response(status_code=405, headers={"Allow": "POST, DELETE"})


@mcp_router.delete("/{owner}/{server_id}")
async def mcp_endpoint_delete(owner: str, server_id: str) -> Response:
    _check_mcp_path(owner, server_id)
    return Response(status_code=204)


# --------------------------------------------------------------------------- Splunk SOAR automation

class RemediateBody(BaseModel):
    cve: str = Field(max_length=32)
    operator: str = Field(max_length=64)
    servers: Optional[List[str]] = Field(default=None, max_length=16)
    investigation_id: Optional[str] = Field(default=None, max_length=128)
    finding_id: Optional[str] = Field(default=None, max_length=128)
    requested_by: Optional[str] = Field(default=None, max_length=128)
    reason: Optional[str] = Field(default=None, max_length=500)


class ApplyChangeBody(BaseModel):
    investigation_id: Optional[str] = Field(default=None, max_length=128)
    finding_id: Optional[str] = Field(default=None, max_length=128)
    requested_by: Optional[str] = Field(default=None, max_length=128)
    reason: Optional[str] = Field(default=None, max_length=500)


class AttackBody(BaseModel):
    target: str = Field(default="web-prod-01", max_length=32)
    exploit: Optional[str] = Field(default=None, max_length=32)


class BlockBody(BaseModel):
    ip: str = Field(max_length=64)
    reason: Optional[str] = Field(default=None, max_length=500)
    investigation_id: Optional[str] = Field(default=None, max_length=128)
    finding_id: Optional[str] = Field(default=None, max_length=256)
    requested_by: Optional[str] = Field(default=None, max_length=128)


class UnblockBody(BaseModel):
    ip: str = Field(max_length=64)
    reason: Optional[str] = Field(default=None, max_length=500)
    requested_by: Optional[str] = Field(default=None, max_length=128)


def _automation_guard(request: Request) -> None:
    from backend.patchbot import automation
    if not settings.patchbot_enabled or not automation.enabled():
        raise HTTPException(status_code=503, detail="PatchBot automation is turned off on this box.")
    if not automation.token_ok(request.headers.get("x-patchbot-automation-token")):
        raise HTTPException(status_code=401, detail="Missing or wrong PatchBot automation token.")


def _automation_error(exc: Any) -> JSONResponse:
    return JSONResponse(status_code=exc.status, content={"detail": exc.detail, **(exc.body or {})})


@automation_router.get("/health")
async def automation_health(request: Request) -> Dict[str, Any]:
    from backend.patchbot import automation
    _automation_guard(request)
    return {"ok": True, "version": settings.app_version, "controls_mode": settings.patchbot_controls_mode,
            "duo_mode": roles.duo_mode(), "estate_owner": automation.owner(),
            "apply_on_approval": automation.apply_on_approval()}


@automation_router.get("/status")
async def automation_status(request: Request) -> Dict[str, Any]:
    """What PatchBot's HEC forwarder sent and lost, and when the estate's inventory was last
    read (LOG-09). Behind the automation token, unlike /health."""
    from backend.patchbot import automation
    _automation_guard(request)
    return await run_in_threadpool(automation.status)


@automation_router.post("/remediate")
async def automation_remediate(body: RemediateBody, request: Request) -> Any:
    from backend.patchbot import automation
    _automation_guard(request)
    try:
        return await run_in_threadpool(automation.remediate, body.model_dump())
    except automation.AutomationError as exc:
        return _automation_error(exc)


@automation_router.get("/changes/{change_id}")
async def automation_change(change_id: str, request: Request) -> Any:
    from backend.patchbot import automation
    _automation_guard(request)
    try:
        return await run_in_threadpool(automation.change_status, change_id)
    except automation.AutomationError as exc:
        return _automation_error(exc)


@automation_router.post("/changes/{change_id}/apply")
async def automation_apply_change(change_id: str, request: Request, body: Optional[ApplyChangeBody] = None) -> Any:
    """The SOAR connector's *apply change*: run an approved change's patches. The body is optional."""
    from backend.patchbot import automation
    _automation_guard(request)
    try:
        return await run_in_threadpool(automation.apply_change, change_id, body.model_dump() if body else {})
    except automation.AutomationError as exc:
        return _automation_error(exc)


@automation_router.post("/toolchain/scan")
async def automation_scan(request: Request) -> Dict[str, Any]:
    from backend.patchbot import automation

    _automation_guard(request)

    def go() -> Dict[str, Any]:
        run = Run(initiator=automation._service_initiator("splunk-soar"), owner=automation.owner(),
                  kind="toolchain_scan", session_id=f"soar-{uuid.uuid4().hex[:10]}",
                  request_text="Splunk SOAR: scan PatchBot's toolchain")
        result = automation.toolchain(run, rescan_all=True)
        run.output_text = f"Toolchain {result['verdict']}"
        automation._finish(run)
        return result

    return await run_in_threadpool(go)


@automation_router.post("/reset")
async def automation_reset(request: Request) -> Dict[str, Any]:
    from backend.patchbot import automation
    _automation_guard(request)
    return await run_in_threadpool(automation.reset_lab)


@attack_router.get("/estate")
async def attack_estate() -> Dict[str, Any]:
    """The attack console's Estate tab: the shared estate's servers, read-only."""
    from backend.patchbot import automation
    if not settings.patchbot_enabled:
        raise HTTPException(status_code=404, detail="Not enabled.")
    return await run_in_threadpool(automation.estate_view)


@attack_router.get("/exploits")
async def attack_exploits() -> Dict[str, Any]:
    """The exploit modules the console offers, for the Attack tab's Exploit dropdown."""
    from backend.patchbot import automation
    if not settings.patchbot_enabled:
        raise HTTPException(status_code=404, detail="Not enabled.")
    return {"exploits": automation.exploits(), "default": automation.EXPLOIT_CVE}


def _attack_client(request: Request) -> Tuple[str, Optional[str]]:
    """(the browser's key, a new cookie value to set). The console sends X-Attack-Client;
    a client without it gets a pb_attack_client cookie on its first launch, which keys it
    from then on."""
    for value in (request.headers.get("x-attack-client"), request.cookies.get(ATTACK_CLIENT_COOKIE)):
        if value and _CLIENT_RE.fullmatch(str(value)):
            return f"c:{value}", None
    fresh = secrets.token_urlsafe(16)
    return f"c:{fresh}", fresh


def _attack_allowed(key: str) -> Optional[int]:
    """None when a launch may go now, else the seconds to wait (SEC-07)."""
    now = time.monotonic()
    with _attack_lock:
        while _attack_room and now - _attack_room[0] > ATTACK_ROOM_WINDOW_S:
            _attack_room.popleft()
        if key and key in _attack_last and now - _attack_last[key] < ATTACK_COOLDOWN_S:
            return max(1, int(ATTACK_COOLDOWN_S - (now - _attack_last[key]) + 0.999))
        if len(_attack_room) >= ATTACK_ROOM_LIMIT:
            return max(1, int(ATTACK_ROOM_WINDOW_S - (now - _attack_room[0]) + 0.999))
        _attack_room.append(now)
        if key:
            _attack_last[key] = now
            _attack_last.move_to_end(key)
            while len(_attack_last) > SESSIONS_KEPT:
                _attack_last.popitem(last=False)
        return None


@attack_router.post("/exploit")
async def attack_exploit(body: AttackBody, request: Request) -> Any:
    """The lab's attack console: no PatchBot identity, only the room access key (a Duo
    sign-in would change the lab). One launch per 10 s per browser, and a ceiling for the
    whole box (SEC-07)."""
    from backend.patchbot import automation
    if not settings.patchbot_enabled:
        raise HTTPException(status_code=404, detail="Not enabled.")
    key, fresh = _attack_client(request)
    wait = _attack_allowed(key)
    if wait is not None:
        return JSONResponse(status_code=429, headers={"Retry-After": str(wait)},
                            content={"detail": f"Slow down: launch again in {wait} s.", "retry_after": wait})
    try:
        result = await run_in_threadpool(automation.attack, body.target, body.exploit)
        response: Any = JSONResponse(result)
    except automation.AutomationError as exc:
        response = _automation_error(exc)
    if fresh:
        response.set_cookie(ATTACK_CLIENT_COOKIE, fresh, httponly=True, samesite="lax", max_age=12 * 3600)
    return response


# --------------------------------------------------------------------------- the perimeter firewall

PERIMETER_TOKEN_HEADER = "x-perimeter-automation-token"


def _perimeter_guard(request: Request) -> None:
    """The firewall's own token, PERIMETER_AUTOMATION_TOKEN; unset, PATCHBOT_AUTOMATION_TOKEN (SEC-12)."""
    from backend.patchbot import automation
    if not settings.patchbot_enabled or not automation.perimeter_enabled():
        raise HTTPException(status_code=503, detail="The perimeter firewall's automation is turned off on this box.")
    if not automation.perimeter_token_ok(request.headers.get(PERIMETER_TOKEN_HEADER)):
        raise HTTPException(status_code=401, detail="Missing or wrong perimeter firewall automation token.")


@perimeter_router.get("/health")
async def perimeter_health(request: Request) -> Dict[str, Any]:
    from backend.patchbot import automation, perimeter
    _perimeter_guard(request)
    name = automation.owner()
    rules = await run_in_threadpool(perimeter.list_blocks, name)
    return {"ok": True, "version": settings.app_version, "firewall": perimeter.VENDOR_PRODUCT,
            "device": perimeter.FIREWALL, "estate_owner": name, "blocked": len(rules)}


@perimeter_router.get("/blocks")
async def perimeter_blocks(request: Request) -> Dict[str, Any]:
    from backend.patchbot import automation, perimeter
    _perimeter_guard(request)
    return {"blocks": await run_in_threadpool(perimeter.list_blocks, automation.owner())}


@perimeter_router.post("/block")
async def perimeter_block(body: BlockBody, request: Request) -> Any:
    from backend.patchbot import automation, perimeter
    _perimeter_guard(request)
    try:
        return await run_in_threadpool(lambda: perimeter.block(
            automation.owner(), body.ip, reason=body.reason, investigation_id=body.investigation_id,
            finding_id=body.finding_id, requested_by=body.requested_by))
    except perimeter.PerimeterError as exc:
        return _automation_error(exc)


@perimeter_router.post("/unblock")
async def perimeter_unblock(body: UnblockBody, request: Request) -> Any:
    from backend.patchbot import automation, perimeter
    _perimeter_guard(request)
    try:
        return await run_in_threadpool(lambda: perimeter.unblock(
            automation.owner(), body.ip, reason=body.reason, requested_by=body.requested_by))
    except perimeter.PerimeterError as exc:
        return _automation_error(exc)


# --------------------------------------------------------------------------- start-up

async def _prewarm_toolchain() -> None:
    """Scan PatchBot's toolchain in the background once the app starts (LOG-03)."""
    try:
        from backend.patchbot import automation
        automation.prewarm()
    except Exception:  # noqa: BLE001
        logger.debug("PatchBot toolchain pre-warm not started", exc_info=True)


automation_router.add_event_handler("startup", _prewarm_toolchain)
