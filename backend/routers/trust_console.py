"""AI Trust Console API (docs/trust-console.md): ``/api/trust-console/*``.

Every route is behind ``guard.require_api``: a host with a console (else 404),
a browser that unlocked Settings (else 403), the page's per-launch token and
its own Origin.

The handlers are plain ``def`` on purpose. Each one waits on a subprocess (a
registry read, a passcode, a Duo call), so FastAPI runs it on its thread pool
and the event loop, which also carries the chat stream, never blocks.

Nothing here logs a request or response body: ``/passcode`` and
``/workshop-code/show`` answer with a credential, and ``/workshop-code/set``
receives one.
"""
from typing import Any, Dict

from fastapi import APIRouter, Body, Depends, Response
from fastapi.responses import JSONResponse

from backend.trust_console import engine, guard

router = APIRouter(prefix="/api/trust-console", tags=["trust-console"],
                   dependencies=[Depends(guard.require_api)])

_WORKSHOP_ACTIONS = ("set", "show", "revoke", "check")


def _refused(exc: Exception) -> JSONResponse:
    """The engine's own refusal (not in the registry, a run already going, ...): its words, as a 409."""
    return JSONResponse({"error": str(exc)}, status_code=409, headers={"Cache-Control": "no-store"})


def _obj(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


@router.get("/state")
def state(response: Response):
    response.headers["Cache-Control"] = "no-store"
    try:
        return engine.get().state()
    except Exception as exc:  # noqa: BLE001  (a broken registry is shown on the page)
        return JSONResponse({"error": f"registry: {type(exc).__name__}: {exc}"}, status_code=500,
                            headers={"Cache-Control": "no-store"})


@router.get("/runs/{run_id}")
def run_view(run_id: str, response: Response, offset: int = 0):
    response.headers["Cache-Control"] = "no-store"
    view = engine.get().run_view(run_id, offset)
    if view is None:
        return JSONResponse({"error": "no such run"}, status_code=404)
    return view


@router.post("/run")
def start_run(response: Response, body: Dict[str, Any] = Body(default_factory=dict)):
    response.headers["Cache-Control"] = "no-store"
    try:
        run = engine.get().start_run(_obj(body.get("target")), _obj(body.get("options")))
    except (ValueError, RuntimeError) as exc:
        return _refused(exc)
    return {"run": run.summary()}


@router.post("/passcode")
def passcode(response: Response, body: Dict[str, Any] = Body(default_factory=dict)):
    # The code is in this response and nowhere else: no run, no index row, no log record.
    response.headers["Cache-Control"] = "no-store"
    try:
        return engine.get().issue_passcode(str(body.get("user", "")))
    except (ValueError, RuntimeError) as exc:
        return _refused(exc)


@router.post("/workshop-code/{action}")
def workshop_code(action: str, response: Response, body: Dict[str, Any] = Body(default_factory=dict)):
    # show answers with the code, and set receives it: neither is logged.
    response.headers["Cache-Control"] = "no-store"
    if action not in _WORKSHOP_ACTIONS:
        return JSONResponse({"error": "not found"}, status_code=404)
    try:
        return engine.get().workshop_code_action(action, body)
    except (ValueError, RuntimeError) as exc:
        return _refused(exc)


@router.post("/runs/{run_id}/input")
def run_input(run_id: str, response: Response, body: Dict[str, Any] = Body(default_factory=dict)):
    response.headers["Cache-Control"] = "no-store"
    console = engine.get()
    run = console.get_run(run_id)
    if not run:
        return JSONResponse({"error": "no such live run"}, status_code=404)
    try:
        console.send_input(run, str(body.get("text", "")))
    except (ValueError, RuntimeError) as exc:
        return _refused(exc)
    return {"ok": True}


@router.post("/runs/{run_id}/stop")
def run_stop(run_id: str, response: Response):
    response.headers["Cache-Control"] = "no-store"
    console = engine.get()
    run = console.get_run(run_id)
    if not run:
        return JSONResponse({"error": "no such live run"}, status_code=404)
    console.stop_run(run)
    return {"ok": True}
