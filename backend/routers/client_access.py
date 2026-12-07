"""Client Value: who the consultant is and which clients they may see
(since 4.33.0, docs/client-value-theme.md).

- ``GET /api/clientvalue/access``: how this host names the consultant
  (``duo`` or ``persona``), the current assignment by display name, and the
  personas to pick from while identity sign-in is off. Read-only.
- ``GET /api/clientvalue/personas`` and ``POST /api/clientvalue/persona``:
  exist only while identity sign-in is off and answer 409 otherwise. The POST
  sets the server-signed persona cookie (``client_access.PERSONA_COOKIE``);
  ``{"username": ""}`` clears it. A cross-site POST is refused (403).

The assignment is computed here and by the chat router from the same
``client_access.assigned_clients_for``; nothing a request sends can name a
client.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from backend.agents.themes import THEMES
from backend.middleware.access_key import secure_request
from backend.routers.identity_auth import _cross_site
from backend.services import client_access, client_pack

router = APIRouter(prefix="/api/clientvalue", tags=["clientvalue"])

SIGNED_IN_WITH_DUO = "This host signs consultants in with Duo; personas are off."


class PersonaBody(BaseModel):
    username: str = Field(default="", max_length=64)


def _pack_dir():
    """The client pack of the first theme with a workspace (there is one)."""
    for cfg in THEMES.values():
        if cfg.workspace:
            return cfg.workspace_dir
    return None


def _display(keys) -> List[str]:
    reg = client_pack.registry(_pack_dir())
    return [reg.get(k).display_name for k in keys if reg.get(k) is not None]


def _require_persona_mode() -> None:
    if client_access.duo_mode():
        raise HTTPException(status_code=409, detail=SIGNED_IN_WITH_DUO)


@router.get("/access")
async def access(request: Request) -> Dict[str, Any]:
    assignment = await run_in_threadpool(client_access.assigned_clients_for, request, _pack_dir())
    persona_mode = not client_access.duo_mode()
    return {
        "sign_in": "persona" if persona_mode else "duo",
        "source": assignment.source,
        "username": assignment.username if assignment.source != client_access.SOURCE_NONE else None,
        "assigned_clients": _display(assignment.clients),
        "personas": client_access.persona_list() if persona_mode else [],
    }


@router.get("/personas")
async def list_personas() -> Dict[str, Any]:
    _require_persona_mode()
    return {"personas": client_access.persona_list()}


@router.post("/persona")
async def pick_persona(body: PersonaBody, request: Request, response: Response) -> Dict[str, Any]:
    if _cross_site(request):
        raise HTTPException(status_code=403, detail="Cross-site request refused.")
    _require_persona_mode()
    name = body.username.strip().lower()
    # Secure over https, directly or through the tunnel (X-Forwarded-Proto),
    # as the room-key cookies (routers/auth.py); the same attributes on delete.
    secure = secure_request(request)
    if not name:
        response.delete_cookie(client_access.PERSONA_COOKIE, httponly=True, samesite="lax", secure=secure)
        return {"username": None, "assigned_clients": []}
    if name not in client_access.personas():
        raise HTTPException(status_code=400, detail="Unknown persona.")
    response.set_cookie(client_access.PERSONA_COOKIE, client_access.sign_persona(name), httponly=True,
                        samesite="lax", max_age=client_access.PERSONA_MAX_AGE, secure=secure)
    assignment = client_access.assignment_for_persona(name, _pack_dir())
    return {"username": name, "assigned_clients": _display(assignment.clients)}
