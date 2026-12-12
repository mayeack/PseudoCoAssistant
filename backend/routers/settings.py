"""Settings API: local log directory + Splunk HEC destinations.

Auto-gated by the access-key middleware (not in PUBLIC_PATHS). Tokens are
accepted on write but never returned — reads surface only token_present/last4.

The credential routes also need Settings access on a host with a Settings code
(``settings_gate.require_settings_access``, docs/settings-code.md): the
md_settings cookie or the ``X-Settings-Code`` header. They are PUT /settings,
PUT /settings/integration-creds, PUT /settings/provider-creds, a PUT
/settings/ai-provider that carries ``fields``, and every /hec/* route, reads
included. Everything the chat page drives stays on the room key.
"""
from __future__ import annotations

import asyncio
import logging
import socket
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, StrictBool, field_validator

from backend import settings_store
from backend.config import settings
from backend.hec.config import parse_theme_index_map
from backend.hec.runtime import hec_runtime
from backend.middleware import settings_gate
from backend.model_emitter import MODEL_CHOICES, model_emitter
from backend.trust_console import guard as trust_console_guard

router = APIRouter(prefix="/api", tags=["settings"])
logger = logging.getLogger(__name__)

#: The credential routes: Settings access on a host with a Settings code.
_SETTINGS_ACCESS = [Depends(settings_gate.require_settings_access)]


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class LogsSettings(BaseModel):
    logs_directory: str = Field(min_length=1, max_length=512)


def _validate_https(v: Optional[str]) -> Optional[str]:
    if v:
        v = v.strip()
        if v and not v.lower().startswith("https://"):
            raise ValueError("HEC URL must use https://")
    return v


class HECDestinationWrite(BaseModel):
    name: Optional[str] = Field(default=None, max_length=80)
    enabled: Optional[bool] = None
    url: Optional[str] = Field(default=None, max_length=512)
    token: Optional[str] = Field(default=None, max_length=200)
    verify_tls: Optional[bool] = None
    index: Optional[str] = Field(default=None, max_length=80)
    source: Optional[str] = Field(default=None, max_length=200)
    sourcetype: Optional[str] = Field(default=None, max_length=200)
    host: Optional[str] = Field(default=None, max_length=200)
    sourcetype_map: Optional[Dict[str, str]] = None
    # Per-theme index override (docs/hec-routing.md): an object, or the
    # Settings field's "theme=index, theme=index" text. Stored as an object.
    theme_index_map: Optional[Dict[str, str]] = None
    batch_size: Optional[int] = Field(default=None, ge=1, le=10000)
    flush_interval_s: Optional[float] = Field(default=None, ge=0.1, le=300.0)
    queue_max: Optional[int] = Field(default=None, ge=1, le=1000000)
    request_timeout_s: Optional[float] = Field(default=None, ge=1.0, le=300.0)
    max_retries: Optional[int] = Field(default=None, ge=0, le=10)

    @field_validator("url")
    @classmethod
    def _url_https(cls, v):
        return _validate_https(v)

    @field_validator("theme_index_map", mode="before")
    @classmethod
    def _theme_index_map(cls, v):
        return parse_theme_index_map(v)  # an explicit null or "" clears the map


# ---------------------------------------------------------------------------
# Local logging settings
# ---------------------------------------------------------------------------
@router.get("/settings")
async def get_settings():
    return {"logs_directory": settings_store.get_logs_directory()}


@router.put("/settings", dependencies=_SETTINGS_ACCESS)
async def update_settings(body: LogsSettings):
    try:
        path = settings_store.set_logs_directory(body.logs_directory)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"logs_directory": path}


# ---------------------------------------------------------------------------
# Demo model-name emission override
# ---------------------------------------------------------------------------
class EmitModelSettings(BaseModel):
    enabled: bool = False
    model_name: str = Field(default="", max_length=120)
    random: bool = False


@router.get("/settings/emit-model")
async def get_emit_model():
    return model_emitter.status()


# ---------------------------------------------------------------------------
# Active LLM provider selection (which model backs the chat)
# ---------------------------------------------------------------------------
class AiProviderSettings(BaseModel):
    provider: str = Field(min_length=1, max_length=40)
    model: str = Field(default="", max_length=200)
    # Optional per-provider access fields (e.g. {"api_key": "..."}). Secrets are
    # write-only: blank values are ignored so an existing key is never wiped.
    fields: Optional[Dict[str, str]] = None


def _provider_payload() -> dict:
    """Current provider/model + discovered models + per-provider access-field
    metadata. Secret field values are NEVER included (presence only)."""
    from backend import model_catalog

    payload = settings_store.get_ai_provider()
    payload["available"] = model_catalog.available()
    payload["fields"] = settings_store.get_provider_fields()
    # Local-NIM status (readiness, served + featured models with GPU needs) from
    # the last catalog probe — never probed on the request path.
    payload["nvidia"] = model_catalog.nvidia_status()
    return payload


@router.get("/settings/ai-provider")
async def get_ai_provider():
    from backend import model_catalog

    # bounded sync refresh if startup discovery hasn't finished — offloaded to a
    # worker thread so the network probes don't block the event loop (freezing all
    # concurrent attendee requests) while a provider is slow/unreachable.
    await asyncio.to_thread(model_catalog.ensure_loaded)
    # Self-heal: if the active provider's startup probe came back empty (e.g.
    # Ollama wasn't reachable yet), re-probe it now so newly-available models
    # show up without an app restart. Throttled internally.
    active = settings_store.get_ai_provider().get("provider", "")
    await asyncio.to_thread(model_catalog.heal_if_empty, active)
    return _provider_payload()


@router.put("/settings/ai-provider")
async def update_ai_provider(body: AiProviderSettings, request: Request):
    from backend import model_catalog

    # Switching provider / model stays on the room key (the chat page's
    # dropdowns and the presenter scripts). Credential fields are the
    # provider-creds route's business and need Settings access, like it.
    if body.fields:
        settings_gate.require_settings_access(request)
    provider = body.provider.strip().lower()
    if provider not in settings_store.AI_PROVIDER_CHOICES:
        raise HTTPException(
            status_code=422,
            detail=f"unknown provider: {provider}. Valid: {', '.join(settings_store.AI_PROVIDER_CHOICES)}",
        )
    try:
        settings_store.set_ai_provider(provider, body.model)
        if body.fields:
            settings_store.set_provider_creds(provider, body.fields)
            # New creds may reveal models — re-scan this so the dropdown updates.
            # Offloaded so the probe network I/O doesn't block the event loop.
            await asyncio.to_thread(model_catalog.refresh)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return _provider_payload()


@router.post("/settings/ai-provider/refresh")
async def refresh_ai_provider_models():
    """Re-scan every provider for its currently available models (e.g. after
    pulling a new Ollama model). Returns the same shape as GET."""
    from backend import model_catalog

    await asyncio.to_thread(model_catalog.refresh)
    return _provider_payload()


class ProviderCredsSettings(BaseModel):
    provider: str = Field(min_length=1, max_length=40)
    fields: Dict[str, str] = Field(default_factory=dict)


@router.put("/settings/provider-creds", dependencies=_SETTINGS_ACCESS)
async def update_provider_creds(body: ProviderCredsSettings):
    """Update one provider's access creds (API key / base URL / region) WITHOUT
    changing the active provider — unlike PUT /settings/ai-provider, which also
    switches the chat to that provider. Backs the Settings-page credentials section
    (provider/model selection itself moved to the /app header). Blank secrets are
    ignored (an existing key is never wiped); new creds may reveal models so the
    catalog is re-scanned."""
    from backend import model_catalog

    provider = body.provider.strip().lower()
    if provider not in settings_store.AI_PROVIDER_CHOICES:
        raise HTTPException(
            status_code=422,
            detail=f"unknown provider: {provider}. Valid: {', '.join(settings_store.AI_PROVIDER_CHOICES)}",
        )
    try:
        settings_store.set_provider_creds(provider, body.fields or {})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    await asyncio.to_thread(model_catalog.refresh)
    return _provider_payload()


# ---------------------------------------------------------------------------
# Active blueprint (which agentic architecture serves chat turns)
# ---------------------------------------------------------------------------
class BlueprintSettings(BaseModel):
    key: str = Field(min_length=1, max_length=60)


@router.get("/settings/blueprint")
async def get_blueprint_setting():
    """The server-default blueprint + every choice (key, label, description,
    workflow_name, stage labels). The UI reads it for stage labels only — it has
    no Blueprint picker."""
    return settings_store.get_blueprint_setting()


@router.put("/settings/blueprint")
async def update_blueprint_setting(body: BlueprintSettings):
    try:
        return settings_store.set_blueprint(body.key)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# ---------------------------------------------------------------------------
# Demo Controls visibility (which drawer cards the chat page shows)
# ---------------------------------------------------------------------------
class DemoControlsSettings(BaseModel):
    # StrictBool: "true" / 1 are not a visibility — a typo gets a 422, not a guess.
    visible: Dict[str, StrictBool] = Field(default_factory=dict)


class McpThrashToggle(BaseModel):
    enabled: bool


@router.get("/settings/demo-controls")
async def get_demo_controls():
    """Every Demo Controls card (key, label, group, kind, visible) in drawer order
    plus the group headers, generated from settings_store.DEMO_CONTROLS. The chat
    page reads it to hide cards (chat.js applyDemoControlVisibility); the Settings
    page renders its Demo Controls panel from it."""
    return settings_store.get_demo_controls()


@router.get("/settings/mcp-thrash")
async def get_mcp_thrash():
    """The "MCP Tool Thrash" server-side toggle state ({enabled}). The chat page's
    drawer card polls it; the state lives on the server (settings_store), applied
    to every chat turn by the shared mcp_thrash nodes."""
    return settings_store.get_mcp_tool_thrash()


@router.put("/settings/mcp-thrash")
async def set_mcp_thrash(body: McpThrashToggle):
    return settings_store.set_mcp_tool_thrash(body.enabled)


@router.put("/settings/demo-controls")
async def update_demo_controls(body: DemoControlsSettings):
    """Merge {key: shown} into the stored overrides. Hiding is not gating: a hidden
    per-request card sends no override (the server default governs its flag) and a
    hidden generator keeps running."""
    try:
        return settings_store.set_demo_controls(body.visible)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# ---------------------------------------------------------------------------
# Application Theme visibility (which themes the chat page's picker offers)
# ---------------------------------------------------------------------------
class ThemeVisibilitySettings(BaseModel):
    # StrictBool, as for the Demo Controls: a typo gets a 422, not a guess.
    visible: Dict[str, StrictBool] = Field(default_factory=dict)


@router.get("/settings/themes")
async def get_theme_visibility():
    """Every Application Theme (key, picker label, visible) in picker order,
    generated from the theme registry. The Settings page renders its Application
    Themes card from it; the chat page reads GET /api/server-info hidden_themes."""
    return settings_store.get_theme_visibility()


@router.put("/settings/themes")
async def update_theme_visibility(body: ThemeVisibilitySettings):
    """Merge {theme key: shown} into the stored overrides. Hiding is not gating: a
    hidden theme leaves the picker and still answers the API. Refused (422) if it
    would leave no theme shown."""
    try:
        return settings_store.set_theme_visibility(body.visible)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# ---------------------------------------------------------------------------
# Integration credentials (Cisco AI Defense / Splunk Observability Cloud)
# ---------------------------------------------------------------------------
class IntegrationCredsSettings(BaseModel):
    integration: str = Field(min_length=1, max_length=40)
    fields: Dict[str, str] = Field(default_factory=dict)


@router.get("/settings/integrations")
async def get_integrations():
    """Field metadata for the AI Defense / Splunk Observability Settings cards.
    Secret VALUES are never included — presence only."""
    return {"integrations": settings_store.get_integration_fields()}


@router.put("/settings/integration-creds", dependencies=_SETTINGS_ACCESS)
async def update_integration_creds(body: IntegrationCredsSettings):
    """Update one integration's credentials + identity fields.

    Blank secrets are ignored (an existing key is never wiped). Most fields apply
    live via the integration's reconfigure hook; the ones whose consumer is a
    separate process (the OTel collector) are written to .env instead, and the
    processes that still need restarting come back in ``restart_required``."""
    integration = body.integration.strip()
    if integration not in settings_store.INTEGRATION_CHOICES:
        raise HTTPException(
            status_code=422,
            detail=f"unknown integration: {integration}. "
                   f"Valid: {', '.join(settings_store.INTEGRATION_CHOICES)}",
        )
    try:
        restart = settings_store.set_integration_creds(integration, body.fields or {})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {
        "integrations": settings_store.get_integration_fields(),
        "restart_required": restart,
    }


@router.put("/settings/emit-model")
async def update_emit_model(body: EmitModelSettings):
    name = (body.model_name or "").strip()
    if name and name not in MODEL_CHOICES:
        raise HTTPException(status_code=422, detail=f"unknown model_name: {name}")
    if body.enabled and not body.random and not name:
        raise HTTPException(
            status_code=422,
            detail="Select a model to emit (or enable Emit Random Model Name).",
        )
    settings_store.set_emit_model(body.enabled, name, body.random)
    return model_emitter.status()


# ---------------------------------------------------------------------------
# HEC destinations (every route, reads included, needs Settings access on a
# host with a Settings code: the reads list URLs and token_last4, and /test
# sends the stored token)
# ---------------------------------------------------------------------------
@router.get("/hec/destinations", dependencies=_SETTINGS_ACCESS)
async def list_hec_destinations():
    return {"destinations": [settings_store.mask(d) for d in settings_store.list_destinations()]}


@router.post("/hec/destinations", dependencies=_SETTINGS_ACCESS)
async def create_hec_destination(body: HECDestinationWrite):
    record = settings_store.add_destination(body.model_dump(exclude_unset=True))
    await settings_store.reconfigure_hec()
    return settings_store.mask(record)


@router.get("/hec/destinations/{dest_id}", dependencies=_SETTINGS_ACCESS)
async def get_hec_destination(dest_id: str):
    dest = settings_store.get_destination(dest_id)
    if dest is None:
        raise HTTPException(status_code=404, detail="destination not found")
    return settings_store.mask(dest)


@router.put("/hec/destinations/{dest_id}", dependencies=_SETTINGS_ACCESS)
async def update_hec_destination(dest_id: str, body: HECDestinationWrite):
    try:
        record = settings_store.update_destination(dest_id, body.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if record is None:
        raise HTTPException(status_code=404, detail="destination not found")
    await settings_store.reconfigure_hec()
    return settings_store.mask(record)


@router.delete("/hec/destinations/{dest_id}", dependencies=_SETTINGS_ACCESS)
async def delete_hec_destination(dest_id: str):
    if not settings_store.delete_destination(dest_id):
        raise HTTPException(status_code=404, detail="destination not found")
    await settings_store.reconfigure_hec()
    return {"removed": True, "id": dest_id}


@router.post("/hec/destinations/{dest_id}/test", dependencies=_SETTINGS_ACCESS)
async def test_hec_destination(dest_id: str):
    dest = settings_store.get_destination(dest_id)
    if dest is None:
        raise HTTPException(status_code=404, detail="destination not found")
    result = await hec_runtime.test_send(settings_store.to_hec_config(dest))
    return {
        "ok": result.ok,
        "status_code": result.status_code,
        "latency_ms": round(result.latency_ms, 1),
        "error": result.error,
    }


# ---------------------------------------------------------------------------
# Live forwarder stats
# ---------------------------------------------------------------------------
@router.get("/hec/stats", dependencies=_SETTINGS_ACCESS)
async def hec_stats():
    return {"destinations": [vars(s) for s in hec_runtime.stats()]}


@router.get("/hec/stats/{dest_id}", dependencies=_SETTINGS_ACCESS)
async def hec_stats_for(dest_id: str):
    snap = hec_runtime.stats_for(dest_id)
    if snap is None:
        raise HTTPException(status_code=404, detail="destination not found")
    return vars(snap)


# ---------------------------------------------------------------------------
# Server identity
# ---------------------------------------------------------------------------
def _server_info(request: Optional[Request] = None) -> dict:
    from backend import host_capabilities
    from backend.middleware.identity import current_identity
    from backend.services import attachments

    caps = host_capabilities.current()
    return {
        "hostname": settings.server_hostname or socket.gethostname(),
        # Running build, shown in the chat footer next to the hostname so a
        # workshop box can be told apart from a stale one at a glance.
        "version": settings.app_version,
        "environment": settings.environment,
        # What this box can run + the gating rules the UI applies (greying out
        # provider=nvidia / NIM images / the NemoClaw runtime with a reason).
        # Read from the cache — never probed on the request path.
        "capabilities": caps.get("capabilities", {}),
        # pdf_attachments is a package lookup, not a probe: seed it so the
        # paperclip is not greyed out while the first detect() is still running.
        # duo_signin reads settings and the cached Duo health result (no
        # probe either), so it is evaluated fresh on every read: a snapshot
        # taken before the health check finished never shows a stale reason.
        "gated": {"pdf_attachments": host_capabilities.pdf_attachments_gate(),
                  **caps.get("gated", {}),
                  "duo_signin": host_capabilities.duo_signin_gate(),
                  # Settings only, so fresh too: the SharePoint Knowledge
                  # Search card greys out where KNOWLEDGE_SITES_ENABLED is off.
                  "knowledge_sites": host_capabilities.knowledge_sites_gate()},
        # Chat attachment limits and copy for the composer (docs/attachments.md).
        # Whether attachments work here at all is gated.pdf_attachments above.
        "attachments": attachments.client_config(),
        # Lab 5: whether THIS browser holds a verified identity session (the
        # identity middleware's request.state.identity; always False with
        # DUO_ENABLED off, when the middleware does not read the cookie). The
        # chat page polls GET /api/identity/me only while this is true or
        # gated.duo_signin is open, so Labs 0-4 send no request for it.
        "identity_session": current_identity(request) is not None if request is not None else False,
        # PatchBot (docs/patchbot.md): the chat header's Application Theme
        # picker lists its pages (Change Board, Agentic Patch Ops) only when
        # /patchbot-ui and /change-board-ui actually serve them here.
        "patchbot_enabled": bool(settings.patchbot_enabled),
        # AI Trust Console (docs/trust-console.md): true only for a browser
        # that unlocked Settings, on a host that has the console. Per request,
        # like identity_session: every other browser is told false, so the
        # picker and the Settings link never offer it a page it cannot open.
        "trust_console": trust_console_guard.reachable(request),
        # Settings access (docs/settings-code.md): true for a browser that
        # unlocked Settings, and on a host with no Settings code (where the
        # credential routes stay on the room key). Per request, like
        # trust_console. The chat page shows its Provider, Model and Static
        # emission dropdowns only while this is true.
        "settings_access": settings_gate.credentials_open(request) if request is not None else False,
        # Application Themes hidden on the Settings page (settings_store
        # theme_visibility): the chat page drops them from its picker
        # (chat.js applyThemeVisibility). Hiding is not gating.
        "hidden_themes": _hidden_themes(),
    }


def _hidden_themes() -> List[str]:
    """settings_store.hidden_theme_keys, never failing server-info: a store that
    cannot be read hides nothing (every theme stays in the picker)."""
    try:
        return settings_store.hidden_theme_keys()
    except Exception:  # noqa: BLE001 - server-info drives the whole chat page
        logger.warning("could not read Application Theme visibility; showing every theme", exc_info=True)
        return []


@router.get("/server-info")
async def get_server_info(request: Request, response: Response):
    """Identity + capabilities of the host serving this process, for the UI.

    Lives behind the access-key gate rather than on the public /health so a
    tunnelled deployment doesn't hand out its hostname unauthenticated.
    ``identity_session`` is per browser, so the answer is never cached.
    """
    response.headers["Cache-Control"] = "no-store"
    return _server_info(request)


@router.post("/server-info/refresh")
async def refresh_server_info(request: Request, response: Response):
    """Re-probe host capabilities now (after starting a NIM, Colima, …)."""
    from backend import host_capabilities

    await asyncio.to_thread(host_capabilities.detect, True)
    response.headers["Cache-Control"] = "no-store"
    return _server_info(request)
