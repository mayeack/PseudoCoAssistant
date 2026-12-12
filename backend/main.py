from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, RedirectResponse
import asyncio
import base64
import hashlib
import logging
import re
import threading
from pathlib import Path

from backend.config import settings
from backend.agents import startup_check
from backend.database.db import init_db
from backend.logging.log_handlers import setup_logging
from backend.middleware.request_logging import RequestLoggingMiddleware
from backend.middleware.access_key import AccessKeyMiddleware
from backend.middleware.body_limit import ChatBodyLimitMiddleware
from backend.middleware.identity import IdentityMiddleware
from backend.middleware import settings_gate
from backend.middleware.settings_gate import has_settings_access
from backend.routers import chat, admin, auth, settings as settings_routes, incident, spray, toolguard, analytics, appointments, attachments, identity_auth
from backend.routers import patchbot as patchbot_routes
from backend.routers import trust_console as trust_console_routes
from backend.routers import client_access as client_access_routes
from backend.trust_console import guard as trust_console_guard
from backend.telemetry import otel, tracestate_guard

# Cap inbound W3C tracestate before OpenTelemetry parses it (CVE-2026-114603).
# Must run before the first request; see backend/telemetry/tracestate_guard.py.
tracestate_guard.install()

# Setup logging
setup_logging()
logger = logging.getLogger(__name__)

# Initialize code-based OpenTelemetry GenAI instrumentation (no-op unless
# settings.otel_enabled). Must run before the agentic graph is first invoked.
otel.init_telemetry(settings)

# Create FastAPI app.
#
# The interactive API pages (/docs, /redoc) and /openapi.json are off on a host
# with an ACCESS_KEY (SEC-24): every access-code holder could otherwise list
# every route and drive it with "Try it out". Local development (no key) keeps
# them. The key is read once, here: it changes only with a restart.
_API_DOCS = not settings.access_key
app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Medical guidance application with comprehensive AI governance logging",
    debug=settings.debug,
    docs_url="/docs" if _API_DOCS else None,
    redoc_url="/redoc" if _API_DOCS else None,
    openapi_url="/openapi.json" if _API_DOCS else None,
)

# CORS middleware.
#
# Explicit origins, never "*". Responses here are credentialed (session cookie
# or Basic auth), and allow_origins=["*"] with allow_credentials=True makes
# Starlette echo whichever Origin asked whenever a cookie is present — i.e.
# every site becomes a credential-allowed origin, with only the cookie's
# SameSite=Lax standing between a hostile page and an authenticated read.
# The UI is same-origin with this app, so the default list is empty and nothing
# in the product needs an entry; set CORS_ORIGINS in .env for an external client.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Chat body cap (backend/middleware/body_limit.py): 413 for a POST to
# /api/chat/message[/stream] larger than the biggest allowed attachment plus
# headroom. Added BEFORE the access-key gate so it runs INSIDE it -- an
# unauthenticated caller still gets its 401 first, and nobody can make the app
# count an anonymous upload.
app.add_middleware(ChatBodyLimitMiddleware)

# Identity (Lab 5, backend/middleware/identity.py): resolves the Duo sign-in
# cookie into request.state.identity. Inert unless DUO_ENABLED. Added after the
# body cap and before the access-key gate, so it runs INSIDE the room-key gate
# (the room key stays the outer trust boundary) and outside the body cap.
# Resulting order:
# RequestLogging -> AccessKey -> Identity -> ChatBodyLimit -> CORS -> app.
app.add_middleware(IdentityMiddleware)

# Access-key gate (Basic Auth) — added before request logging so logging stays
# outermost and still records rejected (401) requests. No-op unless ACCESS_KEY is set.
#
# NOTE on ordering: add_middleware prepends, so this runs OUTSIDE CORSMiddleware
# and sees requests first. A cross-origin preflight carries neither cookie nor
# Authorization header, so the gate would 401 every OPTIONS before CORS could
# answer it — which silently broke every preflighted cross-origin request. The
# middleware therefore lets OPTIONS through to CORS; a preflight reveals nothing
# and grants nothing, and the real request that follows is still gated.
app.add_middleware(AccessKeyMiddleware)

# Request logging middleware
app.add_middleware(RequestLoggingMiddleware)

# Include routers
app.include_router(chat.router)
app.include_router(admin.router)
app.include_router(auth.router)
app.include_router(settings_routes.router)
app.include_router(incident.router)
app.include_router(spray.router)
app.include_router(toolguard.router)
app.include_router(analytics.router)
app.include_router(appointments.router)
app.include_router(attachments.router)
app.include_router(identity_auth.router)
app.include_router(client_access_routes.router)
app.include_router(patchbot_routes.router)
app.include_router(patchbot_routes.mcp_router)
app.include_router(patchbot_routes.automation_router)
app.include_router(patchbot_routes.attack_router)
app.include_router(patchbot_routes.perimeter_router)
app.include_router(trust_console_routes.router)

def _prewarm_llm_stack() -> None:
    """Absorb the first-turn cold start off the request path.

    Ollama: an empty-prompt /api/generate loads the model weights (no tokens
    are generated) and starts the keep_alive clock; done for the user-facing
    and internal models. Runs on a daemon thread — failures are logged, never
    fatal. The workflow graph is compiled by the agentic engine startup check
    (backend/agents/startup_check.py), whether or not pre-warm is on.
    """
    if (settings.ai_provider or "").lower() == "ollama":
        import httpx

        # Internal model first, user-facing synthesizer model LAST: on hosts
        # where both can't co-reside, the one warmed last stays resident, and
        # it's the only model the first turn needs under the single-agent
        # default.
        for model in dict.fromkeys([settings.ollama_model_internal, settings.ollama_model]):
            if not model:
                continue
            try:
                httpx.post(
                    f"{settings.ollama_base_url}/api/generate",
                    json={"model": model, "prompt": "",
                          "keep_alive": settings.ollama_keep_alive},
                    timeout=120.0,
                )
                logger.info("Pre-warmed Ollama model %s", model)
            except Exception as exc:  # noqa: BLE001 - pre-warm is best-effort
                logger.warning("Ollama pre-warm failed for %s: %s", model, exc)


# Initialize database on startup
@app.on_event("startup")
async def startup_event():
    logger.info(f"Starting {settings.app_name} v{settings.app_version}")
    logger.info(f"Environment: {settings.environment}")
    # PUBLIC_BASE_URL's {ec2_instance_id} (a Show box without a tunnel): filled
    # in from the EC2 instance metadata before anything reads the address. Off
    # the event loop; a no-op without the placeholder (backend/public_address.py).
    try:
        from backend import public_address
        await asyncio.to_thread(public_address.resolve_public_base_url)
    except Exception as e:
        logger.error(f"Failed to fill in PUBLIC_BASE_URL: {e}")
    # A published host (PUBLIC_BASE_URL) without an ACCESS_KEY refuses every
    # request (backend/middleware/access_key.py, SEC-19); say why, once.
    from backend.middleware import access_key as access_key_mw
    if access_key_mw.published_without_key():
        logger.error(access_key_mw.PUBLISHED_WITHOUT_KEY_MESSAGE)
    # No Settings code: the credential routes stay on the room key (D-01 A).
    settings_gate.warn_if_unconfigured()

    try:
        init_db()
        logger.info("Database initialized successfully")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")
        raise

    # Load persisted app settings: apply the configured log directory and start
    # the Splunk HEC forwarders (no-op until destinations are added).
    try:
        from backend import settings_store
        from backend.logging.governance_logger import governance_logger
        from backend.hec.runtime import hec_runtime
        settings_store.load()
        # Only a folder inside logs/ (a value stored before 4.28.0 may point
        # elsewhere, such as the /static folder: SEC-06).
        governance_logger.set_logs_directory(settings_store.get_logs_directory())
        hec_runtime.configure(settings_store.all_configs())
        from backend.model_emitter import model_emitter
        _em = settings_store.get_emit_model()
        model_emitter.configure(_em["enabled"], _em["model_name"], _em["random"])
        # Apply any persisted LLM provider override + access creds (Settings UI)
        # over the .env defaults, BEFORE discovery so it probes with the right creds.
        settings_store.apply_provider_creds_from_store()
        settings_store.apply_ai_provider_from_store()
        # Same for the AI Defense / Splunk Agent Observability integration creds.
        # (Collector-consumed keys are .env-owned and already loaded by config.)
        # It also reconfigures the live clients, which were built at import time.
        settings_store.apply_integration_creds_from_store()
        # The NemoClaw Guardrails drawer toggle is server-side state: restore it.
        settings_store.apply_nemoclaw_guardrails_from_store()
        # Same for the MCP Tool Thrash drawer toggle (server-side demo fault).
        settings_store.apply_mcp_tool_thrash_from_store()
        # Discover which models each provider currently offers (background thread so
        # startup isn't blocked) — populates the Settings "Model" dropdown.
        from backend import model_catalog
        model_catalog.refresh_async()
        # Probe what this host can run (GPU, container runtime, local NIM) so the
        # UI can grey out options that cannot work here. Background, best-effort.
        from backend import host_capabilities
        host_capabilities.refresh_async()
        await hec_runtime.start()
        logger.info("Settings loaded; HEC forwarders started")
    except Exception as e:
        logger.error(f"Failed to initialize settings/HEC: {e}")

    # PatchBot's own HEC forwarder (index patchbot; never the governance
    # destinations). A no-op unless PATCHBOT_HEC_URL and PATCHBOT_HEC_TOKEN are set.
    try:
        from backend.patchbot import telemetry as patchbot_telemetry
        await patchbot_telemetry.start()
    except Exception as e:
        logger.error(f"Failed to start the PatchBot HEC forwarder: {e}")

    # Lab 5 Duo sign-in: Duo's health check on a daemon thread (never the event
    # loop), now and then every 5 minutes (every minute while it fails). Each
    # result opens or closes the duo_signin host gate. A no-op unless
    # DUO_ENABLED with the Web SDK keys and an https PUBLIC_BASE_URL
    # (backend/services/identity_signin.py).
    try:
        from backend.services import identity_signin
        identity_signin.start_health_check()
    except Exception as e:
        logger.error(f"Failed to start the Duo health check: {e}")

    # Duo Agent Directory: the app's own client-credentials token as the
    # "PseudoCo Assistant" agent, on a daemon thread, now and again shortly
    # before each token expires. A no-op unless DUO_ENABLED with the
    # DUO_AGENT_* keys (backend/services/agent_identity.py).
    try:
        from backend.services import agent_identity
        agent_identity.start()
    except Exception as e:
        logger.error(f"Failed to start the Duo agent token refresher: {e}")

    # Agentic engine startup check: build the workflow graph once, before the
    # first turn, and say so loudly if it does not build. With
    # LEGACY_FALLBACK_ENABLED off (the default) such a deploy answers every
    # turn with an error, so it must not be quiet; GET /health reports the
    # outcome as `agentic_engine`. Off the event loop, and bounded: startup
    # never waits on it for long and never fails because of it.
    try:
        await asyncio.wait_for(asyncio.to_thread(startup_check.run), timeout=startup_check.TIMEOUT_S)
    except asyncio.TimeoutError:
        logger.critical("Agentic engine startup check did not finish within %.0f s; "
                        "GET /health reports agentic_engine=pending until it does",
                        startup_check.TIMEOUT_S)
    except Exception as e:
        logger.error(f"Failed to run the agentic engine startup check: {e}")

    # Pre-warm AFTER the persisted provider/model override is applied so the
    # right model gets loaded. Background thread: startup isn't blocked.
    if settings.prewarm_llm:
        threading.Thread(
            target=_prewarm_llm_stack, name="llm-prewarm", daemon=True
        ).start()

    logger.info(f"Application started on {settings.host}:{settings.port}")

@app.on_event("shutdown")
async def shutdown_event():
    try:
        from backend.services import identity_signin
        await asyncio.to_thread(identity_signin.stop_health_check)
    except Exception:
        logger.debug("Duo health check shutdown error", exc_info=True)
    try:
        from backend.services import agent_identity
        await asyncio.to_thread(agent_identity.stop)
    except Exception:
        logger.debug("Duo agent token refresher shutdown error", exc_info=True)
    try:
        # A sign-in scenario still running gets the same Stop the page sends.
        from backend.trust_console import engine as trust_console_engine
        if trust_console_guard.installed():
            trust_console_engine.get().shutdown()
    except Exception:
        logger.debug("AI Trust Console shutdown error", exc_info=True)
    try:
        from backend.hec.runtime import hec_runtime
        await hec_runtime.stop()
    except Exception:
        logger.debug("HEC shutdown error", exc_info=True)
    try:
        from backend.patchbot import telemetry as patchbot_telemetry
        await patchbot_telemetry.stop()
    except Exception:
        logger.debug("PatchBot HEC shutdown error", exc_info=True)
    try:
        from backend import agent_observability
        await asyncio.to_thread(agent_observability.shutdown, 10.0)
    except Exception:
        logger.debug("agent observability shutdown error", exc_info=True)
    logger.info(f"Shutting down {settings.app_name}")

# Health check endpoint
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "app": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        # The agentic engine startup check (backend/agents/startup_check.py):
        # ok | failed | pending | disabled. "failed" with LEGACY_FALLBACK_ENABLED
        # off means every chat turn returns an error; the reason is in the log.
        "agentic_engine": startup_check.status(),
    }

# Root endpoint
@app.get("/")
async def root(request: Request):
    # Browsers get the styled app; API clients get the JSON index.
    if "text/html" in request.headers.get("accept", ""):
        return RedirectResponse(url="/app")
    return {
        "app": settings.app_name,
        "version": settings.app_version,
        "message": "Medical Advice API is running",
        "endpoints": {
            "chat": "/api/chat",
            "admin": "/admin",
            "health": "/health"
        }
    }

# Content-Security-Policy for the PatchBot pages (SEC-18): /patchbot-ui,
# /change-board-ui and /attack-ui. Built from the page being served, so it
# allows exactly what that page loads and follows an edit to it:
# - scripts: this origin, the Tailwind play script where the page loads it,
#   and each inline <script> by its sha256 (never 'unsafe-inline' or
#   'unsafe-eval' for scripts: an injected script does not run);
# - styles: this origin, Google Fonts' stylesheet where linked, and
#   'unsafe-inline' (the Tailwind play script injects a <style>; the pages use
#   style attributes);
# - fonts from fonts.gstatic.com where Google Fonts is linked; fetches to this
#   origin only; no framing, plugins, <base> or off-site form posts.
_TAILWIND_PLAY = "https://cdn.tailwindcss.com"
_GOOGLE_FONTS_CSS = "https://fonts.googleapis.com"
_GOOGLE_FONTS_FILES = "https://fonts.gstatic.com"
_INLINE_SCRIPT = re.compile(r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", re.S | re.I)


def page_csp(page: str) -> str:
    """The Content-Security-Policy for one PatchBot page's HTML."""
    hashes = [
        "'sha256-" + base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode("ascii") + "'"
        for body in _INLINE_SCRIPT.findall(page)
    ]
    scripts = ["'self'"] + ([_TAILWIND_PLAY] if f'src="{_TAILWIND_PLAY}' in page else []) + hashes
    fonts_linked = f'href="{_GOOGLE_FONTS_CSS}/css' in page
    styles = ["'self'", "'unsafe-inline'"] + ([_GOOGLE_FONTS_CSS] if fonts_linked else [])
    font_src = ["'self'"] + ([_GOOGLE_FONTS_FILES] if fonts_linked else [])
    return "; ".join([
        "default-src 'self'",
        "script-src " + " ".join(scripts),
        "style-src " + " ".join(styles),
        "font-src " + " ".join(font_src),
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ])


def _patchbot_page(page: Path) -> HTMLResponse:
    text = page.read_text(encoding="utf-8")
    return HTMLResponse(text, headers={"Content-Security-Policy": page_csp(text)})


# Serve frontend (if running in production mode)
try:
    frontend_dir = Path(__file__).parent.parent / "frontend"
    # Pages served only by a gated route, never by the /static mount below
    # (frontend/ is mounted there whole). The Settings page lives here so that
    # /settings-ui, behind the Settings code, is its only door (SEC-21).
    pages_dir = Path(__file__).parent / "pages"
    if frontend_dir.exists():
        app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")

        @app.get("/app", response_class=HTMLResponse)
        async def serve_app():
            index_file = frontend_dir / "index.html"
            if index_file.exists():
                return index_file.read_text()
            return "<h1>Frontend not found</h1>"

        @app.get("/admin-ui", response_class=HTMLResponse)
        async def serve_admin():
            admin_file = frontend_dir / "admin.html"
            if admin_file.exists():
                return admin_file.read_text()
            return "<h1>Admin UI not found</h1>"

        @app.get("/governance-ui", response_class=HTMLResponse)
        async def serve_governance():
            gov_file = frontend_dir / "governance.html"
            if gov_file.exists():
                return gov_file.read_text()
            return "<h1>Governance UI not found</h1>"

        @app.get("/settings-ui", response_class=HTMLResponse)
        async def serve_settings(request: Request):
            # Settings has its own access code on top of the app gate — the
            # credentials edited here are not for the demo audience.
            if not has_settings_access(request):
                return RedirectResponse(url="/settings-login?next=/settings-ui",
                                        status_code=303)
            settings_file = pages_dir / "settings.html"
            if settings_file.exists():
                return HTMLResponse(settings_file.read_text(encoding="utf-8"),
                                    headers={"Cache-Control": "no-store"})
            return "<h1>Settings UI not found</h1>"

        @app.get("/appointments-ui", response_class=HTMLResponse)
        async def serve_appointments():
            appt_file = frontend_dir / "appointments.html"
            if appt_file.exists():
                return appt_file.read_text()
            return "<h1>Appointments UI not found</h1>"

        @app.get("/patchbot-ui", response_class=HTMLResponse)
        async def serve_patchbot():
            page = frontend_dir / "patchbot.html"
            if settings.patchbot_enabled and page.exists():
                return _patchbot_page(page)
            return "<h1>PatchBot is not enabled</h1>"

        @app.get("/attack-ui", response_class=HTMLResponse)
        async def serve_attack_console():
            page = frontend_dir / "attack.html"
            if settings.patchbot_enabled and page.exists():
                return _patchbot_page(page)
            return "<h1>The attack console is not enabled</h1>"

        @app.get("/change-board-ui", response_class=HTMLResponse)
        async def serve_change_board():
            page = frontend_dir / "changeboard.html"
            if settings.patchbot_enabled and page.exists():
                return _patchbot_page(page)
            return "<h1>PatchBot is not enabled</h1>"

        # AI Trust Console (docs/trust-console.md). The page is not in frontend/,
        # so the /static mount never serves it. The guard answers 404 on a host
        # without a console and sends a browser that has not unlocked Settings
        # to /settings-login.
        _trust_console_page = Path(__file__).parent / "trust_console" / "page.html"

        @app.get("/trust-console-ui", response_class=HTMLResponse,
                 dependencies=[Depends(trust_console_guard.require_page)])
        async def serve_trust_console():
            page = _trust_console_page.read_text(encoding="utf-8")
            return HTMLResponse(
                page.replace("__CONSOLE_TOKEN__", trust_console_guard.token()),
                headers={
                    "Cache-Control": "no-store",
                    "Content-Security-Policy": (
                        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"),
                },
            )
except Exception as e:
    logger.warning(f"Could not mount frontend: {e}")

if __name__ == "__main__":
    import uvicorn
    from backend import public_address
    uvicorn.run(
        "backend.main:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
        # Don't reload on data/log churn (the app writes these as it serves),
        # otherwise the dev reloader restarts after almost every request.
        reload_excludes=["*.db", "*.db-journal", "*.db-wal", "*.log", "*.json"],
        log_level=settings.log_level.lower(),
        # SSL_CERTFILE / SSL_KEYFILE: HTTPS on PORT, or {} for plain http. The
        # files are loaded first, so a bad one leaves http instead of a crash.
        **public_address.ssl_kwargs(settings),
    )
