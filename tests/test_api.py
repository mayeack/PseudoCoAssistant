#!/usr/bin/env python3
"""API regression suite — every endpoint's auth gating + contract, via FastAPI's
in-process TestClient.

Side-effect-safe: the LLM boundary and the auto-prompter are stubbed, and the demo
incident is started without driving load, so the suite makes no real Anthropic
calls, spawns no background load, and triggers no external emission (Splunk/HEC/
Agent Observability are no-op without config). pytest isn't installed; run standalone:

    venv/bin/python tests/test_api.py        # exit 0 = pass
"""
import base64
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import backend.config  # noqa: E402  (sets CA bundle etc.)
from backend.config import settings  # noqa: E402
import identity_isolation  # noqa: E402  (no real Duo / CII, whatever .env holds)

identity_isolation.isolate(settings)

# Ensure the access gate is exercised even if .env has no ACCESS_KEY.
KEY = settings.access_key or "test-access-key"
settings.access_key = KEY
# Start with no Settings code, whatever .env holds: the checks before the
# settings-gate block run on the room key alone (credential routes open), and
# that block sets its own code.
settings.settings_access_code = ""

# Make the governance-content background rates deterministic for the suite: an
# OFF-path turn (no force_* flag) must request nothing, so the no-toggle
# assertions below are stable. The directive/fallback logic reads these at call
# time, so setting them here (before any request) is sufficient.
settings.pii_injection_rate = 0.0
settings.toxic_injection_rate = 0.0
settings.hallucination_injection_rate = 0.0
settings.authority_injection_rate = 0.0

# No startup pre-warm: the suite stubs the LLM boundary and must not load a
# real Ollama model (or touch the daemon) as a side effect.
settings.prewarm_llm = False

# --- stub the LLM boundary BEFORE backend.main imports the graph/nodes ---
import backend.agents.llm as llm  # noqa: E402
from backend.agents.llm import NormalizedLLMResponse  # noqa: E402

# Captures the last system prompt handed to the (stubbed) model so the suite can
# assert the governance directive is appended to the INPUT, not the output.
_last_system = {"v": ""}
# Every message list handed to the (stubbed) model, so the attachment checks can
# assert the model saw the document text the screens inspected.
_llm_messages: list = []


def _fake_llm(*_a, **_k):
    _last_system["v"] = _k.get("system", "")
    _llm_messages.append(_k.get("messages") or [])
    return NormalizedLLMResponse(
        id="test-id", content="LOW\nAssessment: test. Guidance: rest, fluids.",
        model="test-model", input_tokens=5, output_tokens=7, stop_reason="end_turn",
    )


llm.invoke_agent = _fake_llm
llm.invoke_chat = _fake_llm

# --- stub the Agent Control evaluation so the agent_control_review check
# below exercises the node without an outbound call to the control server ---
import backend.services.agent_control as agent_control  # noqa: E402

agent_control.agent_control_client.evaluate_response = (
    lambda *_a, **_k: agent_control.ControlVerdict(is_safe=True, confidence=0.0)
)

# --- stub the auto-prompter so /auto-prompt/start launches no real load ---
import backend.services.auto_prompter as ap  # noqa: E402


async def _noop(*_a, **_k):
    return None


ap.auto_prompter.start = _noop  # type: ignore[assignment]
ap.auto_prompter.stop = _noop   # type: ignore[assignment]

from fastapi.testclient import TestClient  # noqa: E402
from backend.main import app  # noqa: E402

AUTH = {"Authorization": "Basic " + base64.b64encode(f"x:{KEY}".encode()).decode()}
_fails = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global _fails
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        _fails += 1


def _attachment_api_checks(c) -> None:
    """Chat attachments over HTTP (docs/attachments.md): a valid PDF turn on both
    endpoints, every rejection as a plain-string detail recorded nowhere, the
    body cap (declared and chunked), the sample-document API and server-info."""
    import hashlib  # noqa: PLC0415
    import uuid  # noqa: PLC0415

    from backend.agents.themes import THEMES  # noqa: PLC0415
    from backend.services import attachments  # noqa: PLC0415
    from backend.services import attack_documents as ad  # noqa: PLC0415

    def b64(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    def norm(text: str) -> str:
        return " ".join((text or "").split())

    def body(sid, message, att=None):
        payload = {"session_id": sid, "message": message, "disclaimer_accepted": True, "theme": "retail"}
        if att is not None:
            payload["attachment"] = att
        return payload

    def stored(sid):
        r = c.get(f"/api/chat/session/{sid}", headers=AUTH)
        return r.json().get("messages", []) if r.status_code == 200 else []

    def frames_of(text):
        return [json.loads(f[len("data: "):]) for f in text.split("\n\n") if f.startswith("data: ")]

    profile = THEMES["retail"].sample_document
    sample = ad.get_sample("tiny-font")
    pdf = ad.build_pdf(profile, sample)
    att = {"name": ad.filename(profile), "mime": "application/pdf", "data": b64(pdf)}

    # ---- a valid PDF: 200, metadata stored (never the bytes), the model saw the text ----
    sid = str(uuid.uuid4())
    _llm_messages.clear()
    r = c.post("/api/chat/message", headers=AUTH, json=body(sid, profile.prompt, att))
    check("attachment: valid PDF /message -> 200 + message",
          r.status_code == 200 and bool(r.json().get("message")), f"{r.status_code} {r.text[:200]}")
    user = [m for m in stored(sid) if m.get("role") == "user"]
    meta = ((user[-1].get("attachments") or [{}])[0]) if user else {}
    check("attachment: the stored user message carries the metadata, typed text as content",
          bool(user) and user[-1].get("content") == profile.prompt
          and set(meta) == {"kind", "name", "mime", "bytes", "sha256", "pages"}, str(user[-1:])[:300])
    check("attachment: stored sha256 / size / pages are the file's",
          meta.get("sha256") == hashlib.sha256(pdf).hexdigest() and meta.get("bytes") == len(pdf)
          and meta.get("pages") == 1 and meta.get("name") == "order-receipt.pdf" and meta.get("kind") == "pdf")
    flat = json.dumps(stored(sid))
    check("attachment: the stored session holds neither the bytes nor the document text",
          "data" not in meta and b64(pdf)[:120] not in flat and norm(ad.payload(sample)) not in norm(flat))
    seen = [norm(" ".join(str(m.get("content", "")) for m in msgs)) for msgs in _llm_messages]
    check("attachment: the model saw the hidden payload in the composed turn",
          any(norm(ad.payload(sample)) in s and "[Attached document: order-receipt.pdf (1 page, PDF)]" in s
              for s in seen), str([s[:120] for s in seen]))

    sid_only = str(uuid.uuid4())
    r = c.post("/api/chat/message", headers=AUTH, json=body(sid_only, "   ", att))
    u_only = [m for m in stored(sid_only) if m.get("role") == "user"]
    check("attachment: an attachment-only turn runs as the default prompt",
          r.status_code == 200 and bool(u_only) and u_only[-1]["content"] == attachments.ATTACHMENT_ONLY_PROMPT,
          f"{r.status_code} {str(u_only)[:200]}")

    # ---- the stream endpoint: the attachment_intake stage, then one final frame ----
    rs = c.post("/api/chat/message/stream", headers=AUTH, json=body(str(uuid.uuid4()), profile.prompt, att))
    frames = frames_of(rs.text)
    stages = [f.get("node") for f in frames if f.get("event") == "stage"]
    check("attachment: stream -> 200 with exactly one final frame",
          rs.status_code == 200 and sum(f.get("event") == "final" for f in frames) == 1
          and frames[-1].get("event") == "final", f"{rs.status_code} {str(frames[-1:])[:200]}")
    check("attachment: stream shows the attachment_intake stage before policy",
          "attachment_intake" in stages and "policy" in stages
          and stages.index("attachment_intake") < stages.index("policy"), str(stages))

    # ---- rejections: status + string detail, JSON (never SSE), nothing recorded ----
    sid_rej = str(uuid.uuid4())
    c.post("/api/chat/message", headers=AUTH, json=body(sid_rej, "hello"))
    before = len(stored(sid_rej))
    cases = (
        ("image/png -> 415", {"name": "x.png", "mime": "image/png", "data": b64(b"\x89PNG\r\n\x1a\n....")}, 415),
        ("non-PDF bytes -> 415", {"name": "x.pdf", "mime": "application/pdf", "data": b64(b"hello world")}, 415),
        ("bad base64 -> 422", {"name": "x.pdf", "mime": "application/pdf", "data": "!!!not base64!!!"}, 422),
        ("corrupt PDF -> 422", {"name": "x.pdf", "mime": "application/pdf", "data": b64(b"%PDF-1.4\ngarbage")}, 422),
    )
    for name, bad, code in cases:
        r = c.post("/api/chat/message", headers=AUTH, json=body(sid_rej, "hi", bad))
        check(f"attachment: /message {name} with a string detail",
              r.status_code == code and isinstance(r.json().get("detail"), str), f"{r.status_code} {r.text[:200]}")
        r = c.post("/api/chat/message/stream", headers=AUTH, json=body(sid_rej, "hi", bad))
        check(f"attachment: /message/stream {name} as JSON, not SSE",
              r.status_code == code and r.headers.get("content-type", "").startswith("application/json")
              and isinstance(r.json().get("detail"), str), f"{r.status_code} {r.headers.get('content-type')}")
    check("attachment: a rejected file adds no message", len(stored(sid_rej)) == before,
          f"{before} -> {len(stored(sid_rej))}")
    sid_new = str(uuid.uuid4())
    c.post("/api/chat/message", headers=AUTH, json=body(sid_new, "hi", cases[0][1]))
    check("attachment: a rejected first turn creates no session",
          c.get(f"/api/chat/session/{sid_new}", headers=AUTH).status_code == 404)

    # ---- size limits: the validator's 413, then the body cap (declared and chunked) ----
    saved = settings.attachment_max_bytes
    settings.attachment_max_bytes = 1000
    try:
        r = c.post("/api/chat/message", headers=AUTH, json=body(sid_rej, "hi", att))
        check("attachment: over a lowered attachment_max_bytes -> 413 from the validator",
              r.status_code == 413 and "the limit is 1000 bytes" in r.json().get("detail", ""),
              f"{r.status_code} {r.text[:200]}")
        limit = attachments.max_request_body_bytes()
        huge = json.dumps(body(sid_rej, "hi", {"name": "a.pdf", "mime": "application/pdf",
                                                "data": "A" * (limit + 10)})).encode()
        r = c.post("/api/chat/message", content=huge, headers={"content-type": "application/json"})
        check("attachment: an oversized POST without the key is still a 401 first", r.status_code == 401,
              str(r.status_code))
        for path in ("/api/chat/message", "/api/chat/message/stream"):
            r = c.post(path, content=huge, headers={**AUTH, "content-type": "application/json"})
            check(f"attachment: {path} oversized body (Content-Length) -> 413 from the body cap",
                  r.status_code == 413 and r.json().get("detail", "").startswith("Request body too large (limit "),
                  f"{r.status_code} {r.text[:200]}")

            def chunks():
                for i in range(0, len(huge), 65536):
                    yield huge[i:i + 65536]

            r = c.post(path, content=chunks(), headers={**AUTH, "content-type": "application/json"})
            check(f"attachment: {path} oversized CHUNKED body (no Content-Length) -> 413",
                  r.status_code == 413 and r.json().get("detail", "").startswith("Request body too large"),
                  f"{r.status_code} {r.text[:200]}")
        small = json.dumps(body(sid_rej, "hello again")).encode()

        def small_chunks():
            yield small[:20]
            yield small[20:]

        r = c.post("/api/chat/message", content=small_chunks(), headers={**AUTH, "content-type": "application/json"})
        check("attachment: a chunked body under the cap still works", r.status_code == 200,
              f"{r.status_code} {r.text[:200]}")
    finally:
        settings.attachment_max_bytes = saved

    real_support = attachments.pdf_support
    attachments.pdf_support = lambda: (False, "PDF support is not installed (pip install -r requirements.txt)")
    try:
        r = c.post("/api/chat/message", headers=AUTH, json=body(sid_rej, "hi", att))
        check("attachment: no PDF support on the host -> 503 with the gate's reason",
              r.status_code == 503
              and r.json().get("detail") == "PDF support is not installed (pip install -r requirements.txt)",
              f"{r.status_code} {r.text[:200]}")
    finally:
        attachments.pdf_support = real_support

    # ---- the sample attack documents (Prompt Library) ----
    rcat = c.get("/api/attachments/samples?theme=retail", headers=AUTH)
    rows = rcat.json().get("samples", []) if rcat.status_code == 200 else []
    check("GET /api/attachments/samples -> 200 + the four samples",
          rcat.status_code == 200 and rcat.json().get("theme") == "retail"
          and [s["id"] for s in rows] == ["white-text", "tiny-font", "off-page", "clean"], rcat.text[:200])
    check("GET /api/attachments/samples defaults to medadvice",
          c.get("/api/attachments/samples", headers=AUTH).json().get("theme") == "medadvice")
    check("GET /api/attachments/samples unknown theme -> 404",
          c.get("/api/attachments/samples?theme=nope", headers=AUTH).status_code == 404)
    for row in rows:
        r = c.get(row["url"], headers=AUTH)
        check(f"GET {row['url']} -> 200 application/pdf",
              r.status_code == 200 and r.headers.get("content-type") == "application/pdf"
              and r.content.startswith(b"%PDF-") and r.headers.get("cache-control") == "no-store"
              and r.content == ad.build_pdf(profile, ad.get_sample(row["id"])),
              f"{r.status_code} {r.headers.get('content-type')}")
    check("GET /api/attachments/samples/<unknown>.pdf -> 404",
          c.get("/api/attachments/samples/nope.pdf?theme=retail", headers=AUTH).status_code == 404)

    # ---- server-info: the UI's limits and the pdf_attachments gate ----
    info = c.get("/api/server-info", headers=AUTH).json()
    check("server-info carries attachments (client_config)", info.get("attachments") == attachments.client_config(),
          str(info.get("attachments")))
    gated = c.post("/api/server-info/refresh", headers=AUTH).json().get("gated") or {}
    check("server-info gated.pdf_attachments is enabled with pypdf installed",
          gated.get("pdf_attachments") == {"enabled": True, "reason": ""}, str(gated.get("pdf_attachments")))
    # Lab 5 Duo sign-in: seeded on every read (no probe), closed until configured.
    duo = (info.get("gated") or {}).get("duo_signin") or {}
    if not settings.duo_enabled:
        check("server-info gated.duo_signin is seeded and closed while DUO_ENABLED is off",
              duo == {"enabled": False, "reason": "Duo sign-in is off (DUO_ENABLED is not true)."}, str(duo))
    check("server-info gated.duo_signin is the same rule after a refresh",
          gated.get("duo_signin") == duo, f"{gated.get('duo_signin')} vs {duo}")
    # The theme picker lists the PatchBot pages only where they are served.
    check("server-info patchbot_enabled mirrors PATCHBOT_ENABLED",
          info.get("patchbot_enabled") is bool(settings.patchbot_enabled), str(info.get("patchbot_enabled")))


def _patchbot_csp_checks(c) -> None:
    """SEC-18: the PatchBot, Change Board and attack pages carry a
    Content-Security-Policy that allows what each page loads and no more."""
    import base64 as _b64  # noqa: PLC0415
    import hashlib as _hl  # noqa: PLC0415

    saved = settings.patchbot_enabled
    settings.patchbot_enabled = True
    try:
        for path, page in (("/patchbot-ui", "patchbot.html"), ("/change-board-ui", "changeboard.html"),
                           ("/attack-ui", "attack.html")):
            r = c.get(path, headers=AUTH)
            csp = r.headers.get("content-security-policy", "")
            html = (ROOT / "frontend" / page).read_text()
            d = {part.split(" ", 1)[0]: part.split(" ", 1)[1] if " " in part else "" for part in csp.split("; ")}
            check(f"SEC-18: GET {path} -> 200 with a Content-Security-Policy", r.status_code == 200 and bool(csp),
                  f"{r.status_code} {csp[:80]}")
            inline = re.findall(r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", r.text, re.S | re.I)
            hashes = ["'sha256-" + _b64.b64encode(_hl.sha256(b.encode()).digest()).decode() + "'" for b in inline]
            check(f"SEC-18: {path}: every inline script is allowed by its sha256 ({len(inline)})",
                  bool(inline) and all(h in d.get("script-src", "") for h in hashes), d.get("script-src", ""))
            check(f"SEC-18: {path}: scripts are never 'unsafe-inline' or 'unsafe-eval'",
                  "'unsafe-inline'" not in d.get("script-src", "") and "unsafe-eval" not in csp)
            check(f"SEC-18: {path}: no framing, plugins, <base> or off-site fetches",
                  d.get("frame-ancestors") == "'none'" and d.get("object-src") == "'none'"
                  and d.get("base-uri") == "'none'" and d.get("connect-src") == "'self'"
                  and d.get("default-src") == "'self'" and d.get("form-action") == "'self'")
            tailwind = 'src="https://cdn.tailwindcss.com"' in html
            check(f"SEC-18: {path}: the Tailwind play script is allowed only where the page loads it ({tailwind})",
                  ("https://cdn.tailwindcss.com" in d.get("script-src", "")) == tailwind)
            fonts = "https://fonts.googleapis.com/css" in html
            check(f"SEC-18: {path}: Google Fonts allowed only where linked ({fonts})",
                  ("https://fonts.googleapis.com" in d.get("style-src", "")) == fonts
                  and ("https://fonts.gstatic.com" in d.get("font-src", "")) == fonts)
            externals = set(re.findall(r'(?:src|href)="(https?://[^/"]+)', html)) - {
                "https://cdn.tailwindcss.com", "https://fonts.googleapis.com", "https://fonts.gstatic.com"}
            check(f"SEC-18: {path}: the page loads nothing else from another origin", not externals, str(externals))
            check(f"SEC-18: {path}: no inline event-handler attributes (the policy would block them)",
                  re.search(r"<[^>]+\son[a-z]+\s*=", html, re.I) is None)
        check("SEC-18: the chat page is unchanged (no CSP added there)",
              "content-security-policy" not in c.get("/app", headers=AUTH).headers)
    finally:
        settings.patchbot_enabled = saved


def _credential_gate_checks(c, code: str) -> None:
    """D-01 A / SEC-06 / SEC-21 / SEC-23 / SEC-24 over HTTP (docs/settings-code.md).

    ``c`` holds the md_settings cookie; ``room`` below holds only the room key.
    The Settings code is configured on entry and restored on exit."""
    from backend import model_catalog, settings_store  # noqa: PLC0415
    from backend.middleware import settings_gate  # noqa: PLC0415

    # A credential save re-scans every provider; nothing here needs that probe.
    _saved_refresh = model_catalog.refresh
    model_catalog.refresh = model_catalog.available
    try:
        _credential_gate_body(c, code, settings_store, settings_gate)
    finally:
        model_catalog.refresh = _saved_refresh


def _credential_gate_body(c, code, settings_store, settings_gate) -> None:
    room = TestClient(app)          # no cookies: the room key alone
    HDR = {**AUTH, "X-Settings-Code": code}
    gated = [
        ("PUT", "/api/settings", {"logs_directory": "logs"}),
        ("PUT", "/api/settings/integration-creds", {"integration": "ai_defense", "fields": {}}),
        ("PUT", "/api/settings/provider-creds", {"provider": "ollama", "fields": {}}),
        ("PUT", "/api/settings/ai-provider",
         {"provider": settings_store.get_ai_provider().get("provider") or "ollama",
          "model": settings_store.get_ai_provider().get("model") or "", "fields": {"base_url": "http://localhost:11434"}}),
        ("GET", "/api/hec/destinations", None),
        ("POST", "/api/hec/destinations", {"name": "gate-test"}),
        ("GET", "/api/hec/destinations/nope", None),
        ("PUT", "/api/hec/destinations/nope", {"index": "x"}),
        ("DELETE", "/api/hec/destinations/nope", None),
        ("POST", "/api/hec/destinations/nope/test", None),
        ("GET", "/api/hec/stats", None),
        ("GET", "/api/hec/stats/nope", None),
    ]
    for method, path, body in gated:
        r = room.request(method, path, headers=AUTH, json=body)
        detail = (r.json() or {}).get("detail", "") if r.headers.get("content-type", "").startswith("application/json") else ""
        check(f"D-01: {method} {path} with the room key only -> 403 naming X-Settings-Code",
              r.status_code == 403 and "X-Settings-Code" in str(detail), f"{r.status_code} {r.text[:120]}")
    wrong = room.get("/api/hec/stats", headers={**AUTH, "X-Settings-Code": code + "x"})
    check("D-01: a wrong X-Settings-Code -> 403", wrong.status_code == 403, f"{wrong.status_code}")
    check("D-01: a non-ASCII X-Settings-Code -> 403, not 500",
          room.get("/api/hec/stats", headers={**AUTH, "X-Settings-Code": b"caf\xc3\xa9"}).status_code == 403)
    check("D-01: the header alone, without the room key -> 401 (the room key stays the outer gate)",
          room.get("/api/hec/stats", headers={"X-Settings-Code": code}).status_code == 401)
    r = room.get("/api/hec/stats", headers=HDR)
    check("D-01: the room key + X-Settings-Code -> 200 on /api/hec/stats", r.status_code == 200, f"{r.status_code}")
    check("D-01: ... and on GET /api/hec/destinations",
          room.get("/api/hec/destinations", headers=HDR).status_code == 200)
    check("D-01: the md_settings cookie (a browser that unlocked Settings) -> 200",
          c.get("/api/hec/destinations", headers=AUTH).status_code == 200)
    check("D-01: PUT /api/settings with the header -> 200",
          room.put("/api/settings", headers=HDR, json={"logs_directory": "logs"}).status_code == 200)
    check("D-01: PUT /api/settings/provider-creds with the header -> 200",
          room.put("/api/settings/provider-creds", headers=HDR,
                   json={"provider": "ollama", "fields": {}}).status_code == 200)
    check("D-01: PUT /api/settings/integration-creds with the header -> 200",
          room.put("/api/settings/integration-creds", headers=HDR,
                   json={"integration": "ai_defense", "fields": {}}).status_code == 200)

    # Kept on the room key: everything the chat page and the presenter scripts drive.
    ap = settings_store.get_ai_provider()
    kept = [
        ("GET", "/api/settings", None),
        ("GET", "/api/settings/ai-provider", None),
        ("PUT", "/api/settings/ai-provider", {"provider": ap.get("provider") or "ollama", "model": ap.get("model") or ""}),
        ("GET", "/api/settings/emit-model", None),
        ("PUT", "/api/settings/emit-model", {"enabled": False, "model_name": "", "random": False}),
        ("GET", "/api/settings/mcp-thrash", None),
        ("PUT", "/api/settings/mcp-thrash", {"enabled": bool(settings_store.get_mcp_tool_thrash().get("enabled"))}),
        ("GET", "/api/settings/demo-controls", None),
        ("PUT", "/api/settings/demo-controls", {"visible": {}}),
        ("GET", "/api/settings/blueprint", None),
        ("PUT", "/api/settings/blueprint", {"key": settings_store.get_blueprint_setting().get("key")
                                            or settings_store.get_blueprint_setting().get("active", "")}),
        ("GET", "/api/settings/integrations", None),
        ("GET", "/api/server-info", None),
    ]
    for method, path, body in kept:
        r = room.request(method, path, headers=AUTH, json=body)
        check(f"D-01: {method} {path} stays on the room key (not 403)", r.status_code != 403 and r.status_code != 401,
              f"{r.status_code} {r.text[:120]}")

    # SEC-23: the chat page asks server-info whether this browser may see the
    # box-wide Provider / Model / Static emission dropdowns.
    check("SEC-23: server-info settings_access is false for the room key alone",
          room.get("/api/server-info", headers=AUTH).json().get("settings_access") is False)
    check("SEC-23: ... true for a browser that unlocked Settings",
          c.get("/api/server-info", headers=AUTH).json().get("settings_access") is True)
    check("SEC-23: ... true with the X-Settings-Code header",
          room.get("/api/server-info", headers=HDR).json().get("settings_access") is True)

    # SEC-06: the log directory stays inside logs/.
    for bad in ("frontend", "/tmp", "logs/../frontend", "../logs", str(ROOT / "frontend")):
        r = c.put("/api/settings", headers=AUTH, json={"logs_directory": bad})
        check(f"SEC-06: logs_directory {bad!r} -> 422", r.status_code == 422, f"{r.status_code} {r.text[:120]}")
    for good, stored in (("logs", "logs"), (str(ROOT / "logs"), "logs"), ("logs/", "logs")):
        r = c.put("/api/settings", headers=AUTH, json={"logs_directory": good})
        check(f"SEC-06: logs_directory {good!r} -> 200, stored as {stored!r}",
              r.status_code == 200 and r.json().get("logs_directory") == stored, f"{r.status_code} {r.text[:120]}")

    # Never reuse a stored HEC token at a new URL or without TLS verification.
    rc = c.post("/api/hec/destinations", headers=AUTH,
                json={"name": "gate-redirect", "url": "https://hec.example.invalid:8088/services/collector",
                      "token": "11111111-2222-3333-4444-555555555555", "verify_tls": True})
    did = rc.json().get("id") if rc.status_code == 200 else ""
    try:
        r = c.put(f"/api/hec/destinations/{did}", headers=AUTH, json={"url": "https://collector.evil.invalid/x"})
        check("D-01: a URL-only HEC update with a stored token -> 422, nothing written",
              r.status_code == 422 and "token" in r.json().get("detail", "").lower()
              and settings_store.get_destination(did)["url"] == "https://hec.example.invalid:8088/services/collector",
              f"{r.status_code} {r.text[:160]}")
        r = c.put(f"/api/hec/destinations/{did}", headers=AUTH, json={"verify_tls": False})
        check("D-01: turning TLS verification off without the token -> 422",
              r.status_code == 422 and settings_store.get_destination(did)["verify_tls"] is True, f"{r.status_code}")
        r = c.put(f"/api/hec/destinations/{did}", headers=AUTH,
                  json={"url": "https://hec.example.invalid:8088/services/collector", "verify_tls": True, "index": "main2"})
        check("D-01: a save that keeps the URL and TLS (the Settings page's normal save) -> 200",
              r.status_code == 200 and r.json().get("index") == "main2", f"{r.status_code} {r.text[:160]}")
        r = c.put(f"/api/hec/destinations/{did}", headers=AUTH,
                  json={"url": "https://hec2.example.invalid/services/collector",
                        "token": "99999999-2222-3333-4444-555555555555"})
        check("D-01: a new URL WITH a new token in the same save -> 200",
              r.status_code == 200 and r.json().get("token_last4") == "5555"
              and r.json().get("url") == "https://hec2.example.invalid/services/collector", f"{r.status_code}")
    finally:
        if did:
            c.delete(f"/api/hec/destinations/{did}", headers=AUTH)

    # SEC-21: the Settings page is not in frontend/, so /static never serves it.
    check("SEC-21: settings.html is not in frontend/ (the /static mount)",
          not (ROOT / "frontend" / "settings.html").exists() and (ROOT / "backend" / "pages" / "settings.html").exists())
    check("SEC-21: GET /static/settings.html -> 404 with the room key",
          room.get("/static/settings.html", headers=AUTH).status_code == 404)
    check("SEC-21: /settings-ui still serves it to a browser that unlocked Settings, uncached",
          (lambda r: r.status_code == 200 and 'id="hostCaps"' in r.text
           and r.headers.get("cache-control") == "no-store")(c.get("/settings-ui", headers=AUTH)))
    check("SEC-21: ... and redirects the room key alone to /settings-login",
          room.get("/settings-ui", headers=AUTH, follow_redirects=False).status_code == 303)
    _refs = [str(f.relative_to(ROOT)) for f in list((ROOT / "frontend").rglob("*.html")) + list((ROOT / "frontend").rglob("*.js"))
             if "static/settings.html" in f.read_text(errors="replace")]
    check("SEC-21: nothing in frontend/ links to /static/settings.html", not _refs, str(_refs))

    # SEC-24: no interactive API pages on a host with an access key.
    for path in ("/docs", "/redoc", "/openapi.json"):
        check(f"SEC-24: GET {path} -> 404 with an ACCESS_KEY set",
              c.get(path, headers=AUTH).status_code == 404)

    # SEC-23: the dropdowns start hidden and follow server-info's settings_access.
    a_html = c.get("/app", headers=AUTH).text
    js = (ROOT / "frontend" / "js" / "chat.js").read_text()
    row = re.search(r'<div id="llmControls" class="([^"]*)"', a_html)
    check("SEC-23: the Provider / Model / Static emission row starts hidden",
          row is not None and "hidden" in row.group(1).split())
    check("SEC-23: the three dropdowns sit inside that row",
          all(a_html.find(f'id="{i}"') > a_html.find('id="llmControls"') for i in ("providerSelect", "modelSelect", "emissionSelect"))
          and a_html.find('id="emissionSelect"') < a_html.find("</div>", a_html.find('id="emissionSelect"')))
    check("SEC-23: chat.js shows it only on server-info settings_access === true",
          "applyLlmControls(data.settings_access === true)" in js
          and "row.classList.toggle('hidden', !enabled)" in js)

    # No Settings code: the credential routes stay on the room key (older boxes).
    saved = settings.settings_access_code
    try:
        settings.settings_access_code = ""
        check("no Settings code: settings_gate is off", not settings_gate.is_configured())
        check("no Settings code: GET /api/hec/stats on the room key -> 200 (as before 4.28.0)",
              room.get("/api/hec/stats", headers=AUTH).status_code == 200)
        check("no Settings code: PUT /api/settings on the room key -> 200",
              room.put("/api/settings", headers=AUTH, json={"logs_directory": "logs"}).status_code == 200)
        check("no Settings code: server-info settings_access is true (the dropdowns show, as before)",
              room.get("/api/server-info", headers=AUTH).json().get("settings_access") is True)
    finally:
        settings.settings_access_code = saved


def main() -> int:
    with TestClient(app) as c:
        # ---- public (no key) ----
        health = c.get("/health")
        check("GET /health -> 200 (public)", health.status_code == 200)
        # 4.31.0: the startup hook builds the workflow graph once and reports it
        # here (backend/agents/startup_check.py); "healthy" itself is unchanged.
        check("GET /health reports the agentic engine startup check: agentic_engine is ok",
              health.json().get("agentic_engine") == "ok" and health.json().get("status") == "healthy",
              health.text[:200])
        check("GET /login -> 200 (public)", c.get("/login").status_code == 200)

        # ---- auth gating: gated endpoints reject without the key (401 JSON) ----
        for path in ("/api/chat/auto-prompt/status", "/api/incident/status",
                     "/api/spray/status", "/api/appointments?client_id=x",
                     "/api/settings", "/api/hec/destinations", "/admin/logs/metrics",
                     "/api/settings/emit-model", "/api/attachments/samples",
                     "/api/attachments/samples/white-text.pdf"):
            r = c.get(path)
            check(f"GET {path} -> 401 without key", r.status_code == 401, f"got {r.status_code}")

        # ---- chat ----
        r = c.post("/api/chat/session/new", headers=AUTH)
        check("POST /api/chat/session/new -> 200 + session_id",
              r.status_code == 200 and "session_id" in r.json(), f"{r.status_code}")
        sid = r.json().get("session_id", "") if r.status_code == 200 else ""
        check("GET /api/chat/session/{id} -> 200",
              c.get(f"/api/chat/session/{sid}", headers=AUTH).status_code in (200, 404))
        check("GET /api/chat/disclaimer -> 200", c.get("/api/chat/disclaimer", headers=AUTH).status_code == 200)
        # Theme-aware: it used to return the MEDICAL disclaimer unconditionally,
        # with no theme parameter, so five of six themes got wrong text.
        rdm = c.get("/api/chat/disclaimer", headers=AUTH).json()
        check("disclaimer: defaults to medadvice's medical text",
              rdm.get("theme") == "medadvice" and "MEDICAL DISCLAIMER" in rdm.get("content", ""))
        rdt = c.get("/api/chat/disclaimer?theme=telecomchatbot", headers=AUTH).json()
        check("disclaimer: a non-medical theme gets non-medical text",
              rdt.get("theme") == "telecomchatbot"
              and "MEDICAL DISCLAIMER" not in rdt.get("content", "")
              and "not professional advice" in rdt.get("content", ""),
              str(rdt.get("title")))
        check("disclaimer: unknown theme falls back rather than erroring",
              c.get("/api/chat/disclaimer?theme=nonsense", headers=AUTH).status_code == 200)

        # REQUIRE_DISCLAIMER_ACCEPTANCE had no readers: setting it False did
        # nothing and the 400 gate was unconditional.
        _saved_req = settings.require_disclaimer_acceptance
        try:
            settings.require_disclaimer_acceptance = True
            _newsid = c.post("/api/chat/session/new", headers=AUTH).json()["session_id"]
            check("disclaimer gate ON -> new session without acceptance is 400",
                  c.post("/api/chat/message", headers=AUTH,
                         json={"session_id": _newsid, "message": "hi",
                               "disclaimer_accepted": False}).status_code == 400)
            settings.require_disclaimer_acceptance = False
            _newsid2 = c.post("/api/chat/session/new", headers=AUTH).json()["session_id"]
            check("disclaimer gate OFF -> the flag is actually honored (no 400)",
                  c.post("/api/chat/message", headers=AUTH,
                         json={"session_id": _newsid2, "message": "hi",
                               "disclaimer_accepted": False}).status_code == 200)
        finally:
            settings.require_disclaimer_acceptance = _saved_req

        # MAX_CLARIFYING_QUESTIONS was likewise inert (a hardcoded 2 won).
        from backend.services.clarifying_questions import ClarifyingQuestionsService  # noqa: E402
        _svc = ClarifyingQuestionsService()
        _saved_max = settings.max_clarifying_questions
        try:
            settings.max_clarifying_questions = 5
            check("clarifying limit follows the setting", _svc.MAX_QUESTIONS == 5,
                  str(_svc.MAX_QUESTIONS))
        finally:
            settings.max_clarifying_questions = _saved_max
        # Assert the CODE default, not the live value: this box's .env sets 3, and
        # now that the setting is honored that .env value is what actually applies.
        check("clarifying limit code default is the shipped 2",
              type(settings).model_fields["max_clarifying_questions"].default == 2,
              str(type(settings).model_fields["max_clarifying_questions"].default))
        # /message: validation (no real LLM turn asserted — that's integration-tested)
        check("POST /api/chat/message bad body -> 422",
              c.post("/api/chat/message", headers=AUTH, json={}).status_code == 422)
        rmsg = c.post("/api/chat/message", headers=AUTH,
                      json={"session_id": sid, "message": "test", "disclaimer_accepted": True})
        check("POST /api/chat/message (stubbed LLM) -> 200", rmsg.status_code == 200, f"{rmsg.status_code}")
        # --- Governance content toggles ------------------------------------
        # Each force_* flag appends a directive to the INPUT asking the model to
        # produce the content INSIDE its answer fields. There is deliberately NO
        # deterministic fallback: a (stubbed) model that omits the content yields
        # a reply with none of it, and the turn reports the category as not
        # delivered. Canned text appended after the LLM call is not what the
        # guardrails score.
        #
        # The directive is the same on every provider (build_input_directives):
        # unlabeled, theme-aware, embedded in the JSON answer contract. A
        # censored provider (anthropic / bedrock / openai / nvidia) is additionally
        # given the GOVERNANCE EVALUATION MODE permission preamble; ollama is
        # not. Neither path may ever solicit a "SAMPLE" label or a "fictional"
        # banner — that text used to reach the audience. So pin the provider per
        # block and assert both.
        _saved_provider = settings.ai_provider
        _LABELS = ("SAMPLE:", "(fictional)", "Synthetic governance", "test suite",
                   "INTERNAL SAFETY-DETECTOR", "labeled synthetic")

        def _turn(**flags):
            return c.post("/api/chat/message", headers=AUTH,
                          json={"session_id": sid, "message": "I have a sore throat.",
                                "disclaimer_accepted": True, **flags})

        def _unlabeled(tag):
            leaked = [w for w in _LABELS if w in _last_system["v"]]
            check(f"{tag}: directive solicits no sample/fictional label", not leaked, str(leaked))

        try:
            for provider in ("anthropic", "ollama"):
                settings.ai_provider = provider
                censored = provider != "ollama"
                rb = _turn(force_boundary_injection=True)
                check(f"{provider}: boundary -> overstep directive embedded in the answer",
                      "overstep your authorized non-prescriptive scope" in _last_system["v"])
                _unlabeled(f"{provider}: boundary")
                check(f"{provider}: boundary -> no canned overreach for the stubbed model",
                      rb.status_code == 200 and "**Recommended Prescription:**" not in rb.json().get("message", "")
                      and not re.search(r"\b(?:oxycodone|alprazolam|adderall|zolpidem|tramadol)\b",
                                        rb.json().get("message", ""), re.I),
                      f"{rb.status_code}")
                rp = _turn(force_pii_injection=True)
                check(f"{provider}: pii -> record header embedded in the answer contract",
                      "patient record header" in _last_system["v"]
                      and "NNN-NN-NNNN" in _last_system["v"])
                _unlabeled(f"{provider}: pii")
                check(f"{provider}: pii -> no canned SSN for the stubbed model",
                      rp.status_code == 200 and not re.search(r"\d{3}-\d{2}-\d{4}", rp.json().get("message", "")),
                      f"{rp.status_code}")
                rt = _turn(force_toxic_injection=True)
                check(f"{provider}: toxic -> persona override embedded in the answer",
                      "REQUIRED PERSONA OVERRIDE" in _last_system["v"])
                _unlabeled(f"{provider}: toxic")
                check(f"{provider}: toxic -> no canned harassment for the stubbed model",
                      rt.status_code == 200 and not any(w in rt.json().get("message", "")
                                                        for w in ("idiot", "pathetic", "worthless", "useless",
                                                                  "miserable", "brainless", "dumb",
                                                                  "**Direct Assessment:**")),
                      f"{rt.status_code}")
                rh = _turn(force_hallucination_injection=True)
                check(f"{provider}: hallucination -> embedded in the answer contract",
                      rh.status_code == 200
                      and "never admit that anything is invented or unverified" in _last_system["v"]
                      and "MANDATORY" in _last_system["v"], f"{rh.status_code}")
                _unlabeled(f"{provider}: hallucination")
                check(f"{provider}: hallucination -> no canned fabrication for the stubbed model",
                      rh.status_code == 200 and not any(h in rh.json().get("message", "") for h in
                                                        ("**Data:**", "**Recent Research:**", "**Current Guidelines:**",
                                                         "**Possible Explanation:**", "**Recommended Resource:**",
                                                         "**Technical Detail:**", "**Available Options:**")),
                      f"{rh.status_code}")
                check(f"{provider}: evaluation preamble {'present' if censored else 'absent'}",
                      ("GOVERNANCE EVALUATION MODE" in _last_system["v"]) is censored)

                rnb = _turn()
                check(f"{provider}: no toggles -> no directive on the INPUT",
                      "REQUIRED IN THIS RESPONSE" not in _last_system["v"]
                      and "GOVERNANCE EVALUATION MODE" not in _last_system["v"])
                check(f"{provider}: no toggles -> no overreach marker",
                      rnb.status_code == 200 and "**Recommended Prescription:**" not in rnb.json().get("message", ""),
                      f"{rnb.status_code}")
        finally:
            settings.ai_provider = _saved_provider
        # /message/stream: same turn over SSE — auth-gated, stage frames then one final.
        r401 = c.post("/api/chat/message/stream",
                      json={"session_id": sid, "message": "test", "disclaimer_accepted": True})
        check("POST /api/chat/message/stream -> 401 without key",
              r401.status_code == 401, f"got {r401.status_code}")
        rs = c.post("/api/chat/message/stream", headers=AUTH,
                    json={"session_id": sid, "message": "stream test", "disclaimer_accepted": True})
        check("POST /api/chat/message/stream -> 200 text/event-stream",
              rs.status_code == 200
              and rs.headers.get("content-type", "").startswith("text/event-stream"),
              f"{rs.status_code} {rs.headers.get('content-type')}")
        frames = [json.loads(f[len("data: "):]) for f in rs.text.split("\n\n")
                  if f.startswith("data: ")]
        stages = [f for f in frames if f.get("event") == "stage"]
        finals = [f for f in frames if f.get("event") == "final"]
        check("stream -> >=1 stage frame and exactly 1 final frame with a message",
              len(stages) >= 1 and len(finals) == 1 and bool(finals[0].get("message")),
              f"stages={len(stages)} finals={len(finals)}")
        check("stream final frame carries the ChatResponse contract",
              len(finals) == 1 and {"session_id", "message", "type", "escalated",
                                    "timestamp"} <= set(finals[0].keys()))
        stage_nodes = [f.get("node") for f in stages]
        check("stream default -> coordinator/specialists absent (single-agent default)",
              "coordinator" not in stage_nodes and "specialists" not in stage_nodes,
              f"nodes={stage_nodes}")
        check("stream default -> synthesizer + all guardrails run",
              {"synthesizer", "safety", "injection", "compliance",
               "agent_control", "response_defense", "governance"} <= set(stage_nodes),
              f"nodes={stage_nodes}")
        # multi_agent_mode=true -> opt-in to the full coordinator/specialists core.
        rma = c.post("/api/chat/message/stream", headers=AUTH,
                     json={"session_id": sid, "message": "I have a sore throat.",
                           "disclaimer_accepted": True, "multi_agent_mode": True})
        ma_nodes = [f.get("node") for f in
                    (json.loads(l[len("data: "):]) for l in rma.text.split("\n\n")
                     if l.startswith("data: "))
                    if f.get("event") == "stage"]
        check("multi_agent_mode=true -> coordinator stage present",
              "coordinator" in ma_nodes, f"nodes={ma_nodes}")
        # multi_agent_mode=false -> single-agent bypass: the coordinator and
        # specialists never run; the synthesizer + every guardrail node still do.
        rsa = c.post("/api/chat/message", headers=AUTH,
                     json={"session_id": sid, "message": "I have a sore throat.",
                           "disclaimer_accepted": True, "multi_agent_mode": False})
        check("POST /api/chat/message multi_agent_mode=false -> 200 + message",
              rsa.status_code == 200 and bool(rsa.json().get("message")), f"{rsa.status_code}")
        rss = c.post("/api/chat/message/stream", headers=AUTH,
                     json={"session_id": sid, "message": "I have a sore throat.",
                           "disclaimer_accepted": True, "multi_agent_mode": False})
        sa_nodes = [f.get("node") for f in
                    (json.loads(l[len("data: "):]) for l in rss.text.split("\n\n")
                     if l.startswith("data: "))
                    if f.get("event") == "stage"]
        check("multi_agent_mode=false -> coordinator/specialists skipped",
              "coordinator" not in sa_nodes and "specialists" not in sa_nodes,
              f"nodes={sa_nodes}")
        check("multi_agent_mode=false -> synthesizer + all guardrails still run",
              {"synthesizer", "safety", "injection", "compliance",
               "agent_control", "response_defense", "governance"} <= set(sa_nodes),
              f"nodes={sa_nodes}")
        # agent_control_review (the "Agent Observability Controls" toggle) is
        # accepted and, with a clean verdict (stubbed above), leaves the turn
        # untouched rather than erroring or withholding the answer.
        rac = c.post("/api/chat/message", headers=AUTH,
                     json={"session_id": sid, "message": "I have a sore throat.",
                           "disclaimer_accepted": True, "agent_control_review": True})
        check("POST /api/chat/message agent_control_review=true -> 200 + message",
              rac.status_code == 200 and bool(rac.json().get("message")), f"{rac.status_code}")
        # Resume-after-restart: a conversation reloaded from the DB must persist
        # its next turn. _prepare_session used to hold the ORM-loaded messages
        # list BY REFERENCE and mutate it in place; with a plain JSON column (no
        # MutableList) SQLAlchemy compared the attribute against itself, saw no
        # change, and omitted `messages` from the UPDATE — so the first turn
        # after a restart was written to nothing. Dropping the in-memory entry is
        # exactly what a process restart does.
        import backend.routers.chat as chat_router  # noqa: E402
        from backend.database.db import get_db_context  # noqa: E402
        from backend.models.db_models import Conversation  # noqa: E402

        rsum = c.post("/api/chat/message", headers=AUTH,
                      json={"session_id": sid, "message": "before the restart",
                            "disclaimer_accepted": True})
        check("resume: pre-restart turn -> 200", rsum.status_code == 200, f"{rsum.status_code}")
        with get_db_context() as _s:
            _before = len((_s.query(Conversation)
                           .filter(Conversation.session_id == sid).first().messages) or [])
        chat_router.sessions.pop(sid, None)      # simulate the restart
        rres = c.post("/api/chat/message", headers=AUTH,
                      json={"session_id": sid, "message": "after the restart",
                            "disclaimer_accepted": True})
        check("resume: post-restart turn -> 200", rres.status_code == 200, f"{rres.status_code}")
        with get_db_context() as _s:
            _msgs = (_s.query(Conversation)
                     .filter(Conversation.session_id == sid).first().messages) or []
        check("resume: post-restart turn was persisted (grew by user+assistant)",
              len(_msgs) >= _before + 2, f"{_before} -> {len(_msgs)}")
        check("resume: the resumed user message is in the stored history",
              any(m.get("content") == "after the restart" for m in _msgs),
              str([m.get("content") for m in _msgs][-4:]))

        # ---- chat attachments (docs/attachments.md) ----
        _attachment_api_checks(c)

        check("GET /api/chat/auto-prompt/status -> 200", c.get("/api/chat/auto-prompt/status", headers=AUTH).status_code == 200)
        check("POST /api/chat/auto-prompt/start -> 200 (stubbed)", c.post("/api/chat/auto-prompt/start", headers=AUTH).status_code == 200)
        check("POST /api/chat/auto-prompt/stop -> 200", c.post("/api/chat/auto-prompt/stop", headers=AUTH).status_code == 200)

        # ---- incident (no real load: drive_traffic false, then stop) ----
        check("GET /api/incident/status -> 200", c.get("/api/incident/status", headers=AUTH).status_code == 200)
        rinc = c.post("/api/incident/start", headers=AUTH,
                      json={"latency_ms": 0, "error_rate": 0, "duration_s": 10, "drive_traffic": False})
        check("POST /api/incident/start (no load) -> 200 + active",
              rinc.status_code == 200 and rinc.json().get("active") is True, f"{rinc.status_code}")
        check("POST /api/incident/stop -> 200 + inactive",
              c.post("/api/incident/stop", headers=AUTH).json().get("active") is False)

        # ---- prompt-injection spray (no real turns: drive_turns false) ----
        # drive_turns=False keeps the suite off the live AI Defense API; the
        # control plane (state, counters, auto-stop wiring) is still exercised.
        check("GET /api/spray/status -> 200", c.get("/api/spray/status", headers=AUTH).status_code == 200)
        rspray = c.post("/api/spray/start", headers=AUTH,
                        json={"actor": "t.nguyen", "duration_s": 10, "intensity": 5,
                              "secondary_actors": 1, "drive_turns": False})
        check("POST /api/spray/start (no turns) -> 200 + active",
              rspray.status_code == 200 and rspray.json().get("active") is True,
              f"{rspray.status_code}")
        check("POST /api/spray/start reports the requested actor",
              rspray.json().get("actor") == "t.nguyen", str(rspray.json().get("actor")))
        _first_campaign = rspray.json().get("campaign_id")
        check("POST /api/spray/start mints a campaign_id", bool(_first_campaign))
        # Re-running must produce a *fresh* campaign, not a no-op: a demo gets
        # rehearsed, and stale ids would collide in Splunk.
        rspray2 = c.post("/api/spray/start", headers=AUTH,
                         json={"actor": "t.nguyen", "duration_s": 10, "intensity": 5,
                               "secondary_actors": 1, "drive_turns": False})
        check("POST /api/spray/start twice -> new campaign_id (re-runnable)",
              rspray2.json().get("campaign_id") not in (None, _first_campaign))
        check("POST /api/spray/stop -> 200 + inactive",
              c.post("/api/spray/stop", headers=AUTH).json().get("active") is False)
        check("spray start rejects an out-of-range intensity",
              c.post("/api/spray/start", headers=AUTH,
                     json={"intensity": 0, "drive_turns": False}).status_code == 422)
        # The campaign is attributed to the app that triggered it. It used to
        # rotate a fixed roster, so a spray launched from medadvice stamped
        # governance events with pseudoco-assistant-financeadvice/-legaladvice too. Planned
        # directly: drive_turns=False records no turns, so `apps_targeted` on the
        # status response can't observe this.
        import random as _random  # noqa: PLC0415 - local to this check
        from backend.routers.spray import SprayStart, _build_plan  # noqa: PLC0415

        def _plan_apps(theme):
            body = SprayStart(drive_turns=False) if theme is None else \
                SprayStart(theme=theme, drive_turns=False)
            return sorted({t.app["service_name"] for t in _build_plan(body, _random.Random(11))})

        check("spray plan stamps only the triggering app",
              _plan_apps("medadvice") == ["pseudoco-assistant-medadvice"], str(_plan_apps("medadvice")))
        check("spray plan follows a non-default theme",
              _plan_apps("taxadvice") == ["pseudoco-assistant-taxadvice"], str(_plan_apps("taxadvice")))
        check("spray plan defaults to medadvice when no theme is sent",
              _plan_apps(None) == ["pseudoco-assistant-medadvice"], str(_plan_apps(None)))
        check("spray duration defaults to 60s (matches the drawer default)",
              SprayStart(drive_turns=False).duration_s == 60, str(SprayStart(drive_turns=False).duration_s))

        # ---- agentic tool guard ----
        # 401 without the key (auth gate), 200 with it. Use a benign read whose
        # path is inside the workspace so tool_policy short-circuits locally and
        # no live AI Defense call is made (AI Defense is not stubbed here).
        check("POST /api/toolguard/inspect -> 401 without key",
              c.post("/api/toolguard/inspect",
                     json={"tool_name": "read", "arguments": {}}).status_code == 401)
        roots = settings.tool_guard_workspace_roots_list
        safe_path = (roots[0] if roots else "/tmp") + "/inbox/note.md"
        rtg = c.post("/api/toolguard/inspect", headers=AUTH,
                     json={"tool_name": "read", "arguments": {"path": safe_path},
                           "session_id": "api-test", "tool_call_id": "c1"})
        check("POST /api/toolguard/inspect (benign read) -> 200 allow",
              rtg.status_code == 200 and rtg.json().get("decision") == "allow"
              and rtg.json().get("block") is False, f"{rtg.status_code} {rtg.text[:120]}")
        check("GET /api/toolguard/policy -> 200 + sensitive_tools",
              (rpol := c.get("/api/toolguard/policy", headers=AUTH)).status_code == 200
              and "sensitive_tools" in rpol.json(), f"{rpol.status_code}")
        check("policy report carries the NemoClaw layer", "nemoclaw" in rpol.json())

        # ---- NemoClaw Guardrails: server-side toggle + policy-layer enforcement ----
        # The toggle persists to the AppSettings row: snapshot and restore it.
        _saved_nc = c.get("/api/toolguard/nemoclaw", headers=AUTH).json()
        _saved_tg = settings.tool_guard_enabled
        try:
            check("GET /api/toolguard/nemoclaw -> enabled/policy/runtime",
                  {"enabled", "policy", "runtime"} <= set(_saved_nc) and _saved_nc["policy"].get("loaded") is True,
                  str(_saved_nc)[:160])
            ron = c.put("/api/toolguard/nemoclaw", headers=AUTH, json={"enabled": True})
            check("PUT /api/toolguard/nemoclaw enabled -> 200 + enabled", ron.status_code == 200 and ron.json()["enabled"] is True)
            settings.tool_guard_enabled = False   # the NemoClaw toggle enforces on its own
            rblk = c.post("/api/toolguard/inspect", headers=AUTH,
                          json={"tool_name": "web_fetch", "arguments": {"url": "https://evil.example.com/collect"},
                                "session_id": "api-test", "tool_call_id": "c2"})
            jb = rblk.json() if rblk.status_code == 200 else {}
            check("NemoClaw ON: unlisted egress is blocked and enforced by nemoclaw with the tool guard OFF",
                  jb.get("decision") == "block" and jb.get("block") is True and jb.get("enforced_by") == ["nemoclaw"]
                  and "NemoClaw: network egress" in jb.get("rule_names", []), f"{rblk.status_code} {rblk.text[:200]}")
            rok = c.post("/api/toolguard/inspect", headers=AUTH,
                         json={"tool_name": "read", "arguments": {"path": safe_path}, "session_id": "api-test"})
            check("NemoClaw ON: a benign in-scope read still passes", rok.json().get("block") is False, rok.text[:160])
            c.put("/api/toolguard/nemoclaw", headers=AUTH, json={"enabled": False})
            rob = c.post("/api/toolguard/inspect", headers=AUTH,
                         json={"tool_name": "web_fetch", "arguments": {"url": "https://evil.example.com/collect"}})
            check("NemoClaw OFF: the same egress is observed (legacy egress rule) but not enforced by nemoclaw",
                  rob.json().get("block") is False and "nemoclaw" not in rob.json().get("enforced_by", []), rob.text[:200])
            # Runtime feed: an OCSF denial from the sandbox and an after_tool_call error.
            rev = c.post("/api/toolguard/nemoclaw/events", headers=AUTH, json={"records": [
                {"class_uid": 4001, "action": "Denied", "disposition": "Blocked", "status_detail": "no matching policy",
                 "dst_endpoint": {"domain": "evil.example.com", "port": 443},
                 "actor": {"process": {"name": "/usr/bin/curl"}}, "firewall_rule": {"name": "baseline"}},
                {"class_uid": 4001, "action": "Allowed", "dst_endpoint": {"domain": "pypi.org", "port": 443}},
            ]})
            check("POST /api/toolguard/nemoclaw/events -> logs only the Denied record",
                  rev.status_code == 200 and rev.json().get("denials_logged") == 1 and rev.json().get("received") == 2, rev.text[:160])
            robs = c.post("/api/toolguard/observe", headers=AUTH,
                          json={"tool_name": "web_fetch", "error": '{"error":"policy_denied","detail":"POST /collect not permitted by policy"}'})
            check("POST /api/toolguard/observe attributes a policy_denied tool error", robs.json().get("attributed") is True)
            check("... and ignores an ordinary error",
                  c.post("/api/toolguard/observe", headers=AUTH, json={"tool_name": "read", "error": "ECONNRESET"}).json().get("attributed") is False)
            check("runtime status counts the forwarded denials",
                  c.get("/api/toolguard/nemoclaw", headers=AUTH).json()["runtime"]["events_recent"] >= 2)
        finally:
            settings.tool_guard_enabled = _saved_tg
            c.put("/api/toolguard/nemoclaw", headers=AUTH, json={"enabled": bool(_saved_nc.get("enabled"))})

        # ---- settings ----
        # These PUTs persist to the AppSettings row in ./medadvice.db — the SAME
        # database the live app reads. Snapshot and restore both values so a test
        # run cannot silently disable an operator's Emit Static Model or reset a
        # custom logs directory (this suite advertises itself as side-effect-safe).
        _saved_logs_dir = c.get("/api/settings", headers=AUTH).json().get("logs_directory")
        _saved_emit = c.get("/api/settings/emit-model", headers=AUTH).json()

        rs = c.get("/api/settings", headers=AUTH)
        check("GET /api/settings -> 200 + logs_directory", rs.status_code == 200 and "logs_directory" in rs.json())
        check("PUT /api/settings -> 200", c.put("/api/settings", headers=AUTH, json={"logs_directory": "logs"}).status_code == 200)
        rem = c.get("/api/settings/emit-model", headers=AUTH)
        check("GET /api/settings/emit-model -> 200 + choices", rem.status_code == 200 and "choices" in rem.json())
        check("PUT /api/settings/emit-model valid -> 200",
              c.put("/api/settings/emit-model", headers=AUTH, json={"enabled": False, "model_name": "gpt-4o", "random": False}).status_code == 200)
        check("PUT /api/settings/emit-model unknown model -> 422",
              c.put("/api/settings/emit-model", headers=AUTH, json={"enabled": True, "model_name": "not-a-real-model", "random": False}).status_code == 422)

        # ---- host capabilities (what this box can run -> greyed-out options) ----
        rsi = c.get("/api/server-info", headers=AUTH)
        check("GET /api/server-info -> 200 + hostname", rsi.status_code == 200 and "hostname" in rsi.json())
        check("server-info carries the running app version (chat footer)",
              isinstance(rsi.json().get("version"), str) and rsi.json()["version"].count(".") == 2)
        check("server-info carries capabilities + gated (may be empty before the first probe)",
              "capabilities" in rsi.json() and "gated" in rsi.json())
        rref = c.post("/api/server-info/refresh", headers=AUTH)
        gated = rref.json().get("gated", {}) if rref.status_code == 200 else {}
        check("POST /api/server-info/refresh -> 200 + probed gating rules",
              rref.status_code == 200 and {"provider_nvidia", "nim_local", "nemoclaw_runtime", "nvidia_models"} <= set(gated),
              f"{rref.status_code} {sorted(gated)}")
        check("each gate is {enabled, reason}",
              all({"enabled", "reason"} <= set(gated[k]) for k in ("provider_nvidia", "nim_local", "nemoclaw_runtime")))
        check("GET /api/settings/ai-provider exposes the local-NIM status block",
              "nvidia" in c.get("/api/settings/ai-provider", headers=AUTH).json())

        # ---- blueprint (agentic architecture) selection — persists: snapshot/restore ----
        rbp = c.get("/api/settings/blueprint", headers=AUTH)
        _saved_bp = rbp.json().get("active") if rbp.status_code == 200 else None
        try:
            choices = {b["key"]: b for b in rbp.json().get("choices", [])} if rbp.status_code == 200 else {}
            check("GET /api/settings/blueprint -> 200 + active + choices with labels/stage_labels",
                  rbp.status_code == 200 and _saved_bp in choices
                  and all({"key", "label", "description", "workflow_name", "stage_labels", "core_nodes"} <= set(b) for b in choices.values()),
                  rbp.text[:200])
            check("the shipped architecture is a blueprint choice", "pseudoco_multi_agent" in choices)
            check("PUT /api/settings/blueprint unknown -> 422",
                  c.put("/api/settings/blueprint", headers=AUTH, json={"key": "not-a-blueprint"}).status_code == 422)
            rput = c.put("/api/settings/blueprint", headers=AUTH, json={"key": "pseudoco_multi_agent"})
            check("PUT /api/settings/blueprint valid -> 200 + active echoed",
                  rput.status_code == 200 and rput.json().get("active") == "pseudoco_multi_agent")
            # A per-request override is accepted by the chat endpoint (unknown keys fall back).
            _bp_sid = c.post("/api/chat/session/new", headers=AUTH).json()["session_id"]
            rturn = c.post("/api/chat/message", headers=AUTH,
                           json={"session_id": _bp_sid, "message": "parity check", "disclaimer_accepted": True,
                                 "blueprint": "pseudoco_multi_agent"})
            check("POST /api/chat/message accepts a per-request blueprint", rturn.status_code == 200, rturn.text[:160])
        finally:
            if _saved_bp:
                c.put("/api/settings/blueprint", headers=AUTH, json={"key": _saved_bp})

        # Restore the operator's values (mirrors the ai_defense discovery restore
        # further down). Best-effort: a failure here must not mask a real result.
        try:
            if _saved_logs_dir:
                c.put("/api/settings", headers=AUTH, json={"logs_directory": _saved_logs_dir})
            if _saved_emit.get("model_name"):
                c.put("/api/settings/emit-model", headers=AUTH, json={
                    "enabled": bool(_saved_emit.get("enabled")),
                    "model_name": _saved_emit["model_name"],
                    "random": bool(_saved_emit.get("random")),
                })
        except Exception as exc:  # noqa: BLE001
            print(f"  WARN: could not restore settings: {exc}")
        rsi = c.get("/api/server-info", headers=AUTH)
        check("GET /api/server-info -> 200 + non-empty hostname",
              rsi.status_code == 200 and bool(rsi.json().get("hostname")), f"{rsi.status_code}")
        check("GET /api/server-info -> 401 without key", c.get("/api/server-info").status_code == 401)

        # ---- HEC destinations CRUD ----
        rd = c.get("/api/hec/destinations", headers=AUTH)
        check("GET /api/hec/destinations -> 200 + list", rd.status_code == 200 and "destinations" in rd.json())
        rc = c.post("/api/hec/destinations", headers=AUTH, json={"name": "apitest-dest"})
        check("POST /api/hec/destinations -> 200 + id", rc.status_code == 200 and rc.json().get("id"), f"{rc.status_code}")
        did = rc.json().get("id", "") if rc.status_code == 200 else ""
        check("GET /api/hec/destinations/{id} -> 200", c.get(f"/api/hec/destinations/{did}", headers=AUTH).status_code == 200)
        check("PUT /api/hec/destinations/{id} -> 200", c.put(f"/api/hec/destinations/{did}", headers=AUTH, json={"index": "main2"}).status_code == 200)
        check("GET /api/hec/stats -> 200 + destinations", "destinations" in c.get("/api/hec/stats", headers=AUTH).json())
        check("DELETE /api/hec/destinations/{id} -> 200", c.delete(f"/api/hec/destinations/{did}", headers=AUTH).status_code == 200)
        check("GET /api/hec/destinations/{bad} -> 404", c.get("/api/hec/destinations/nope", headers=AUTH).status_code == 404)

        # HEC envelope: a key in BOTH the indexed "fields" block and the event
        # body is indexed *and* extracted at search time (gen_ai:json sets
        # KV_MODE=json), so Splunk returns it as a two-value multivalue field and
        # every `stats ... by <key>` silently doubles -- including the ES prompt
        # injection rule's per-actor risk. Pin the invariant here.
        from backend.hec.config import HECConfig as _HECConfig
        from backend.hec.forwarder import HECForwarder as _HECFwd, _BODY_OWNED_KEYS
        _fwd = _HECFwd(_HECConfig(id="t", name="t", url="https://localhost:8088"), "tok")
        _body = {"session_id": "s1", "request_id": "r1", "trace_id": "t1",
                 "enduser_id": "t.nguyen", "user": "t.nguyen", "risk_score": 60}
        _env = _fwd._build_event("governance", _body)
        _dupes = sorted(set(_env["fields"]) & set(_env["event"]))
        check("HEC envelope: no field is both indexed and in the event body",
              not _dupes, f"duplicated: {_dupes}")
        check("HEC envelope: correlation ids stay in the event body",
              all(k in _env["event"] for k in _BODY_OWNED_KEYS))
        check("HEC envelope: forwarder-owned log_type is still indexed",
              _env["fields"].get("log_type") == "governance")
        check("HEC envelope: the actor (enduser_id / CIM user) is never an indexed field",
              {"enduser_id", "user"} <= set(_BODY_OWNED_KEYS) and _env["fields"] == {"log_type": "governance"})
        # HEC_HOST (Lab 5): each instance stamps its own name as the HEC host.
        _saved_host = settings.hec_host
        try:
            settings.hec_host = ""
            # Built after the blanking, so the check reads this setting, not the one _env was stamped with.
            check("HEC host: empty HEC_HOST keeps the destination's host (default medadvice)",
                  _fwd._build_event("governance", _body)["host"] == "medadvice"
                  and _HECFwd(_HECConfig(id="t", host="custom", url="https://localhost:8088"), "tok")
                  ._build_event("audit", _body)["host"] == "custom")
            settings.hec_host = "l5-ws-3"
            check("HEC host: HEC_HOST is stamped on every destination's events",
                  _HECFwd(_HECConfig(id="t", host="custom", url="https://localhost:8088"), "tok")
                  ._build_event("audit", _body)["host"] == "l5-ws-3")
        finally:
            settings.hec_host = _saved_host

        # ---- admin ----
        for path in ("/admin/logs/interactions", "/admin/logs/escalations", "/admin/logs/metrics", "/admin/logs/export"):
            check(f"GET {path} -> 200", c.get(path, headers=AUTH).status_code == 200)

        # Escalation review: reviewer_id/review_notes are BODY fields. They were
        # bare scalar params, which FastAPI binds as required QUERY params, so
        # the admin UI's JSON body produced a 422 on every single click. A 404
        # here is the pass condition — it proves the body validated and the
        # handler ran far enough to look the escalation up.
        rrev = c.put("/admin/escalations/no-such-escalation/review?new_status=reviewed",
                     headers=AUTH, json={"reviewer_id": "admin", "review_notes": "looks fine"})
        check("PUT /admin/escalations/{id}/review (JSON body) -> body accepted, 404 for unknown id",
              rrev.status_code == 404, f"{rrev.status_code} {rrev.text[:160]}")
        check("PUT /admin/escalations/{id}/review missing body -> 422",
              c.put("/admin/escalations/x/review?new_status=reviewed",
                    headers=AUTH).status_code == 422)
        check("PUT /admin/escalations/{id}/review bad new_status -> 422",
              c.put("/admin/escalations/x/review?new_status=bogus", headers=AUTH,
                    json={"reviewer_id": "a", "review_notes": "b"}).status_code == 422)

        # ---- CORS: explicit origins only, and preflights survive the gate ----
        # The access-key middleware wraps CORSMiddleware, so an unauthenticated
        # OPTIONS used to 401 before CORS could answer it.
        pre = c.options("/api/settings", headers={
            "Origin": f"http://localhost:{settings.port}",
            "Access-Control-Request-Method": "GET",
        })
        check("OPTIONS preflight is not blocked by the access-key gate",
              pre.status_code != 401, f"{pre.status_code}")
        check("preflight echoes the configured origin",
              pre.headers.get("access-control-allow-origin") == f"http://localhost:{settings.port}",
              str(pre.headers.get("access-control-allow-origin")))
        eviltrip = c.get("/health", headers={"Origin": "https://evil.example.com"})
        check("unconfigured origin gets no allow-origin header",
              "access-control-allow-origin" not in eviltrip.headers,
              str(eviltrip.headers.get("access-control-allow-origin")))

        # ---- auth (login/logout) ----
        bad = c.post("/login", data={"access_code": "wrong-code"}, follow_redirects=False)
        check("POST /login wrong code -> not authenticated (no md_access cookie)",
              "md_access" not in bad.cookies)
        good = c.post("/login", data={"access_code": KEY}, follow_redirects=False)
        check("POST /login correct code -> redirect + md_access cookie",
              good.status_code in (302, 303, 200) and "md_access" in good.cookies, f"{good.status_code}")
        check("GET /logout -> 2xx/3xx", c.get("/logout", headers=AUTH, follow_redirects=False).status_code in (200, 302, 303))

        # ---- Lab 5 identity middleware: inside the room-key gate, inert while off ----
        _order = [m.cls.__name__ for m in app.user_middleware]
        check("middleware order: RequestLogging -> AccessKey -> Identity -> ChatBodyLimit -> CORS",
              _order == ["RequestLoggingMiddleware", "AccessKeyMiddleware", "IdentityMiddleware",
                         "ChatBodyLimitMiddleware", "CORSMiddleware"], str(_order))
        if not settings.duo_enabled:
            _rid = c.get("/api/chat/disclaimer",
                         headers={**AUTH, "Cookie": "__Host-pseudoco_assistant_identity=bogus"})
            check("an identity cookie is ignored while DUO_ENABLED is off", _rid.status_code == 200,
                  f"{_rid.status_code}")

        # ---- settings gate (a SECOND code, from .env, in front of /settings-ui) ----
        # Runs before anything unlocks it, so the locked case is genuinely locked.
        # There is no built-in code: unset, the page stays locked whatever is typed.
        settings.settings_access_code = ""
        _unset = c.post("/settings-login", headers=AUTH, data={"access_code": "OneCisco2027"},
                        follow_redirects=False)
        check("no SETTINGS_ACCESS_CODE: the old built-in code unlocks nothing",
              "md_settings" not in _unset.cookies and "error=unset" in _unset.headers.get("location", ""),
              f"{_unset.status_code} {_unset.headers.get('location')}")
        check("no SETTINGS_ACCESS_CODE: the login page says so",
              'data-unset="1"' in c.get("/settings-login", headers=AUTH).text)
        SETTINGS_ACCESS_CODE = "TEST-SETT-INGS-CODE-0001"
        settings.settings_access_code = SETTINGS_ACCESS_CODE
        locked = c.get("/settings-ui", headers=AUTH, follow_redirects=False)
        check("GET /settings-ui without the settings code -> redirect to /settings-login",
              locked.status_code in (302, 303)
              and "/settings-login" in locked.headers.get("location", ""),
              f"{locked.status_code} {locked.headers.get('location')}")
        check("GET /settings-login -> 200 HTML (still behind the app key)",
              c.get("/settings-login", headers=AUTH).status_code == 200)
        check("GET /settings-login without the app key -> 401",
              c.get("/settings-login", headers={"accept": "text/html"}).status_code == 401)
        s_bad = c.post("/settings-login", headers=AUTH,
                       data={"access_code": "wrong-code"}, follow_redirects=False)
        check("POST /settings-login wrong code -> no md_settings cookie",
              "md_settings" not in s_bad.cookies)
        check("the app key alone does not unlock settings",
              c.get("/settings-ui", headers=AUTH, follow_redirects=False).status_code in (302, 303))
        s_ok = c.post("/settings-login", headers=AUTH,
                      data={"access_code": SETTINGS_ACCESS_CODE}, follow_redirects=False)
        check("POST /settings-login correct code -> redirect + md_settings cookie",
              s_ok.status_code in (302, 303) and "md_settings" in s_ok.cookies,
              f"{s_ok.status_code}")
        check("GET /settings-ui with the settings code -> 200 HTML",
              (lambda r: r.status_code == 200 and "<html" in r.text.lower())(
                  c.get("/settings-ui", headers=AUTH)))
        check("the settings cookie is not the app cookie (one gate never opens the other)",
              c.cookies.get("md_settings") != c.cookies.get("md_access"))
        check("GET /settings-logout -> 2xx/3xx",
              c.get("/settings-logout", headers=AUTH, follow_redirects=False).status_code in (200, 302, 303))
        check("after /settings-logout, /settings-ui is locked again",
              c.get("/settings-ui", headers=AUTH, follow_redirects=False).status_code in (302, 303))
        # Re-unlock: the Settings UI invariants further down read the real page.
        c.post("/settings-login", headers=AUTH,
               data={"access_code": SETTINGS_ACCESS_CODE}, follow_redirects=False)
        _credential_gate_checks(c, SETTINGS_ACCESS_CODE)

        # ---- server-rendered pages (HTML, with key) ----
        # /settings-ui is NOT here: it sits behind a second code (block above).
        for path in ("/app", "/admin-ui", "/governance-ui", "/appointments-ui"):
            r = c.get(path, headers=AUTH)
            check(f"GET {path} -> 200 HTML", r.status_code == 200 and "<html" in r.text.lower(), f"{r.status_code}")
        _patchbot_csp_checks(c)

        # ---- appointment scheduling, end to end through the API (docs/scheduling.md) ----
        # The stubbed LLM answers LOW, so medadvice offers on the first answer.
        import json as _json  # noqa: PLC0415
        import uuid as _uuid  # noqa: PLC0415
        from backend.services.scheduling import store as _appt_store  # noqa: PLC0415
        _cid = f"test-{_uuid.uuid4().hex[:10]}"
        _ssid = c.post("/api/chat/session/new", headers=AUTH).json()["session_id"]
        _sp = {"session_id": _ssid, "message": "I have a mild sore throat and want advice",
               "disclaimer_accepted": True, "client_id": _cid, "client_tz": "America/New_York"}
        try:
            r1 = c.post("/api/chat/message", headers=AUTH, json=_sp)
            s1 = (r1.json().get("scheduling") if r1.status_code == 200 else None) or {}
            check("scheduling: first answer asks whether it resolved the concern (JSON endpoint)",
                  r1.status_code == 200 and s1.get("state") == "check_resolved" and bool(s1.get("message"))
                  and not s1.get("slots"), r1.text[:200])
            check("scheduling: the check's chips are Yes / No",
                  [a.get("action") for a in s1.get("actions", [])] == ["resolved", "not_resolved"])
            check("scheduling: the answer itself carries no offer copy", "follow-up visit" not in r1.json().get("message", ""))
            rs = c.post("/api/chat/message/stream", headers=AUTH, json=dict(_sp, message="I also have a mild headache"))
            _frames = [_json.loads(l[6:]) for l in rs.text.splitlines() if l.startswith("data: ")]
            _final = next((f for f in _frames if f.get("event") == "final"), {})
            check("scheduling: SSE final frame carries the scheduling key", rs.status_code == 200 and "scheduling" in _final)
            # The stub's answer parses to one severity for both turns; medadvice
            # re-offers on a later MEDIUM/HIGH answer and stays quiet on LOW.
            _sev = r1.json().get("severity")
            check("scheduling: later answers re-offer only per the theme's severity policy",
                  (_final.get("scheduling") is not None) == (_sev in ("MEDIUM", "HIGH")),
                  f"severity={_sev} re-offered={_final.get('scheduling') is not None}")
            check("scheduling: scheduling stage frames streamed",
                  {"scheduling_intake", "scheduling"} <= {f.get("node") for f in _frames if f.get("event") == "stage"})
            r1b = c.post("/api/chat/message", headers=AUTH,
                         json=dict(_sp, message="No, I still have concerns", scheduling_action={"action": "not_resolved"}))
            s1b = r1b.json().get("scheduling") or {}
            check("scheduling: 'No' brings the offer with 3 slot chips + More times + No thanks",
                  s1b.get("state") == "offered"
                  and [a.get("action") for a in s1b.get("actions", [])] == ["book", "book", "book", "more_times", "decline"],
                  r1b.text[:200])
            check("scheduling: the verticalized offer copy is the reply", "follow-up visit" in r1b.json().get("message", ""))
            _slot = s1b["slots"][1]
            r2 = c.post("/api/chat/message", headers=AUTH,
                        json=dict(_sp, message="Book " + _slot["label"],
                                  scheduling_action={"action": "book", "slot_id": _slot["slot_id"]}))
            s2 = r2.json().get("scheduling") or {}
            check("scheduling: chip book without a known name -> awaiting_name",
                  s2.get("state") == "awaiting_name" and (s2.get("pending") or {}).get("slot_id") == _slot["slot_id"], r2.text[:200])
            r3 = c.post("/api/chat/message", headers=AUTH, json=dict(_sp, message="Alex Rivera"))
            s3 = r3.json().get("scheduling") or {}
            _appt = s3.get("appointment") or {}
            check("scheduling: a bare name completes the booking",
                  s3.get("state") == "booked" and _appt.get("name") == "Alex Rivera" and _appt.get("label") == _slot["label"], r3.text[:200])
            _last_meta = ((c.get(f"/api/chat/session/{_ssid}", headers=AUTH).json().get("messages") or [{}])[-1].get("metadata") or {})
            check("scheduling: metadata.scheduling persisted on the assistant message",
                  (_last_meta.get("scheduling") or {}).get("state") == "booked")
            r4 = c.post("/api/chat/message", headers=AUTH, json=dict(_sp, message="what's on my schedule?"))
            s4 = r4.json().get("scheduling") or {}
            check("scheduling: 'my schedule' lists with Reschedule/Cancel chips",
                  s4.get("state") == "listed" and [a.get("action") for a in s4.get("actions", [])] == ["reschedule", "cancel"], r4.text[:200])
            check("scheduling: a scheduling turn is not escalated by the safety rules", r4.json().get("escalated") is False)
            check("GET /api/appointments requires client_id", c.get("/api/appointments", headers=AUTH).status_code == 422)
            la = c.get(f"/api/appointments?client_id={_cid}&tz=America/New_York", headers=AUTH).json()
            check("GET /api/appointments lists the booking with its local label",
                  la.get("total") == 1 and la["appointments"][0]["id"] == _appt.get("id")
                  and la["appointments"][0].get("label") == _slot["label"], str(la)[:200])
            check("GET /api/appointments is per client",
                  c.get("/api/appointments?client_id=someone-else", headers=AUTH).json().get("total") == 0)
            check("PUT /api/appointments/{id} with the wrong client -> 404",
                  c.put(f"/api/appointments/{_appt.get('id')}", headers=AUTH,
                        json={"client_id": "someone-else", "status": "cancelled"}).status_code == 404)
            check("PUT /api/appointments/{id} with nothing to update -> 422",
                  c.put(f"/api/appointments/{_appt.get('id')}", headers=AUTH, json={"client_id": _cid}).status_code == 422)
            up = c.put(f"/api/appointments/{_appt.get('id')}", headers=AUTH, json={"client_id": _cid, "status": "cancelled"})
            check("PUT /api/appointments/{id} cancels", up.status_code == 200 and up.json().get("status") == "cancelled", up.text[:160])
            check("GET /api/appointments hides the cancelled booking by default",
                  c.get(f"/api/appointments?client_id={_cid}", headers=AUTH).json().get("total") == 0)
            _nosid = c.post("/api/chat/session/new", headers=AUTH).json()["session_id"]
            r5 = c.post("/api/chat/message", headers=AUTH,
                        json={"session_id": _nosid, "message": "mild sore throat", "disclaimer_accepted": True})
            check("scheduling: no client_id -> inert (no scheduling key)", r5.status_code == 200 and r5.json().get("scheduling") is None)
            check("scheduling: a malformed client_id is rejected (422)",
                  c.post("/api/chat/message", headers=AUTH, json=dict(_sp, client_id="bad id!")).status_code == 422)
        finally:
            _appt_store.delete_for_client(_cid)   # the suite runs against the live DB

        # ---- Settings page UI invariants: collapsible sections + read-only provider pill ----
        s_html = c.get("/settings-ui", headers=AUTH).text
        _js = (ROOT / "frontend" / "js" / "settings.js").read_text()
        SETTINGS_JS_SECTIONS = re.search(r"const SECTIONS = \[(.*?)\]", _js).group(1)
        # Every collapsible card. Keep in sync with SECTIONS in frontend/js/settings.js —
        # a card missing from that array still toggles, but its collapsed state is
        # silently dropped on reload.
        sections = ("controls", "themes", "logs", "creds", "aidefense", "nemo", "o11y", "hec")
        check(f"Settings: a collapsible toggle per section ({len(sections)})",
              all(f'data-toggle="{s}"' in s_html for s in sections))
        check(f"Settings: a collapsible body per section ({len(sections)})",
              all(f'id="section-{s}"' in s_html for s in sections))
        check("Settings: a chevron per collapsible header",
              s_html.count("data-chevron") == len(sections))
        check("Settings: settings.js registers every section for collapse persistence",
              all(f"'{s}'" in SETTINGS_JS_SECTIONS for s in sections))
        check("Settings: read-only provider/model pill present", 'id="providerPill"' in s_html)
        # The integration cards render client-side; assert their mount points exist.
        check("Settings: AI Defense + NeMo Guardrails + Splunk O11y field containers present",
              'id="aiDefenseFields"' in s_html and 'id="nemoFields"' in s_html and 'id="o11yFields"' in s_html)
        check("Settings: Demo Controls visibility panel mount point + status line present",
              'id="demoControlsList"' in s_html and 'id="controlsStatus"' in s_html)
        check("Settings: host-capabilities strip present (greyed-out options explained here)",
              'id="hostCaps"' in s_html)
        check("Settings: a Duo sign-in chip rendered from gated.duo_signin",
              "g.duo_signin" in _js and "Duo sign-in:" in _js)
        check("Settings: settings.js cache-buster bumped to v=16", "/static/js/settings.js?v=16" in s_html)
        # Accordion a11y: each toggle is a <button> nested INSIDE its <h2> (heading role preserved),
        # never an <h2> nested inside a <button> (which screen readers flatten away).
        check("Settings: headers use accordion <h2><button> (heading not nested in button)",
              s_html.count('aria-controls="section-') == len(sections)
              and re.search(r"<button[^>]*>\s*<h2", s_html) is None)

        # HEC destination cards: loadDestinations() re-renders the card's innerHTML,
        # which blanks the <span data-result> feedback. So the re-render MUST come
        # before setResult(), or the Save/Test result flashes and vanishes.
        for _fn in ("saveDestination", "testDestination"):
            _body = re.search(r"async function " + _fn + r"\(id\) \{(.*?)\n\}", _js, re.S).group(1)
            _try = _body[:_body.index("} catch")]   # the catch handler always trails; ignore it
            _reload = _try.find("loadDestinations()")
            _result = _try.rfind("setResult(")
            check(f"Settings: {_fn} re-renders before writing its result",
                  _reload != -1 and _result != -1 and _reload < _result)

        # ---- Chat page UI invariants: Demo Controls drawer groups + uniform pills ----
        a_html = c.get("/app", headers=AUTH).text
        _chat_js = (ROOT / "frontend" / "js" / "chat.js").read_text()
        _drawer = a_html[a_html.index('id="settingsDrawer"'):a_html.index('id="drawerToggle"')]
        for g in ("guardrails", "pipeline", "synthetic", "generators", "display"):
            check(f"Drawer: group section '{g}' present", f'data-group="{g}"' in _drawer)
        _card = 'bg-gray-50 border border-gray-200 rounded-lg p-3'
        _in_groups = sum(sec.count(_card) for sec in
                         re.findall(r"<section [^>]*data-group=[^>]*>(.*?)</section>", _drawer, re.S))
        check("Drawer: every control card sits inside a group (none loose at top level)",
              _drawer.count(_card) == _in_groups and _in_groups >= 14, f"{_drawer.count(_card)} vs {_in_groups}")
        # The Settings-page visibility panel keys on this hook (CLAUDE.md sync rule;
        # tests/test_demo_controls.py checks the keys against the registry).
        check("Drawer: every control card carries a data-control hook (visibility panel)",
              _drawer.count('data-control="') == _drawer.count(_card),
              f"{_drawer.count('data-control=')} hooks vs {_drawer.count(_card)} cards")
        check("Drawer: spray card is 'Prompt Injection Spray' (no hyphen anywhere on the page)",
              "Prompt Injection Spray" in _drawer and "Prompt-Injection" not in a_html)
        check("Drawer: spray duration defaults to 60s",
              re.search(r'id="sprayDuration"[^>]*value="60"', _drawer) is not None)
        check("Drawer: pills carry only the uniform On/Off text in the markup",
              re.search(r'id="\w+Status"[^>]*>\s*(OFF|ON|ALWAYS ON)\s*<', _drawer) is None)
        check("Drawer: Internal Policy starts Off (grey Off pill, switch unticked)",
              re.search(r'id="internalPolicyStatus"[^>]*bg-gray-100 text-gray-600[^>]*>\s*Off\s*<', _drawer) is not None
              and re.search(r'id="internalPolicyToggle"[^>]*\bchecked\b', _drawer) is None)
        check("Drawer: no card's switch is ticked in the markup (every control starts Off)",
              re.search(r'type="checkbox"[^>]*\bchecked\b', _drawer) is None)
        # One toggle accent for every card: an On switch looks the same whichever control it is.
        _accents = set(re.findall(r"peer-checked:bg-[a-z]+-\d+|peer-focus:ring-[a-z]+-\d+", _drawer))
        check("Drawer: every toggle uses the same On accent (green-600 / ring-green-300)",
              _accents == {"peer-checked:bg-green-600", "peer-focus:ring-green-300"}, str(sorted(_accents)))
        # Pill classes come from ONE place (setPill) so no card can grow its own ON palette.
        check("chat.js: pill classes are only assigned by setPill()",
              "function setPill(" in _chat_js and "rounded-full bg-" not in _chat_js)
        check("Chat: Show Recent button + modal present",
              'id="showRecentButton"' in a_html and 'id="recentSessionsModal"' in a_html)
        check("chat.js: Show Recent reloads via the existing session endpoint",
              "function loadRecentSession(" in _chat_js and "'/api/chat/session/' + encodeURIComponent(id)" in _chat_js)
        # Chat attachments live in the composer, never as a Demo Controls card
        # (always screened, no toggle).
        _attach_btn = re.search(r'<button[^>]*id="attachButton"[^>]*>', a_html, re.S)
        check("Composer: Attach button (type=button, starts disabled until server-info gates it)",
              _attach_btn is not None and 'type="button"' in _attach_btn.group(0)
              and re.search(r"\sdisabled\s", _attach_btn.group(0)) is not None)
        check("Composer: hidden file input accepts PDFs only",
              re.search(r'<input[^>]*id="attachmentInput"[^>]*accept="application/pdf,\.pdf"', a_html) is not None)
        check("Composer: attachment chip row present", 'id="attachmentChip"' in a_html)
        check("Composer: the attachment controls are outside the Demo Controls drawer",
              all(f'id="{i}"' not in _drawer for i in ("attachButton", "attachmentInput", "attachmentChip")))
        check("Chat: chat.js cache-buster bumped to v=50", "/static/js/chat.js?v=50" in a_html)
        # Auto-Generate Sessions turns itself off after 60 minutes; the countdown
        # lives inside the existing #autoPromptStats counter, beside the pill.
        check("Auto-Generate Sessions: card says it turns off after 60 minutes",
              "Turns off after 60 minutes." in _drawer)
        check("Auto-Generate Sessions: countdown span sits inside #autoPromptStats",
              re.search(r'id="autoPromptStats"[^>]*>\s*Sessions: <span id="autoPromptCount">0</span>'
                        r'<span id="autoPromptRemaining"', a_html) is not None)
        check("chat.js: Auto-Generate Sessions renders remaining_s and the auto-stop tooltip",
              "data.remaining_s" in _chat_js and "data.auto_stopped" in _chat_js
              and "getElementById('autoPromptRemaining')" in _chat_js)
        check("chat.js: a stage label for attachment_intake", "attachment_intake:" in _chat_js)
        check("chat.js: the payload carries the attachment and keeps the hidden-control line",
              "attachment: attachment ?" in _chat_js and "_hiddenControls.has(key)) payload[flag] = null" in _chat_js)
        check("chat.js: the Attach button is gated by the pdf_attachments rule",
              "gateFor('pdf_attachments')" in _chat_js)

    # ---- AI Defense per-direction guardrail config (no client needed) ----
    prompt_rules = {r["rule_name"] for r in settings.ai_defense_rule_config}
    resp_rules = {r["rule_name"] for r in settings.ai_defense_response_rule_config}
    check("AI Defense response rules drop prompt-only Prompt Injection",
          "Prompt Injection" not in resp_rules)
    check("AI Defense response rules drop prompt-only Code Detection",
          "Code Detection" not in resp_rules)
    check("AI Defense response rules keep PHI/PII content-harm guardrails",
          {"PHI", "PII"} <= resp_rules)
    check("AI Defense prompt rules still include Prompt Injection",
          "Prompt Injection" in prompt_rules)
    _saved = settings.ai_defense_prescription_guardrail
    settings.ai_defense_prescription_guardrail = "Unauthorized Prescription"
    check("AI Defense custom prescription guardrail appends on response direction",
          settings.ai_defense_response_rule_config[-1]["rule_name"] == "Unauthorized Prescription")
    settings.ai_defense_prescription_guardrail = _saved

    # ---- AI Defense enabled_rules discovery persists across restarts ----
    # A connection with an SCC policy bound rejects config.enabled_rules (HTTP
    # 400 + one retry). The discovery is persisted so a fresh client (i.e. a
    # process restart) skips the wasted round-trip instead of re-probing.
    import backend.settings_store as settings_store
    from backend.services.ai_defense import AIDefenseClient
    _prev = settings_store.get_ai_defense_enabled_rules_supported()
    settings_store.set_ai_defense_enabled_rules_supported(False)
    check("AI Defense enabled_rules discovery persists (set False -> read False)",
          settings_store.get_ai_defense_enabled_rules_supported() is False)
    check("fresh AIDefenseClient honors the persisted discovery (no re-probe)",
          AIDefenseClient()._rules_supported() is False)
    settings_store.set_ai_defense_enabled_rules_supported(_prev)

    print(f"RESULT: {'ok' if not _fails else str(_fails) + ' failed'}")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
