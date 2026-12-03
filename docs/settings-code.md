# Settings code and the credential routes

PseudoCo Assistant has two gates. The **room access key** (`ACCESS_KEY`) lets an audience into the demo. The **Settings code** (`SETTINGS_ACCESS_CODE`) is a second, separate secret for the presenter. Since 4.28.0 it guards the routes that edit or read credentials, not only the Settings page.

## What the Settings code guards

On a host with a Settings code, these routes need **Settings access** as well as the room key:

| Route | Why |
|---|---|
| `PUT /api/settings` | Moves the log directory |
| `PUT /api/settings/integration-creds` | AI Defense, Splunk Observability Cloud, Agent Observability and NeMo credentials, including the Agent Control switch |
| `PUT /api/settings/provider-creds` | Model provider keys and base URLs |
| `PUT /api/settings/ai-provider` with `fields` | The same credentials, through the provider switch |
| Every `/api/hec/*` route, reads included | Reads list destination URLs and `token_last4`; `/test` sends the stored token |
| `/settings-ui` | The Settings page itself |
| `/trust-console-ui` and its API | The AI Trust Console (`docs/trust-console.md`) |

The room key alone gets **403** with this message, which names the header to send:

```
{"detail": "Settings access required: unlock Settings at /settings-login in this browser, or send this host's Settings code in the X-Settings-Code header (presenter scripts read it from PSEUDOCO_SETTINGS_CODE)."}
```

These stay on the room key, because the chat page and the presenter scripts drive them: `PUT /api/settings/ai-provider` without `fields` (the provider and model switch), `emit-model`, `mcp-thrash`, `demo-controls`, `themes`, `blueprint`, and the reads the chat page makes (`GET /api/settings/*`, `/api/server-info`).

## Two ways in

- **A browser:** unlock Settings at `/settings-login`. The `md_settings` cookie then opens the Settings page, the credential routes and the AI Trust Console.
- **A script:** send the code in an `X-Settings-Code` header, beside the room key. The app compares it in constant time, on bytes. The header does not open the AI Trust Console; only the cookie does.

Presenter scripts read the code from the `PSEUDOCO_SETTINGS_CODE` environment variable and send the header only when it is set, and only to the routes above. The Lab 5 setup tool reads each box's own `SETTINGS_ACCESS_CODE` from its `.env` over SSH, and falls back to `PSEUDOCO_SETTINGS_CODE`.

## A host without a Settings code

With no `SETTINGS_ACCESS_CODE` (or one under 12 characters), the credential routes stay on the room key, as they were before 4.28.0. Older Splunk Show boxes have no code, and presenter scripts seed their HEC through this API. The app logs one warning at startup. The Settings page and the AI Trust Console stay locked on such a host.

To turn the gate on, generate a code with `venv/bin/python scripts/settings_code.py --restart`. Never type one by hand, and never put one in source, a commit or a doc.

## A stored secret never follows a new destination

A save that would send a stored secret somewhere new must carry that secret again in the same request, or it is refused with 422 and nothing is written:

| Secret | Its destination |
|---|---|
| A HEC destination's token | The destination's `url`, and `verify_tls` turned off |
| AI Defense API key | The endpoint override, or the region while no override is set |
| AO control token (or the API token it falls back to) | The Agent Observability realm |
| Agent Control API key | The Agent Control console URL |
| OpenAI API key | The OpenAI base URL |

The fields that name a host are validated too: both realms match `^[a-z0-9]+$`, the AI Defense region `^[a-z0-9-]+$`, and the AI Defense endpoint and Agent Control console URL must be https URLs with no credentials, query or fragment.

The log directory must be `logs/` or a folder inside it. A value stored before 4.28.0 that points elsewhere is ignored at startup (the app logs to `logs/`).

## The Settings page is served by its route only

The page lives in `backend/pages/settings.html`, outside `frontend/`, which the app mounts at `/static`. `/settings-ui` is its only door. Its script, `/static/js/settings.js`, is still public: it holds no secret, and every call it makes is gated.

## The chat page's model controls

The **Provider**, **Model** and **Static emission** dropdowns on `/app` change the model for everyone on the box. They are hidden until `GET /api/server-info` reports `settings_access: true` for this browser: it unlocked Settings, or the host has no Settings code. Their routes stay on the room key, so presenter scripts keep working.

## Related hardening in 4.28.0

- **Room-key cookie.** `md_access` is now `v2.<issued>.<hmac>`: an HMAC-SHA256, under a server secret, of the access key's hash and the issue time. It is refused after 12 hours, if re-dated, or after the key changes. It is Secure when the browser came over https, including through the tunnel. The secret is 32 random bytes in `.access-cookie-secret` (mode 0600, gitignored), so a restart signs nobody out and deleting the file signs everyone out. The old sha256 cookie is not accepted: after the upgrade every browser signs in once more.
- **Published without a key.** A host with `PUBLIC_BASE_URL` set and no `ACCESS_KEY` answers every request with 503 and logs why at startup.
- **API pages.** With an `ACCESS_KEY`, `/docs`, `/redoc` and `/openapi.json` are off. Local development without a key keeps them.
- **Duo sign-in starts.** 200 per username per 5 minutes, and 10 per browser, keyed on a random cookie (never the IP: a room shares one NAT). The pending table holds every start the budgets allow and never evicts a live one.

## Files

| File | Role |
|---|---|
| `backend/middleware/settings_gate.py` | The code, its cookie, the header and `require_settings_access` |
| `backend/routers/settings.py` | The credential routes and `settings_access` in `/api/server-info` |
| `backend/settings_store.py` | Field validation, the secret-destination rules, the log directory |
| `backend/pages/settings.html` | The Settings page, served only by `/settings-ui` |
| `backend/middleware/access_key.py` | The room key, its signed cookie and the published-host refusal |
| `scripts/settings_code.py` | Generates or rotates the code in `.env` |
| `tests/test_settings_code.py`, `tests/test_api.py`, `tests/test_integration_settings.py`, `tests/test_access_gate.py`, `tests/test_duo_signin.py` | The checks |
