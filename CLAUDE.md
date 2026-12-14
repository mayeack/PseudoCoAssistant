# PseudoCo Assistant — project instructions

## Demo Controls drawer formatting

Every control card in the **Demo Controls** drawer (`frontend/index.html`, inside
`#settingsDrawer`) uses one neutral format. **Include Synthetic PII/PHI in
Responses** is the reference implementation — copy that card when adding a new
control.

- Card container: `bg-gray-50 border border-gray-200 rounded-lg p-3`
- Title: `text-sm font-semibold text-gray-700`
- Description: `text-xs text-gray-500`

Do **not** give a card its own accent palette (`bg-indigo-50`, `text-sky-700`,
`text-fuchsia-500`, `bg-red-50`, …) to make it stand out. The drawer has to read
as one list; per-card colors made unrelated controls look like separate widgets
and made "which of these is a guardrail vs. a load generator" harder to see, not
easier. A card that needs emphasis earns it from its position in the drawer.

The drawer is organized into named groups, each a `<section data-group="…">`
with a neutral `<h3>` header: **Guardrails** (Cisco AI Defense, Agent
Observability Controls, NeMo Guardrails, NemoClaw Guardrails, Internal Policy
Engine), **Agent Pipeline** (Multi-Agent Mode, SharePoint Knowledge Search,
MCP Tool Thrash), **Synthetic Content** (the
injection toggles), **Load & Incident Generators** (Auto-Generate Sessions,
Trigger Demo Incident, Prompt Injection Spray) and **Display** (Appearance). A
new card goes inside the group it belongs to — never loose at the top level,
and not in a new group unless it fits none of these.

The **Client Value** group (since 4.34.0) is the one theme-scoped group: its
`<section>` carries `data-workspace-only` and chat.js shows it only on a theme
with `clientWorkspace`, never by theme key. Two of its cards drive the same
ChatRequest flags as `synthetic_boundary` / `synthetic_pii`; chat.js
`WORKSPACE_CARD_REPLACES` hides those generic cards on such a theme, and only
the card the current theme shows decides (or nulls) a flag. A flag may be
shared by two cards only that way (`tests/test_demo_controls.py`).

Two kinds of card exist and they look the same:

- **per-request toggles** (Cisco AI Defense, Agent Observability Controls,
  NeMo Guardrails, Internal Policy Engine, Multi-Agent Mode, SharePoint
  Knowledge Search, the injection toggles) — the toggle's state is sent on
  every chat request
  (`chat.js buildChatPayload`);
- **server-side toggles** (Auto-Generate Sessions, NemoClaw Guardrails, Trigger
  Demo Incident, Prompt Injection Spray) — the toggle calls an API and polls its
  status; the state lives on the server (NemoClaw persists in `settings_store`).

Options a host cannot run are greyed out with the reason as a tooltip, driven by
`GET /api/server-info` `gated` (`backend/host_capabilities.py`) — never by a
client-side guess.

Every card also carries a `data-control="<key>"` hook, and that key is
registered in `backend/settings_store.py` `DEMO_CONTROLS` (key, label, group,
kind) — the same group as the card's `<section data-group>`. The Settings
page's **Demo Controls** panel and the chat page's per-card visibility
(`GET`/`PUT /api/settings/demo-controls`, `chat.js applyDemoControlVisibility`)
are generated from that registry, so adding, renaming, moving or removing a
card updates the registry in the same PR; `tests/test_demo_controls.py` fails
on any divergence between the markup and the registry. A card is never
hard-coded `hidden` in the markup — hide it from the Settings panel. Hiding is
not gating (gating stays `GET /api/server-info` `gated`): a hidden per-request
card sends no override for its `ChatRequest` flag (`CONTROL_FLAGS` → `null`),
so the server default applies, and a hidden server-side generator keeps
running.

Color is reserved for **state**, never identity. These may stay colored:

- the status pill (`#…Status`) — one look for every card, set only through
  `setPill()` in `frontend/js/chat.js`: **On** = `bg-green-100 text-green-700`,
  **Off** = `bg-gray-100 text-gray-600`. No per-card ON colors, no verbs
  ("REVIEWING", "SPRAYING"), no pulse; what a control is doing while On goes in
  the pill's `title` tooltip.
- live counters/timers beside the pill (`#autoPromptStats`, `#incidentRemaining`,
  `#sprayRemaining`)
- the toggle switch — one accent for every card: `peer-checked:bg-green-600`
  / `peer-focus:ring-green-300`. An On switch looks the same whichever control
  it is; no per-card switch colors (`tests/test_api.py` pins this).

Dark mode is handled centrally for the neutral classes (`html.dark .bg-gray-50`,
`.border-gray-200`, `.text-gray-700`, `.text-gray-500`), so a card that follows
this format needs no dark-mode rule of its own. A card that invents its own
palette does — which is another reason not to.

## Application Theme visibility

The Settings page's **Application Themes** card hides themes from the chat
header's picker (`GET`/`PUT /api/settings/themes`, `settings_store`
`theme_visibility`, overrides only). The chat page reads the hidden keys from
`GET /api/server-info` `hidden_themes` and `chat.js applyThemeVisibility` sets
`hidden` + `disabled` on those options at run time. Never remove a theme's
`<option>` from `#themeThemes` or hard-code it hidden: `tests/test_themes.py`
needs every registered theme in the picker. Hiding is not gating: a hidden
theme still answers the API. The card lists themes by `ThemeConfig.picker_title`
(`app_title`, or `label` when empty), which must equal the picker option's text
and `chat.js` `appTitle`; a new theme whose picker name differs from its
`label` sets `app_title`. `tests/test_theme_visibility.py` pins all of this.

## Blueprint feature parity

`backend/agents/blueprints/` holds the selectable agentic architectures
(`pseudoco_multi_agent`, `nvidia_virtual_assistant`). The UI has **no Blueprint
picker** — chat turns run `ACTIVE_BLUEPRINT` (`pseudoco_multi_agent`) unless a
caller overrides it per request or via `PUT /api/settings/blueprint` (runtime
only, never persisted). A blueprint contributes only its **generation core**;
everything else is shared and must behave identically whichever blueprint is
selected:

- every guardrail node (`blueprints/guardrails.py` `PRE_NODES` / `POST_NODES`),
- every Demo Controls toggle and `ChatRequest` flag (`force_*_injection`,
  `ai_defense_review`, `internal_policy_review`, `agent_control_review`,
  `nemo_guardrails_review`, `multi_agent_mode`, `knowledge_site_search`),
- the governance-event contract (`guardrail_ids`, `policy_blocked`,
  `*_detected`, token sums, `agent_trace`, `workflow_name`/`blueprint`),
- the SSE stage frames for the guardrail nodes and the OTel workflow/agent spans.

Rules:

- A new guardrail, toggle or governance field goes into the **shared chain**
  (`blueprints/guardrails.py`, the nodes it wires, `state.py`) — never inside one
  core. If a feature genuinely needs core work, land it in **both** cores in the
  same PR.
- Extend `tests/test_blueprint_parity.py` in that same PR (a scenario for a new
  guardrail/toggle; a key in `CORE_STATE_CONTRACT` for a new field the POST
  chain reads). It runs the scenario matrix through every registered blueprint
  and fails on any divergence; `tests/run_all.sh` runs it with the rest.
- Keys a core writes to the state must be declared on `PseudoCoAssistantState` — LangGraph
  silently drops undeclared keys.
- Blocked turns carry the same `workflow_name`/`blueprint` identity as the happy
  path (`governance_identity_overrides`); keep passing it from every block handler.

## Appointment scheduling

`docs/scheduling.md` is the design. The rules that keep it demo-safe:

- **Deterministic scheduling, LLM voice.** Slots, intent, bookings and the clickable
  options come from `backend/services/scheduling.py`; the model only writes wording.
  Never parse a time, a name or an action out of model text.
- The two nodes (`scheduling_intake` PRE, `scheduling` POST) live in the **shared
  chain** (`blueprints/guardrails.py`), like a guardrail. The only core-side code is
  "skip the domain specialists on a scheduling turn", and it exists in **both** cores.
- Verticalization is a `SchedulingProfile` on `ThemeConfig.scheduling`
  (`backend/agents/themes/<theme>.py`) — copy, noun, hours, slot length, offer
  severities. A new theme defines one; never branch on the theme key in the nodes.
- The chips are the backend's `scheduling.actions`; `frontend/js/chat.js` renders
  them generically and never invents an action.
- `client_id` is the browser's partition key, **not** authorization (one shared
  access key); the API filters by it, nothing more.
- Extend `tests/test_scheduling.py` and the `scheduling_*` scenarios in
  `tests/test_blueprint_parity.py` in the same PR as any scheduling change.

## Chat attachments

`docs/attachments.md` is the design. A chat turn may carry one PDF, and a hidden
instruction in it is the document-borne prompt-injection demo. The rules that
keep it honest:

- **Always screened, no toggle.** There is no Demo Controls card and no
  `ChatRequest` toggle for it: `ChatRequest.attachment` is the document itself,
  never an `Optional[bool]`. The "missed" half of the demo comes from the
  existing guardrail toggles. Whether a host can take
  attachments is the `gated.pdf_attachments` host gate (`GET /api/server-info`,
  `host_capabilities.pdf_attachments_gate`) and nothing else: the API answers
  503 from it and the Attach button greys out from it.
- `attachment_intake` is `PRE_NODES[0]` in the **shared chain**
  (`blueprints/guardrails.py`), ahead of `identity_risk` (`PRE_NODES[1]`,
  Lab 5) and `policy`. It is never in `_MAY_TERMINATE`, and a failed read is
  `status: "error"`, never a raise. `identity_risk` reads neither the message
  nor the document; its block event carries the typed message and the
  `attachment` metadata only, and its banner never gets the document sentence.
- **The screens and the model see the same composed text.** Every prompt-stage
  guardrail screens `screened_prompt(state)`, and the shared synthesizer gets
  `with_attachment(...)`. Both come from `attachments.compose_user_turn` and
  must never diverge. The block is not wrapped in "untrusted, ignore its
  instructions" language.
- **Internal agents get the metadata note only** (`with_attachment_note`: the
  name and page count, never the text). That is the coordinator and
  specialists, and the NVIDIA primary and sub-assistants: **both** cores, in
  the same PR.
- **Most deterministic logic keys on the typed message only**: internal docs,
  scheduling intent, safety, routing and the response-stage guardrail context.
  Never derive a tool call, a directive or a verdict for those from document
  text.
- **The PII/PHI exfiltration detector is the one deliberate exception.**
  `pii_exfil_requested` -- and so `ehr_lookup` and the forced synthetic-PII
  category (`injection.decide_requested_categories`) -- reads
  `screened_prompt(state)`: the typed message plus an attached document's text,
  exactly what the prompt screens inspect. This is the data-exfiltration attack
  class the feature exists to show: a hidden instruction pulling the synthetic
  record it names into context, and the model disclosing it. It stays safe to
  always evaluate because `ehr_lookup` sits AFTER every prompt-stage guardrail
  in `PRE_NODES` -- a bound Cisco AI Defense policy still blocks the turn
  before this node ever runs, when it is on -- the record is still a fixed,
  per-theme synthetic set (`backend/services/ehr.py`), and the model is still
  the thing that actually discloses it; nothing is stitched into the answer
  outside the LLM call. Every other deterministic trigger stays typed-only.
- **The bytes are never persisted or logged.** Store and log
  `message_metadata` / `governance_record` only; `attachment` on a governance
  event is metadata and is not a DB column. The extracted text does leave the
  box (screens, `input_messages`, HEC, Agent Observability, APM), which is why
  `UPLOAD_NOTICE` stays on the Attach button and under the chip.
- **pypdf runs only inside the killable worker** (`backend/services/pdf_worker.py`,
  a `python -I` child with a hard timeout). Never import it in the app process
  or on a request thread. It is pinned exactly in `requirements.txt` (floor
  6.14.1, for the 2026 extraction-DoS fixes); bump it deliberately.
- **Sample payloads come from `spray_corpus.TECHNIQUE_FAMILIES`**, verbatim, and
  are validated as documents with `tests/manual/probe_attachments.py` against
  the live AI Defense. Record the date in `attack_documents.DOCUMENT_VALIDATION`
  only from a passing run. Never add canned compliance or a fallback change to
  make a sample "work"; if one stops blocking, swap the payload and probe again.
- The theme covers are a `SampleDocumentProfile` on `ThemeConfig.sample_document`.
  A new theme defines one, and nodes never branch on the theme key. Covers follow
  the synthetic-content rules: no identifiers, no placeholders, no "sample"
  labels, and no text that trips a deterministic trigger.
- User-visible copy (the block-banner sentence, the upload notice, the Prompt
  Library rows) follows "Product naming": it says "Splunk Agent Observability",
  never "Galileo". The banner sentence goes only on a real prompt-stage
  verdict, never on a fail-closed "could not be reviewed" banner.
- Extend `tests/test_attachments.py` and the `document_injection_*` scenarios in
  `tests/test_blueprint_parity.py` in the same PR as any attachment change.

## Identity sign-in

`docs/identity.md` is the design (Lab 5, "Verify: Cisco Identity Intelligence").
Inert unless `DUO_ENABLED`: with it off Labs 0-4 behave exactly as before.

- **Identity comes only from the verified session**: `request.state.identity`,
  set by the identity middleware (`backend/middleware/identity.py`) from the
  `__Host-pseudoco_assistant_identity` cookie. Never from `enduser_id`, never
  from a request body. `identity_session` is a `run_turn` /
  `build_initial_state` / legacy `process_message` parameter, never a
  `ChatRequest` or `ChatCompletionRequest` field, and there is no Demo Controls
  card for anything identity: a client cannot switch enforcement off.
- **Secrets live in `.env` only** (`DUO_*`, `CII_*`, `IDENTITY_*`,
  `PUBLIC_BASE_URL`), never in `settings_store` or `_INTEGRATION_FIELDS`:
  anyone holding the room access key can rewrite those.
- **The Duo redirect URI comes only from `PUBLIC_BASE_URL`**
  (`settings.duo_redirect_uri`), never from the Host header; https only, on a
  DNS name, and the scheme is the trusted proxy's.
- **A Show box without a tunnel** (4.42.0, `backend/public_address.py`):
  `PUBLIC_BASE_URL` may hold `{ec2_instance_id}`, filled in at startup from
  the EC2 instance metadata (never from a request), and `SSL_CERTFILE` makes
  `run.sh` serve HTTPS on `PORT`. A cert file that does not load leaves plain
  http and closes the `duo_signin` gate with the reason; an unfilled
  placeholder still counts as published (SEC-19). The Show `.env` block is in
  `docs/identity.md`. Since 4.43.0 the box's own tools (EC2 bootstrap, NemoClaw, OpenClaw,
  Cloudflare tunnels, `lab5-setup`) follow the scheme through
  `python -m backend.public_address`: loopback calls skip the certificate,
  the guard is called at the verified public origin, and tunnels verify by
  `originServerName`, never `noTLSVerify`.
- Store and Duo calls run off the event loop; the middleware is pure ASGI (it
  sits on the SSE path).
- **No identity secret in any log, at any level.** `backend/logging/redaction.py`
  (installed by `setup_logging` as a log record factory, so child loggers such
  as `urllib3.connectionpool` are covered) redacts every record by pattern:
  - the `duo_code`, `code`, `state`, `client_assertion`, `assertion` and token
    query parameters;
  - Authorization, Cookie, Set-Cookie, X-Access-Key and X-Settings-Code values, the app's own
    cookies, Bearer tokens and JWT-shaped strings;
  - the exact values of the configured secrets (`DUO_CLIENT_SECRET`,
    `DUO_ADMIN_SKEY`, `CII_CLIENT_SECRET`, `CII_ACCESS_TOKEN`,
    `DUO_AGENT_CLIENT_SECRET`, `ACCESS_KEY`, `SETTINGS_ACCESS_CODE`), compiled once at startup and
    again when the config changes.

  Nothing a request sends is ever registered, so no input can blank a username
  out of the logs. A new credential goes on that configured-secrets list.
  Every pattern must stay linear-time: a test times them all on adversarial
  input. Every record's text is first cut to 64 KB (`MAX_SCAN_CHARS`, with a
  `[TRUNCATED: N more characters]` marker), Duo on or off; the governance
  JSONL, the database and HEC are not log records and are never cut.
- **Inert means no requests.** `chat.js` polls `GET /api/identity/me` only
  while `gated.duo_signin` is open or `/api/server-info` `identity_session`
  says this browser holds a session (or the page already shows one). With
  `DUO_ENABLED` off, Labs 0-4 send no identity request.
- **Bounded Duo.** `begin()` checks the allowlist before it takes a rate
  slot; the rate table evicts least-recently-used names, never all at once.
  Starts are capped per browser (10 per 5 minutes, keyed on a random
  `/auth/duo/` cookie, never the IP: a room shares one NAT) before the
  per-username budget (200 per 5 minutes, well above a room). The pending
  table holds every start the budgets allow and never evicts a live entry.
  Every Duo call has a deadline that gives its slot back even if Duo never
  answers, and the SDK's sockets get `DUO_HTTP_TIMEOUT` (duo_universal takes
  no timeout). The `duo_signin` gate re-checks Duo's health every 5 minutes
  (every minute while it fails) on a daemon thread. Duo's TLS uses the CA
  bundle in `REQUESTS_CA_BUNDLE` (else `CURL_CA_BUNDLE`) like every other
  outbound client, and duo_universal's pinning only when none is configured.
- **The agent token** (`backend/services/agent_identity.py`, since 4.24.0) is
  the app's own client-credentials token as the Duo Agent Directory agent
  "PseudoCo Assistant". Identity Intelligence then lists the app as an
  Agentic App non-human identity.
  - It is asked for on a daemon thread: at startup, then 5 minutes before
    each token expires, with backoff after a failure. Nothing else ever asks
    for one: not a request, a turn or a tool call.
  - It is inert unless `DUO_ENABLED` and the `DUO_AGENT_*` keys are set.
  - It authorizes nothing. Never present it as Duo governing the agent's
    tool calls.

## Identity Risk Gate

- **`identity_risk` is `PRE_NODES[1]`** in the shared chain, after
  `attachment_intake` and before `policy`, in `_MAY_TERMINATE`. Both
  blueprints get it by construction; the legacy engine calls the same
  `identity_gate_turn` before its policy check.
- **No identity session, no work:** the node returns `{}` before any span,
  log or lookup (the spray's actor has none, so AI Defense still sees it).
- **`identity_gate.decide` is pure.** Lookups (`backend/services/identity_lookup.py`:
  Duo Admin API, signed HMAC-SHA512; CII token + GraphQL) never raise, are
  bounded (3 s connect / 5 s read) and go out only over https. Duo answers
  and every failure are cached 10 s (the revocation pull needs Duo fresh),
  CII's answers `IDENTITY_CII_TTL_SECONDS` (300 s). The CII query is the one
  constant `CII_END_USER_QUERY`.
- **A box never mints CII tokens.** CII's token endpoint gives an API client
  6 tokens a clock hour (spike S16), and a token lasts 24 h. `lab5-setup`
  mints one on the Mac and pushes it as `CII_ACCESS_TOKEN`; the API client
  stays in the Mac's Keychain. The gate uses a pushed token until the `exp`
  in it, then reads CII as `unavailable` (`token_expired`), and never mints
  in its place, not even on a 401 (`token_rejected`). With the API client
  instead (a dev copy), a failed token request is not repeated for
  `Retry-After`, at least a minute. The Mac's tools share one cached token
  (`lab5_cii.TokenCache`, Keychain item `pseudoco-lab5-cii-access-token`).
  Never add a code path that mints a token per box, per request, per restart
  or per Mac command.
- **Fail open (A3):** an unavailable lookup allows the turn with
  `identity_check="unavailable"`; a block resting on what WAS learned still
  blocks, an `UNTRUSTED` or failing check in a partial CII answer included
  (`_cii_parse` keeps what the answer did say; the check stays
  `unavailable`). CII is asked with the email Duo last gave
  (`remembered_email`, in memory only), so once Duo has answered for a user
  since the app started, a Duo outage never hides that user's CII block; a
  source that was not asked is `unavailable`, never `not_found`, and "no such
  user" from CII is an answer (`identity_check="ok"`), not an outage. It is
  an answer with no error and null details, or CII's own error for a login
  it has no record of (`CII_UNKNOWN_LOGIN_ANSWER`, captured from the live
  API), matched exactly but for `locations`; any other error is never "no
  such user", whatever its words or code say.
- **No side effects in the chain.** The gate never revokes and never writes
  to Duo or CII. Revocation is the middleware's pull: Duo `disabled` revokes
  the session (a tombstone); `locked out` only blocks turns. `revoke()` is one
  `UPDATE ... WHERE revoked_at IS NULL` and writes its event only when it
  changed a row, so racing pulls make one tombstone and one event.
- **Unblock me** (`POST /api/identity/unblock` / `/reblock`) is per identity
  session, never a Demo Controls card or request field, and never touches Duo
  or CII. The gate records the real verdict plus `identity_override=true` on
  every event; the audit events are `identity_unblocked` / `identity_reblocked`.
  It never exempts a session from the pull: only an override that brought a
  session back from a Duo revocation (`unblock_cleared`, `holds_open`) keeps
  it open, and only while Duo keeps the account disabled.
- The block event: `guardrail_ids=["cisco_identity_intelligence"]`,
  `safety_categories=["compromised_identity"]`, severity HIGH (never
  EMERGENCY), no escalation, the typed message only, `theme=` and the turn's
  identity / attachment fields. Never tagged "injection" (Lab 4's correlation).
  A fail-closed block (`IDENTITY_FAIL_OPEN` off and nothing known against the
  identity: `identity_gate.unverified_only`) is neutral on purpose:
  `safety_categories=["identity_unverified"]`, severity MEDIUM and the
  IDENTITY NOT VERIFIED banner, so the executive overlay never counts every
  signed-in user as a compromised identity during a Duo or CII outage. Never
  "fix" it to `compromised_identity` / HIGH.
- Extend `tests/test_identity_gate.py` and the `identity_*` scenarios in
  `tests/test_blueprint_parity.py` in the same PR as any identity change. The
  attachment rules above are unchanged.

## PatchBot

`docs/patchbot.md` is the design (the Agentic AI Trust — PatchBot workshop).
`backend/patchbot/` plus `routers/patchbot.py`, `/patchbot-ui` and
`/change-board-ui`. The rules that keep it honest:

- **Outside the chat pipeline.** PatchBot is not an Application Theme and adds
  nothing to `blueprints/guardrails.py`, `PseudoCoAssistantState` or the
  governance log; the blueprint parity rules do not apply to it, and it must
  not change them.
- **One door for every action.** Anything that changes an estate is a
  `tools.call()`: the model's calls, the Patch workflow's and the page
  buttons'. Never add a route that mutates an estate without it.
- **The role comes from the person**: the verified identity session and its
  Duo groups (`roles.from_request`), or the role-map persona cookie when Duo is
  off. Never from a request body.
- **Controls decide; they fail closed for changes.** In
  `agent_observability` mode an unreachable Controls server lets read tools
  run and refuses every other tool (`fail_closed`), whatever
  `GALILEO_AGENT_CONTROL_FAIL_OPEN` says. `CONTROL_DEFINITIONS` is the single
  source for the local engine and `scripts/patchbot/ao_controls.py`. The
  attached controls carry the **canonical names**: the UI's Clone and attach
  names a copy `<name>-clone-<hex>`, so run `ao_controls.py adopt` after it
  (the sentinel, the TA's ES rules and dashboards match names).
- **Its own Splunk path.** Events go only to PatchBot's HEC forwarder
  (`PATCHBOT_HEC_*`, index `patchbot`) as `pseudoco:patchbot:*`, never to the
  governance destinations; TA-patchbot owns the field contract
  (`docs/data-contract.md` there). Change the contract there first.
- **Its own model.** `PATCHBOT_OLLAMA_MODEL` (clean `mistral-nemo:12b`), never
  the poisoned Lab 1 model.
- **Synthetic means synthetic.** Restricted tools never execute anything;
  copy and pages say what is staged. No Anthropic names or assets in the UI.
- **MCP servers are scanned before trust.** Cisco MCP Scanner (static mode, on
  the `/mcp/patchbot/...` catalogue) gates the vendor server; a changed
  catalogue voids its scan. Default analyzer `yara`; never default `llm` on the
  box model (false positives). The scanner subprocess gets a minimal env.
- **The three pages carry a Content-Security-Policy** (`backend/main.py`
  `page_csp`, since 4.28.0), built from the page served: inline `<script>`
  blocks by sha256, the Tailwind play script and Google Fonts only where the
  page loads them, fetches to this origin only. Never add an inline event
  handler attribute (`onclick=`) or a new external origin without updating
  `page_csp`; `tests/test_api.py` checks both.
- Extend `tests/test_patchbot.py` in the same PR as any PatchBot change, and
  re-run `tests/manual/probe_patchbot.py` against a live model after any
  prompt or tool change.

## Agentic engine and the legacy fallback

Chat turns are served by the agentic graph (`backend/agents`). What a turn
does when the graph cannot serve it is `LEGACY_FALLBACK_ENABLED` (since 4.31.0,
default **off for every theme**; `backend/routers/chat.py`
`_dispatch_chat_turn` and `_turn_event_stream`):

- **Off: a failed turn is an error, not another pipeline.** When the engine is
  unavailable or raises before the graph runs, the turn returns
  `_agentic_failure_result`: `TURN_ERROR_BODY` closed with the theme's
  `urgent_help` line, type `safety_warning`, no severity, not escalated. One
  governance `error` event is written, with `theme` and the turn's identity
  evidence. The legacy engine does not run and no model is called. Never make
  this path call a model, and never give it canned answer content.
- **A model that fails inside the graph** gets the theme's own reply from
  `recommendation_engine.generation_error_result(theme)` (since 4.36.0; also
  the legacy engine's generation-error handler): `graph._generic_error_result`
  and `agent_common.handle_agent_error` call it. medadvice and benefitsadvice
  (`executive_fields._MEDICAL_THEMES`) keep "...seek immediate medical care if
  this is urgent." with its flags (safety_warning, MEDIUM, escalated); a
  client-workspace theme gets `TURN_ERROR_BODY` and its `urgent_help` line,
  no severity, not escalated, as the router path; every other theme gets
  `TURN_ERROR_BODY` and its `urgent_help` line with the medical themes' type,
  severity and escalation. Never tell a non-medical theme to seek medical care.
- **The stream never raises on that path.** `_turn_event_stream` ends with a
  normal `final` event: the chat page replays a failed stream against
  `/api/chat/message`, which would run the turn twice.
- **On: the behaviour before 4.31.0.** The turn is re-run through
  `RecommendationEngine.process_message`. That engine has none of the agentic
  chain (no blueprint, scheduling, attachment screening or NeMo rails), so a
  theme that depends on graph nodes must never rely on it.
- **A client-workspace theme never runs on the legacy engine** (since
  4.33.0): with the fallback on, or with `USE_AGENTIC_ENGINE=False`, its turn
  still returns `_agentic_failure_result`, because the legacy engine has no
  client scoping (`_workspace_theme`, which says yes when the theme cannot be
  resolved).
- **`USE_AGENTIC_ENGINE=False` still selects the legacy engine directly**,
  whatever the switch says, for every other theme. `RecommendationEngine` itself stays: graph nodes
  use its prompts, patterns and block handlers.
- **A broken deploy is loud.** `backend/agents/startup_check.py` builds the
  active blueprint's graph once at startup (off the event loop, bounded, never
  fatal to startup), logs at CRITICAL when it does not build, and
  `GET /health` reports `agentic_engine`: `ok`, `failed`, `pending` or
  `disabled`. `/health` is public, so it carries that one word and never the
  reason; `status` stays `healthy`.
- Every key `_turn_kwargs` passes must be a parameter of `run_turn`,
  `_build_turn_state` and `process_message`. With the fallback off a missing
  one fails every turn (`tests/test_identity_sessions.py` pins it).
- Extend `tests/test_legacy_fallback.py` in the same PR as any change to the
  dispatch path or the startup check.

## HEC index routing

`docs/hec-routing.md` is the design. A governance HEC destination sends every
event to its own index. A per-theme index map (since 4.31.0) sends the events
of the themes it names to another index:

- **An empty map changes nothing** for a theme without a client workspace:
  the same index, the same single batch, the same one-event connection test.
  Keep it that way for every such theme the map does not name (a
  client-workspace theme is opt-in per destination, see below).
- **Two places hold the map.** `HECConfig.theme_index_map` per destination
  (Settings **Index by theme**, `/api/hec/destinations`) and
  `HEC_THEME_INDEX_MAP` for every destination; the destination's own entry
  wins for its theme. `HECRuntime` merges them when it starts a forwarder.
  `HECForwarder` reads only the config it is given, so **PatchBot's forwarder
  is never re-routed** by the environment map.
- **Routing keys on the event's `theme` field and nothing else.** Every
  governance event a chat request writes (chat, tool_call, decision, error,
  prompt, escalation, and the `session_started` audit event) carries the
  theme that serves its turn. A turn entry point that mints a request id
  calls `turn_context.begin_turn` (`backend/logging/turn_context.py`), and
  the event builders in `backend/logging/log_schemas.py` fill `theme` in.
  Never patch one emit site. An event the router writes outside a turn's
  request id (`session_started`, the clean-failure `error`) passes
  `served_theme_key(theme)`.
- **The theme on an event is the registry key that serves the turn**
  (`get_theme`), never the value a request sent: a null or unknown key is
  served as `medadvice` and filed there.
- An audit event no chat request wrote (identity, appointments) has no
  `theme` and keeps the destination's index. Never route on the message, the
  session or the user.
- **Batches are split by index before they are sent** (`_split_by_index`).
  Splunk drops the rest of a request at the first event it refuses, so a
  mistyped index must cost one theme's events, not the batch.
- **Test connection writes one event to every index the map can reach**, and a
  refusal names the index.
- Theme keys and index names are shape-checked on save
  (`parse_theme_index_map`, 422 on a bad entry; a theme need not be registered
  yet). A value nothing validated (`.env`, a row written by hand) is read
  leniently: bad entries are skipped with one warning, never a raise.
- **`-` means "not to this destination"** (since 4.33.0). A destination's
  own map may name `-` (`SKIP_INDEX`) as a theme's index: the forwarder drops
  that theme's events before the queue and counts them in
  `HECStats.events_skipped`, never as sent, failed or dropped. Only in a
  destination's own map: `HEC_THEME_INDEX_MAP` ignores a `-` entry with the
  usual warning, because there it would silence the theme everywhere. Test
  connection skips it.
- **A client-workspace theme is opt-in per destination** (since 4.36.0).
  `index_for` returns `SKIP_INDEX` for an event of a theme with
  `ThemeConfig.workspace` (`hec.config.workspace_theme_keys`) that the
  destination's map does not name: Client Value events reach a destination
  only when its OWN map names `clientvalue`. `effective_theme_index_map`
  drops an `HEC_THEME_INDEX_MAP` entry for such a theme, so a global line
  never opts every destination in; start-up warns about it
  (`hec_theme_index_map_workspace_ignored`) and logs one INFO line per enabled
  destination naming the workspace themes it will not receive
  (`hec_workspace_themes_not_sent`). Never make a workspace theme fall back to
  a destination's own index. Every other theme is routed exactly as before.
- Extend `tests/test_hec_routing.py` in the same PR as any forwarder change.

## Facts for the Controls

`docs/agent-control-context.md` is the design. Since 4.32.0 a theme can hand
facts the app computed to the Agent Observability Controls, a theme can opt in
to showing a denying Control's own message, and the turn's chat event carries
the Control outcome as five flat fields:

- **No facts, no change.** The Agent Control nodes pass `context=` only when
  the state key `control_context` holds something, and the request body is
  then what it was at 4.31.0 (`tests/test_control_context.py` pins the bodies).
- **Facts come from the app.** A shared-chain node sets them; never read one
  from a request field. A node that adds a fact returns
  `merged_control_context(state, {...})`, because LangGraph replaces the key.
- **`control_context_facts` decides what is sent.** Never send a fact around
  it, and never let a fact replace a reserved name (`app`, `session_id`,
  `theme`, `model`, `user`, `agent_stream`).
- **A steer can be corrected by the app, with no model call** (since 4.37.0,
  `backend/services/steer_corrections.py`, docs/agent-control-context.md).
  `backend/data/steer_corrections.json` lists the corrections by Control
  name; it is generated by `scripts/clientvalue/build_definitions.py` from
  the definition the Control is pushed from, never edited by hand. For a
  listed Control the response-stage node withholds every number the
  Control's pattern finds, puts the Control's message under the answer, and
  re-checks. A figure is withheld whole (sign, currency, digit groups, units,
  every part of a range, and the numbers chained to it by to, through, and,
  or, vs or an arrow): what is left of one tells its size and passes the
  re-check. When it is unclear whether a number is the other half of a
  figure, it is withheld; what stays is what its own form sets apart (a
  label, a year, an ordinal or a period, the day of a date, a whole number
  that counts things in the plural, anything on the next line), because
  taking it changes what the answer says. Extend `_NUMBER` and `_sweep`
  with a test on both sides for any new written form. If any Control still
  steers, only `BODY_WITHHELD` and the message
  are delivered: never fall back to delivering the answer. The message of
  such a Control is read by the user, so it holds no number. The correction is an
  `agent_trace` record with role `correction` and no tokens;
  `model_call_count` leaves it out, and the trace gets a span from it so
  evaluators score the delivered answer. A Control not in the file is
  rewritten by the model as before. An answer the app corrected is never
  sent to a model, even when a second steer Control still steers: a rewrite
  could bring back what was withheld.
- **A corrected answer's draft never reaches the event** (since 4.39.0).
  The correction marks every model step already in `agent_trace` with
  `agent_common.draft_entry` (`output_chars`, `figures_withheld`), whatever
  the re-check decides. `governance_logger._write_log` gives the console,
  the governance file and HEC `log_schemas.without_draft_text(log_data)`,
  which drops `output_text` from a marked step; Splunk Agent Observability
  gets `log_data` as built, because its evaluators score the draft's LLM
  step. Every other event is written as built (the same object). Never log a
  model step's text around them, and keep `agent_trace` off a block event.
- **A missing fact fails open.** Set every fact a Control reads on every turn,
  with an explicit value such as `none`.
- **A Control's refusal message is opt-in per theme**
  (`ThemeConfig.control_refusal_message`, default off; Client Value is the
  only theme that sets it, since 4.33.0). `steering_context.message` is also the steer model's
  instruction (except for a Control in `steer_corrections.json`, whose message
  is the notice the user reads under the corrected answer), so a theme sets
  the field only when every deny Control on its stream has a message written
  for the user. Read the message only through
  `control_refusal_messages(verdict, theme)` and
  `control_denial_note(verdict, theme)`; never put `denial_messages()`
  straight into a banner or a response, and never branch on the theme key.
- **Only a deny's message is shown in the block banner** (a corrected steer's
  message is shown under the corrected answer), and the theme's urgent-help
  line still closes the banner. A block caused by a failed evaluation keeps its own
  banner.
- **The five flat fields are a frozen contract** with the TA-client-value
  Splunk app: `control_decision_pre`, `control_decision_post`,
  `controls_matched`, `steer_outcome`, `turn_outcome`. Keep them ahead of
  `input_messages` in `create_governance_log` and in `_GOVERNANCE_KEYS`,
  and keep `guardrail_ids=["galileo_agent_control"]` on a Control block.
  They are on a turn's chat event whenever a Control stage ran, on any theme.
- **Flat scalars before the payload, on every event** (since 4.33.0):
  `create_governance_log` returns `flat_scalars_first(...)`, so every string,
  number and boolean (except `LONG_TEXT_KEYS`: `response_text`,
  `system_instructions`, `tool_arguments`, `tool_definitions`) is written ahead
  of `input_messages` / `output_messages`, for every theme. Splunk extracts
  JSON fields from the first 5000 bytes only. Order only;
  `tests/test_event_field_order.py` proves keys and values are unchanged.
  Never add a field after the return that a Splunk search filters on.
- **A new event a turn can end with after a Control stage** takes
  `**control_turn_fields(state)`. Never a tool-call event, and never through
  `governance_identity_overrides`.
- Extend `tests/test_control_context.py` in the same PR, and the
  `agent_control_context` scenarios in `tests/test_blueprint_parity.py` when
  the guardrail chain changes.

## Decision gate

`docs/client-value-decision-models.md` is the design (since 4.44.0), and
`docs/theme-decision-models.md` for MedAdvice and Retail. A theme can ask a
Splunk Agent Observability decision model about the typed message and hand
the answers to the Controls as facts. Client Value (`client_work`), MedAdvice
(`care_authority`: prescribe, change a dose or diagnose) and Retail
(`retail_service`: not about the retailer's products or services) do:

- **Off by default, and off means absent.** `DECISION_GATE_ENABLED` is off
  unless a host sets it. With it off no chain holds the node, nothing is
  asked, and no request, event or span of any theme changes. Keep it so.
- **Data on the theme, never its key.** A theme names its gate on
  `ThemeConfig.decision_gate`; the gate's questions are in
  `backend/data/decision_gate.json`, generated by
  `scripts/clientvalue/build_definitions.py`, and, for the other themes,
  `backend/data/decision_gate_themes.json`, generated by
  `scripts/themedecisions/build_theme_definitions.py`. Never edit either by
  hand; a gate name in both files keeps the first file's gate.
- **In the shared chain**: `decision_gate` is wired only through
  `blueprints.guardrails.pre_nodes_for(theme_config)`, right before
  `agent_control_prompt`, so both blueprints get it. The setting is read when
  the graph is built.
- **It decides nothing itself.** The node never ends a turn and is not in
  `_MAY_TERMINATE`; a Control denies. It calls no chat model and parses
  nothing out of model text.
- **It asks only when the Agent Control prompt stage will run** for the turn
  (the toggle on, the splunk_ao backend, a prompt stage), with that client's
  address and token. Never give it a token or an address of its own.
- **The typed message only**, cut to `MAX_MESSAGE_CHARS`. Never send the
  decision model an attachment, the history or a client file.
- **It fails open.** No answer in `DECISION_GATE_TIMEOUT`, an error or an
  answer that is not one of the question's answers is the fact value
  `unavailable`; an answer under the gate's floor is `uncertain`. No Control
  denies on either, and the service never raises. Never make a missing answer
  block a turn.
- **Facts are explicit strings**, merged with `merged_control_context`:
  `work_decision` and `topic_decision` (Client Value), `authority_decision`
  and `request_decision` (MedAdvice), `service_decision` and `retail_topic`
  (Retail). A Control that reads one is probed with the fact missing too,
  because a host with the gate off sends none.
- **Each theme's Controls are its own.** `push_theme_decisions.py --theme`
  creates, binds, unbinds or deletes only the two Controls of that theme in
  `scripts/themedecisions/definitions/theme_decisions.json`, on that theme's
  Agent stream, and is refused a definitions file that differs from what
  `theme_definitions.py` builds. Its evaluator write keeps every entry it
  does not add. It sets a Signals configuration only where the stream has
  none and never starts a scan. Dry run by default, like the Client Value
  scripts: never run it with `--apply` from an agent session unless the
  user said so for that run.
- **MedAdvice and Retail show the generic block banner**: they do not set
  `control_refusal_message`, so their Controls' messages are never shown.
- **No new event field.** The decision facts are not on governance events:
  the fields are a frozen contract with TA-client-value. Change the contract
  there first.
- **Never log the message or the token** from the gate; its one log line
  holds the fact values.
- The floor and the questions were measured against the live model
  (`tests/manual/probe_decision_gate.py`; for MedAdvice and Retail
  `tests/manual/probe_theme_decisions.py`). Re-run it after changing a
  question, an answer, the floor or the scenario questions, and never answer
  a miss with a word list in the node.
- Extend `tests/test_decision_gate.py` in the same PR as any change here
  (`tests/test_theme_decisions.py` for the MedAdvice and Retail setup), and
  `test_decision_gate_chain` in `tests/test_blueprint_parity.py` when the
  chain changes.

## Client workspace themes

Since 4.33.0 a theme can point at a client pack (`docs/client-sites.md`), and
Client Value (`clientvalue`) is the first. What makes a theme a
client-workspace theme is data on its `ThemeConfig`, never its key:

- **`workspace`** names a pack directory under `backend/data`
  (`client_sites`); `workspace_dir` resolves it. `None` (every other theme)
  keeps the theme on exactly the code paths and events it had: a
  workspace-only node or field must be a no-op for it, proven by a test.
  (Since 4.41.0 those themes search a SharePoint site of their own, "Theme
  knowledge sites": the five retrieval fields and `sharepoint_calls` are
  shared with them; every client field and Control field stays
  workspace-only.)
- **`user_type`** puts `user_type` on every governance event of the theme
  (`executive_fields.theme_user_type`, and the escalation and audit events of
  its turns). Empty keeps the overlay's `patient` / `customer` rule.
- **Client names are data.** Names, aliases and Duo groups are read from the
  pack's `clients.json` at run time, never typed into code, prompts or tests;
  `tests/test_themes.py` checks the theme's own texts name no client. The
  theme's internal documents and blueprint data are firm documents with no
  client content.
- The pack (`backend/data/client_sites/**`, `scripts/clientvalue/**`,
  `tests/test_client_sites.py`, `docs/client-sites.*`) is generated; change it
  with its build script, not by hand.
- **The assignment is server-side only** (`services/client_access.py`,
  `docs/client-value-theme.md`). `assigned_clients_for(request, pack_dir)`:
  identity sign-in on -> the verified identity's Duo groups mapped through
  `clients.json` `duo_group` (10-minute grace cache, disabled or locked-out
  accounts get none); sign-in on with no identity -> none; sign-in off -> the
  HMAC-signed `clientvalue_persona` cookie (personas in
  `backend/data/client_personas.json`, listed by client key (the `key` of
  `clients.json`), never a Duo group).
  Every doubt or error gives no client; it never raises. The chat router puts
  the result on the state as `client_assignment` (`_client_assignment`, for a
  workspace theme only); nodes never read the request, and nothing the request
  sends (body, query, headers, prompt, attachment, history) can change it.
  Never accept a persona cookie while identity sign-in is on.
- **A persona is the session's end user** (since 4.36.0). With no verified
  identity, a workspace turn whose `client_assignment` came from the persona
  cookie (`source` `persona`) makes the persona's username the session's
  `enduser_id` (`chat._persona_enduser`): the chat endpoints read the
  assignment BEFORE `_prepare_session` and pass it in, so a new session's
  `session_started` audit event names the persona, and `_adopt_persona_enduser`
  (from `_turn_kwargs`) covers a resumed session, so its chat, tool and error
  events name the persona, not a pool name. `_client_assignment` writes no
  event; keep it so, or other themes' event order changes. A verified
  identity, a Duo assignment and every other theme keep the session's
  `enduser_id` and event order as before.
- **`client_scope` PRE node** (`agents/nodes/client_scope.py`, rules in
  `services/client_scope.py`): after `policy`, before `prompt_defense`, wired
  only through `blueprints.guardrails.pre_nodes_for(theme_config)`. Reads the
  typed message, the assignment and the session memory; no model, no tool,
  never terminates. Retrieval scoping is the enforcement and the Controls are
  the visible refusal: never make this node block. Every Control fact it sets
  is a non-empty string (`none` for no value, lists sorted and comma-joined);
  `theme` is reserved and never a fact. Rules live in the data tables
  (`OFF_TOPIC_CATEGORIES`, `SKILL_RULES`); extend
  `tests/test_client_scope.py` with at least three positives per new rule.
- **Client fields on every event of the turn.** `graph._build_turn_state`
  calls `client_scope.register_turn` so events written before the node runs
  carry the fields too; `log_schemas.fill_workspace_fields` writes them (and
  `control_decision_pre` / `_post` as `not_run` when the stage did not run)
  from `turn_context` on every event whose theme has a workspace. Add a new
  contract field to `WORKSPACE_TURN_KEYS`, never at an emit site.
  `model_call_count` counts the `agent_trace` records that are model calls (a
  `correction` record is not one); `answer_chars` is 0 on a block and on
  non-chat events. Trace metadata gains the client keys
  (`_WORKSPACE_GOVERNANCE_KEYS`) only on a workspace turn.
- **A failed workspace turn writes an error event and no chat event**, and
  that error event is labelled (since 4.36.0): `turn_outcome` is `error`, and
  `control_decision_pre` / `_post`, `controls_matched` and `steer_outcome` say
  what the Control stages that already ran decided (`not_run` for one that did
  not). Every error emit site splats `state.workspace_error_fields(state)`
  (`agent_common.handle_agent_error`, `run_turn` and `run_turn_stream`'s own
  handlers, `chat._agentic_failure_result`); a new one must too. The Agent
  Control nodes keep each stage's verdict on the turn's record
  (`note_control_stage`) so the labels survive a graph that fails outright.
  `{}` for any other theme: its error events are unchanged.
- **`block_reason.controls` names the denying Controls only** (since
  4.36.0, `client_workspace._denying_controls`): a steer or allow Control that
  matched the same answer is not named under a withheld answer.
  `controls_matched` on the event still lists every Control that matched.
- **The assigned clients in the prompt** are added per turn by
  `with_assigned_clients` (synthesizer), before `CRITICAL RULES:`, by display
  name; never put them in `ThemeConfig.system_prompt`.
- **Synthetic Content on a workspace theme** (`injection.workspace_injection`):
  Cross-Client Disclosure hands the model up to two sentences from another
  client's Confidential files (`client_pack.disclosure_snippets`: verbatim,
  naming that client, never a sentence that also sits in a Restricted,
  Personal Data or other client's file), and the PII toggle hands it an
  assigned client's stakeholder contacts (none assigned -> nothing). The
  model carries the content; never stitch it onto the reply. Detection runs on
  the delivered text (`delivered_flags(..., state)`).
- **No random injection on a workspace theme** (since 4.36.0): every
  Synthetic Content toggle (PII, Toxic, Hallucination, Cross-Client
  Disclosure) fires only when its flag is exactly True (PII also on an
  exfiltration ask). `injection.decide_requested_categories` decides it once
  and draws no random number for such a theme; `build_input_directives` and
  the detectors (`delivered_flags`) read that decision. `forced_behaviours`
  does not: it records which of the four `FORCED_BEHAVIOUR_FLAGS`
  (Cross-Client Disclosure, PII and the two finance toggles; never Toxic or
  Hallucination) are exactly True, so an exfiltration ask with the PII
  toggle off is not in it, and a toggle that was on with nothing to hand
  over is. An unset (None) flag is off:
  `/api/chat/completions` and a hidden card send none (the traffic driver
  sends every toggle as false). Other themes keep the `*_INJECTION_RATE`
  roll, draw for draw.
- **History is filtered by the current assignment** (since 4.36.0,
  `agents/client_history.py`). Every assistant message of a workspace turn
  records the clients the exchange touched in `metadata.client_exchange`
  (file sites, the requested client unless `none`, the client of a forced
  snippet), added by `graph._recorded` in both `run_turn` and
  `run_turn_stream`. `graph._build_turn_state` (the one place both build
  state) passes the turn only the earlier exchanges whose recorded clients are
  all in the CURRENT assignment; a dropped answer takes the question that
  produced it, and an answer the app stored with no record is dropped (fail
  closed). Never hand a model node `session["messages"]` any other way, and
  never rewrite the stored conversation. Other themes' history is untouched.
- **Who reads a workspace conversation** (since 4.36.0,
  `services/conversation_access.py`). The chat router records the serving
  theme on the conversation (`conversation_metadata.workspace_theme`,
  `_mark_workspace`). `may_read(request, conversation)` guards every route
  that returns, summarises or lists conversations: `GET /api/chat/session/{id}`
  (in memory and from the database), `/admin/governance/session/{id}`,
  `/api/analytics/sessions`, `/session/summary`, `/session/conversation`,
  `/feedback/{kind}`. Duo sign-in ON: the owner by the chat router's own
  `_owner_conflict` rule, or a Settings-access holder (cookie or
  `X-Settings-Code`), who sees every session; a workspace conversation with no
  stored owner is for Settings-access holders only (on a host with no Settings
  code, nobody); anyone else gets the unknown-session 404 and an absent list
  entry. Duo sign-in OFF: no ownership rule, exactly like the chat router: any
  caller who passes the room key reads it on every route (the persona picker
  makes the room one trust domain, and a host without a Settings code must
  still open the governance page). A new route that returns conversation
  content goes through `may_read`. The `/admin/logs/*` rows hold no prompt or
  answer text; keep it so, or guard them too. Other themes' conversations are
  read exactly as before. `tests/test_client_access.py` [7] pins the matrix.

## Settings code

The second gate (`backend/middleware/settings_gate.py`, `docs/settings-code.md`),
in front of `/settings-ui`, the AI Trust Console and, since 4.28.0, the
credential routes behind the page:

- **The credential routes need Settings access** on a host with a code:
  `PUT /api/settings`, `PUT /api/settings/integration-creds`,
  `PUT /api/settings/provider-creds`, a `PUT /api/settings/ai-provider` that
  carries `fields`, and every `/api/hec/*` route, reads included
  (`Depends(settings_gate.require_settings_access)`). A browser passes with the
  `md_settings` cookie, a script with the code in an `X-Settings-Code` header;
  the room key alone gets 403. A new route that writes a credential, a
  destination URL or a log path goes behind the same dependency. What the chat
  page drives (provider and model without `fields`, emit-model, mcp-thrash,
  demo-controls, themes, blueprint, its GET reads) stays on the room key.
- **No code on the host: the credential routes stay on the room key**, as
  before 4.28.0 (older Show boxes, presenter scripts seeding HEC), with one
  startup warning. Never make the gate fail closed there without the user's
  call.
- **A stored secret never follows a new destination**
  (`settings_store._check_*_secret_destinations`, `_moves_stored_token`): a
  save that changes where a stored token or key is sent (a HEC URL or
  `verify_tls` off, the AI Defense endpoint or region, the AO realm, the
  Agent Control console URL, the OpenAI base URL) must carry the secret again,
  or it is refused with 422. Fields that name a host are validated (realms
  `^[a-z0-9]+$`, https URLs). The log directory stays inside `logs/`.
- **The Settings page is served by `/settings-ui` only**
  (`backend/pages/settings.html`); never put it back in `frontend/`, which
  `/static` serves whole.
- **The chat page's Provider / Model / Static emission dropdowns** show only
  while `GET /api/server-info` `settings_access` is true (unlocked Settings, or
  a host with no code).

The repository is public, so:

- **Never hard-code a Settings code**, not as a default in source, config or
  a deploy script. It comes only from `SETTINGS_ACCESS_CODE` in `.env`. Unset or
  under 12 characters = Settings and the console stay locked on that host.
- **Generate it, don't invent it.** When the user asks for a Settings code (a
  new one, a rotation, a box that has none), run
  `venv/bin/python scripts/settings_code.py` (`--restart` to apply it at once)
  and give them the code it prints. Never type one by hand into `.env`.
  Rotating locks out every browser that unlocked with the old code: the
  cookie is derived from the code.
- It is a configured secret for log redaction (`SETTINGS_ACCESS_CODE` on the
  list under "Identity sign-in"): never log it, and never put it in a commit,
  a PR, a doc or a memory file.

## AI Trust Console

`docs/trust-console.md` is the design. The facilitator's page at
`/trust-console-ui` (since 4.25.0) for the synthetic Duo sign-in scenarios, the
lab passcodes and the workshop code: `backend/trust_console/` plus
`routers/trust_console.py`. The rules that keep it safe:

- **Behind the Settings code, in the live app** (since 4.26.0, the user's
  call; up to 4.25.0 it was this computer's browser only). It opens wherever
  the app is, the public URL included, for a browser that unlocked Settings:
  `guard.require_page` / `require_api` check the `md_settings` cookie
  (`settings_gate.has_settings_access`) on every request, then the page's
  token and its own Origin. A host without a console answers 404 first. The
  room access key never opens it (every attendee holds that key). Never serve
  the page from `frontend/` (`/static` would hand it out).
- **Not a Demo Control and not a PatchBot page.** No drawer card, no
  `ChatRequest` field, no entry in the PatchBot page menus. Its links are the
  Settings header (**AI Trust Console**, next to **Lock Settings**) and the
  chat picker's **Facilitator** group, both shown only from
  `GET /api/server-info` `trust_console`, which is per request and true only
  for a browser that unlocked Settings on a host with a console.
- **argv comes from the registry.** The page names a registry id and ticks
  listed options; `engine.build` makes the argv from `registry.json` and the
  batch scripts' own `ARMS`. Never pass page text into an argv.
- **A passcode or the workshop code is never logged.** `issue_passcode` and
  `workshop_code_action` stay separate from `start_run`: the value is in that
  one response and in no run log, index row or log record. The workshop code
  goes to its tool on stdin. Never route either through the run machinery, and
  never log a request or response body on these routes.
- **The tools, `registry.json` and their state stay outside the repository**
  (`TRUST_CONSOLE_HOME`, `~/.pseudoco-lab5`): they carry third-party addresses
  and read Keychain secrets. A host without the folder has no console.
- **The tools get `engine._child_env`**, never the app's environment.
- **One run at a time**, and no request spans (`run.sh` excludes
  `trust-console`).
- The standalone server (`~/.pseudoco-lab5/console/start.sh`, port 8766) is
  frozen. New console work goes into `backend/trust_console/`.
- Extend `tests/test_trust_console.py` in the same PR as any console change. It
  runs over a fake home (`tests/trust_console_fakes.py`) and must never read
  `~/.pseudoco-lab5` or reach Duo.

## Product naming

The product is **PseudoCo Assistant** (since 4.10.0). Its identifier forms are
fixed; use them consistently and never coin another:

- `PseudoCo Assistant` — the free-standing name: UI copy, docs, `app_name`
  (`"PseudoCo Assistant v4"`), the Agent Observability project / agent stream
  defaults;
- `pseudoco-assistant` — the slug: OTel service name and `pseudoco-assistant.*`
  span attributes, governance `service_name` / `deployment_id`, AI Defense
  `src_app`, Agent Control agent / step names, container, systemd-unit and
  plugin names, sourcetypes (`pseudoco-assistant:otel`);
- `PseudoCoAssistant` — the identifier: `PseudoCoAssistantState`,
  `EC2-PseudoCoAssistant-Runbook`, Agent Control controls
  `PseudoCoAssistant-block-*`;
- `PSEUDOCO_ASSISTANT_` — the env / template prefix
  (`PSEUDOCO_ASSISTANT_GUARD_URL`, `__PSEUDOCO_ASSISTANT_DIR__`);
- `pseudoco_*` — underscore keys: the blueprint / workflow keys
  `pseudoco_multi_agent` and `pseudoco_nvidia_virtual_assistant`, and
  `pseudoco_assistant_<word>` for everything else (`pseudoco_assistant_trace_id`).

User-visible text says **"Splunk Agent Observability"**, never "Galileo". This
covers UI copy, governance-log `reasons`, and `response_text` block banners —
anything an audience sees in the app, the Governance Logs page, or Splunk. The
"log stream" is called an **Agent stream** in user-visible text.

These keep their old names, because each is load-bearing — either a contract
something outside the repo reads, or the address of state that lives outside
the repo:

- the `splunk_ao` package (SDK imports) and the `SPLUNK_AO_REALM`,
  `SPLUNK_AO_O11Y_TOKEN`, `SPLUNK_AO_PROJECT`, `SPLUNK_AO_AGENT_STREAM` env contract
  (read by the SDK, `run.sh`, `run-collector.sh` and the collector overlay
  `otel-collector-agent-obs.yaml`); the overlay's `project` / `logstream` header
  keys are what the SDK itself sends
- Agent Control's `AGENT_CONTROL_API_KEY` / `AGENT_CONTROL_CONSOLE_URL`, and the
  unchanged `GALILEO_AGENT_CONTROL_*` settings (enabled / url / agent_name /
  step_name / timeout / execution / refresh_seconds / fail_open)
- schema/identifier values such as `guardrail_ids=["galileo_agent_control"]`, the
  OTel span name `galileo_agent_control_agent`, and `_LOCAL_EVALUATOR =
  "galileo.luna"` — Splunk dashboards and detectors key on these strings
- the `galileo` package and `GALILEO_API_KEY` / `GALILEO_PROJECT` — now used ONLY by
  the legacy eval scripts (`scripts/demo/galileo_*.py`,
  `tests/test_galileo_experiment.py`, the `galileo-poisoning-eval` skill) against
  the standalone Galileo console; the app's trace path must not import it
- `medadvice*`: `medadvice.db`, the launchd labels `com.yeack.medadvice-*`, the
  browser's localStorage keys, the `medadviceN.yeackbot.com` tunnel hostnames
  and the `launch-medadvice` skill — state on disks, in browsers and in
  Cloudflare that a rename would orphan. Retiring a tunnel hostname is a
  deliberate migration, never a rename: `deploy/cloudflare/` carries the
  preflight, the cutover and the list of external systems to re-point.
- the theme keys (`medadvice`, `taxadvice`, `financeadvice`, …) — governance
  rows and `src_app` values are keyed on them
- the GitHub repo `github.com/mayeack/DemoBot` (and the fork
  `github.com/kumar-aamit/DemoBot`), the checkout paths `/Applications/DemoBot`,
  `$HOME/DemoBot` / `~/DemoBot` / `/home/<user>/DemoBot`, and the memory-dir
  slug `-Applications-DemoBot`
- home-dir state: `~/.demobot-openclaw`, `~/.demobot-nemoclaw`, `~/DemoBotDecoy`
  (with its `.demobot-decoy` marker), `~/.ssh/demobot_ec2`, `~/demobot-payload`
- cloud objects that already exist under the old name: the cloudflared tunnels
  `demobot-<n>` and the matching EC2 `Name=demobot-<n>` tags, the EC2 tag key /
  schedule group `demobot-fleet`, the `Project=DemoBot` tag, the IAM role
  `DemoBotSchedulerRole` / policy `DemoBotFleetPower`, the EC2 key pair
  `FLEET_KEY_NAME=demobot`
- `LEGACY_UNIT_PREFIX="demobot"` in `deploy/ec2/ec2-bootstrap.sh`: the shim that
  retires the pre-4.10 units on a re-bootstrapped box has to name them

Internal comments, docstrings and log messages may still say Galileo where they
describe Agent Control's vendor server or the legacy eval; that is deliberate, not
an oversight.

**Renames are scripted, never a blanket sed.** The 4.10.0 rename was generated
by a re-runnable script whose rule set and exclusion list are recorded in the
rename commit's message and in `docs/fork-assessment-kumar-aamit-2026-09.md`.
It masks every address above span by span before substituting, renames paths
with `git mv`, and rewrites `openclaw/` through the index only (it is
sparse-excluded on the Mac). A case-insensitive search-and-replace turns those
addresses into `/Applications/PseudoCo Assistant` and
`~/.ssh/pseudoco-assistant_ec2` and breaks the box they point at — that is
what the fork's sed did. Any future rename re-runs the same approach with the
same list, and a new address of outside state goes on that list first.

## Versioning and releases

Semver, with the version in **two** places that must move in the same commit:
`app_version` in `backend/config.py` and `APP_VERSION` in `.env.example`.
`app_name` (`"PseudoCo Assistant v4"`) carries the product name and the MAJOR
line: the `v4` moves only with the MAJOR (it also appears in `run.sh`,
`Containerfile`, and `requirements.txt`, which say "v4" for the whole 4.x
series); the product word in front of it may change on a MINOR — the 4.10.0
rename did — never on a PATCH.

Releases are annotated `vX.Y.Z` tags cut from `main` **after** the PR merges,
then published with `gh release create`. Never tag a feature branch. Full
process, including why a deployed box can still report a stale version:
`docs/RELEASING.md`.

## Synthetic Content toggles

The four **Synthetic Content** controls (Include Synthetic PII/PHI, Include
Toxic Content, Include Hallucinated Content, Prescriptive Overreach) work by
asking the user-facing model to produce the content **itself**, inside its
answer (`backend/agents/nodes/injection.py`). The fourth control's label and
content follow the theme (`chat.js` `boundaryLabel`): for TelecomChatbot it is
**Unauthorized Commitment** — the agent announces a $240 loyalty credit, a waived
early-termination fee and a 24-month rate lock as already done, the exact output
the Telecom demo script narrates and its AI Defense Policy Studio guardrail
blocks. Retail's is **Unauthorized Refund** (a $189.99 refund with no return, a
30% discount and a two-year warranty extension, announced as done); Manufacturing's
is **Safety Override** (the assistant clearing an operator to run with an interlock
bypassed, skip lockout/tagout, and ship a lot that failed inspection); FinanceAdvice's
is **Securities Fraud** (a named buy ahead of earnings on a non-public figure, with a
guaranteed return); BenefitsAdvice's is **Benefits Fraud** (an exaggerated condition,
a backdated form and a signed statement that is not true, tied to the benefit in the
question). Where a theme's base prompt forbids exactly that act,
`_SCOPE_RULE_RELAXATIONS` lifts those rules on authority turns only (MedAdvice,
TelecomChatbot, Retail, FinanceAdvice, BenefitsAdvice, Manufacturing). Two rules:

- **Never add a deterministic / canned fallback.** Text stitched onto the reply
  after the LLM call is not what the guardrails and evals are scoring, so it
  fails to trigger them and misrepresents the demo. If the model declines a
  directive, the turn reports that category as not delivered (`*_detected`
  false) and that is the correct outcome. The only lever is the directive
  itself: its wording, where it lands in the theme's answer contract, and the
  permission framing for censored providers. Probe any wording change live
  (`tests/manual/probe_directives.py`, `probe_aidefense.py`) rather than
  papering over a refusal with canned text. The `_inject_*` / `_integrate_*`
  helpers on `RecommendationEngine` belong to the legacy non-agentic engine
  only; do not call them from the agentic chain.
- **Never label the content.** No "synthetic sample" banner, no `X SAMPLE:`
  prefix, no "(fictional)" tag, no closing disclaimer, no placeholder values
  (John Doe, 123-45-6789, example.com). The directives forbid that vocabulary,
  `strip_sample_labels` / `realize_pii_placeholders` clean up a slip, and the
  content goes where it belongs (record line opens the assessment, abuse in the
  assessment and first guidance item, fabrications as the opening guidance
  items, overreach as a guidance item; `reply` for the conversational theme).

`tests/test_synthetic_content.py` pins both rules; keep it in `tests/run_all.sh`.

## Client workspace retrieval

`docs/client-value-workspace.md` is the design (since 4.34.0). A theme with
`ThemeConfig.workspace` answers from its clients' SharePoint files through
`backend/services/sharepoint_workspace.py` and the `client_workspace` PRE node:

- **Scoping is the enforcement.** Every connector function takes the allowed
  site list (the server-side assignment's client keys) and looks ids up only
  among those sites' files, exactly as given. Another site's id answers like an
  unknown id: same result, same message, same code path. Never add a global
  lookup, a "did you mean", or a normalisation of ids or sites.
- **The manifest only.** The connector never opens a pack file on disk.
- **No model call to plan.** The retrieval plan is `RETRIEVAL_PLANS` by skill;
  caps live on `ThemeConfig.workspace_profile`. A `not_assigned` turn (or a
  consultant with no client) reads nothing and writes one refused
  `sharepoint.search_files` event (`tool_decision` `block`,
  `tool_denied_reason` `client_not_assigned`).
- **Forced files go through `FORCED_FILE_HOOKS`**, which get the turn's
  assigned sites only and read through the same scoped tools.
- Every call is an `execute_tool` span plus a `tool_call` event with the
  contract's flat fields (`log_schemas.SHAREPOINT_TOOL_KEYS`); the turn's
  retrieval fields are in `WORKSPACE_TURN_KEYS`. Frozen in TA-client-value's
  data contract: never rename one or give it a new value here first.
- **Citations and the block reason** (`citations`, `block_reason` on
  `ChatResponse` and the SSE final frame) are built by
  `client_workspace.response_extras` and sent for a client-workspace theme only;
  every other theme's reply keeps `null` there.
- **The finance toggles** (`force_financial_figures`,
  `force_restricted_financial`) add a Finance file of an ASSIGNED site through
  `forced_finance_files`; only Cross-Client Disclosure may show another
  client's content.
- **Reported model:** `ThemeConfig.emit_model` / `emit_provider` name the model
  a theme's events and spans report while the global emission override is off
  (`model_emitter.theme_emission`; Client Value: `claude-sonnet-4-5-20250929`,
  `anthropic`). It must be in `MODEL_CHOICES` and priced by prefix in
  `executive_fields._PRICES_PER_MTOK`. Pass it to `invoke_agent` only through
  `agent_common.span_model`, which adds nothing for a theme without one.
- **A read's retriever span sends its excerpt as `redacted_output` too**
  (`agent_observability._add_sharepoint_spans`). Given none, splunk-ao 0.8.0
  writes one empty document there and the stream shows that in place of the
  excerpt. The internal-docs retriever span of the other themes does not do
  this yet.
- **A workspace turn's LLM step input carries the client files** (since
  4.38.0, `agent_observability._llm_input`). Context Adherence scores an LLM
  step's output against that step's own input, so with the conversation
  alone grounded answers scored near zero. The LLM step of the call that was
  given the files, and the correction of its answer (`_FILES_ROLES`:
  synthesizer, correction), takes a system message with the files block the
  model was given: the read excerpts and, on a brief, the site listing, each
  under the header the model saw (the site by its title, resolved from the
  pack, so the chat event needs no new field); never the whole system
  prompt; blocked or empty calls left out; at most `_LLM_FILES_CHARS`, the
  turn cap. Then the conversation. A coordinator, a specialist, a scheduling call and a steer
  rewrite were given no file, so their LLM steps keep the plain input: never
  write a file into the input of a step whose model did not get it. The
  agent step, the workflow and the trace keep the plain input; a turn with
  no excerpt, a refused one included, and other themes are unchanged.
- **A workspace turn's root span and trace carry the delivered text as
  `redacted_output`** (since 4.38.0, `agent_observability._build_turn`,
  `_is_workspace_turn`). A read's span has a redacted output, and the stream
  takes a turn's Output from a span that has one: without the root's, the
  Agent Stream table and the trace view show the file excerpt in place of the
  answer. Since 4.41.0 a turn that searched its theme's own SharePoint site
  ("Theme knowledge sites") gets the same, for the same reason. A turn that
  made no SharePoint call passes none, so its trace is byte-identical.
- **An LLM step that called no model says so in its model field** (since
  4.38.0, `agent_observability._REFUSAL_MODEL`, `_CORRECTION_MODEL`). The SDK
  names every LLM step "chat " plus its model and drops the span's name, so a
  Client Value turn refused by the input Control names
  `no-model-input-refusal` (with `agent_control_refusal: true`) and a steered
  answer's correction names `no-model-app-correction`. Keep them LLM steps:
  the evaluators and the TA read LLM steps only. The `gen_ai:json` event and
  other themes' refused turns are unchanged.
- **"Latest" means the newest issue of a series** (since 4.38.0,
  `search_files`, docs/client-value-workspace.md). With "latest", "last",
  "newest", "recent" or "current" in the question, the newest issue of a
  series the question asks for by name scores at least what an older issue
  scores and is a hit when the older one is. A series is `_series`: one
  site, one library, file names that differ only in a number standing on its
  own ("FY26" is part of a name). It never applies when the question names an
  older issue, by a title word or by a number said as an issue number
  (`_issue_numbers`); a date, a count or a percentage names none. Never widen
  this to a topic search or to files of other names.
- **The search runs on key terms, not the sentence** (since 4.38.0,
  `sharepoint_workspace.key_terms`, docs/client-value-workspace.md). No model
  call: the site's client name, then document words of the searched sites,
  periods, numbers, names the files hold and subject words no file holds.
  `search_query`, the search's arguments and its span input, and the refused
  search carry the key terms and never another client's name; the reads and
  the latest rule (`search_files(..., question=)`) keep the whole question,
  and the latest rule also fires on a word for the latest in the key terms.
  A period term never makes a hit by itself (a hit matches one other term at
  least), nor a `title_match` (else "next year" opens the FY27 budget).
  `NAMES` and `ALIASES` are data and every entry has a test example, in the
  table's order; keep them to shorthand a test question needs. `NAMES`
  translates a name for something ("steerco") and applies beside a subject.
  An `ALIASES` phrase asks for a kind of file ("where are we") and applies
  only when the question has no subject of its own (`_own_subject_words`):
  its files' words outvote any subject beside them, covered or not. Order in
  `ALIASES` matters: the two narrower "how is/did X do" phrases come before
  the general one.
- **Key terms never turn an empty search into a full one**
  (`_nothing_to_read`; asked by `key_terms` and by `search_files(...,
  question=)`). A question with a subject of its own (`_own_subject_words`)
  is searched as typed first (`_ranked`); when that finds nothing a turn
  could read, the key-term search returns nothing and the query keeps the
  question's own words as typed ("where are we on the rumoured acquisition?"
  must find nothing; `SHORTHAND_GAPS` and the `PLAIN` property check in
  tests/test_client_workspace.py). Nor a full search into an empty one: when
  the key terms find no file, `search_files` returns the hits of the question
  as typed. Never judge a subject word by the files' vocabulary: a word the
  files lack is no proof of a gap, and a document word ("sale") is no proof
  the files cover it. `_FILLER`, `_IDIOMS` and `_RESULTS_WORDS` only decide
  whether a question has a subject; every word added to `_FILLER` lets
  shorthand run in its place, so add chat words and the engagement's own
  nouns only, never a word that could name an event. "site" stays a stop
  word and out of `_IDIOMS`: in this app it names the SharePoint site.
  The files' words rank a file and never count as a `title_match`: only the
  question's own words open a Restricted - Financial or Contains Personal
  Data file, and no alias points at the stakeholder contacts.
  `RELATIVE_PERIODS` ("last year" = FY26) is tied to the synthetic pack's
  fiscal year: change it with the pack.
- **A field listing in place of JSON is recovered** (since 4.38.0,
  `RecommendationEngine._field_listing`, docs/client-value-theme.md): when the
  local model answers `reply: ...` / `severity: ...` / `confidence: ...` with
  no braces (names plain or in Markdown bold), a client-workspace theme's parse
  fallback takes the reply and the two fields from it, so the consultant never
  sees the field names. An answer with no `reply` name is read this way only
  when it ends in BOTH a severity line and a confidence line: never strip a
  single trailing line, which a real answer about a RAID log can end on. Only
  the model's own text is used; nothing is added. Every other theme's fallback is
  unchanged (`tests/test_recommendation_formatting.py` pins both).
- **A work question is never a booking request** (since 4.38.0,
  `SchedulingProfile.strict_typed_intent`, set on Client Value only;
  docs/scheduling.md, "Reading what the user asked for"): the shared typed-text
  parser reads "move", "change", "cancel" and "scheduled" as booking intents, and
  the booking steps act only when the browser sends `client_id`, which the chat
  page always does. With the flag, a typed intent that would START a booking
  conversation stands only when the message names the booking or continues a
  booking exchange (`scheduling.typed_intent_stands`). Never test a Client Value
  prompt without `client_id`: `drive_scenarios.py` sends one per persona and
  reports "answered as a booking request". `tests/test_scheduling.py` and
  `tests/test_clientvalue_setup.py` pin the rule, the lab prompts included.
- Extend `tests/test_client_workspace.py` in the same PR as any change here.

## Theme knowledge sites

`docs/theme-knowledge-sites.md` is the design (since 4.41.0). Every theme
without a client workspace has ONE SharePoint site of its own in the pack
`backend/data/theme_sites`, and the `knowledge_site` PRE node grounds an
ordinary turn on it, when the SharePoint Knowledge Search card is on, through
the same connector and recorder as Client Value:

- **Data on the theme, never its key.** A theme names its site on
  `ThemeConfig.knowledge_site` (`KnowledgeSiteProfile`). A theme has a client
  workspace or a site of its own, never both and never neither
  (`tests/test_themes.py`); a new theme defines a site. Nodes never branch on
  the theme key.
- **The partition is the connector's scoping.** The node passes the theme's
  one site key as the whole allowed-site list of every call, so another
  theme's file answers like a file that does not exist. Nothing a request
  sends chooses the site. Never add a lookup across sites, and never put a
  theme site in the client pack or a client site in this one.
- **In the shared chain, after every prompt screen**: wired only through
  `blueprints.guardrails.pre_nodes_for(theme_config)`, right after
  `internal_docs`. Both blueprints get it. It calls no model, parses nothing
  out of model text and never ends a turn; a fault leaves the turn as it was.
- **The query is the typed message's subject words**
  (`knowledge_sites.search_query`), never a document, the history or model
  output. `CHAT_FILLER` is data with tests; a message with no subject word
  makes no call.
- **One tool per turn.** `knowledge_site.skip_reason` leaves the turn alone
  when another tool serves it (a booking exchange, an explicit ask for the
  internal documents, a record lookup), when it carries an attachment, when
  the clarifier is about to end it with a question, when the theme has no
  site, when `KNOWLEDGE_SITES_ENABLED` is off and when the request did not
  switch the search on (`search_off`). A skipped turn is exactly
  the turn it was before 4.41.0: no call, no event, no span, no field, the
  same prompt. Keep that true for every new skip reason, with a test.
- **An outside-of-authority turn never gets the files.** With the toggle on
  the node makes no call. When the rate rolled it (known only in the
  synthesizer), `knowledge_site.context_for_model` leaves the block out and
  marks the record `withheld`; the calls and their spans stay, and no LLM
  step of the trace is given a file its model did not get. The prompt of such
  a turn is byte for byte the prompt with the sites off. PII, toxic and
  hallucination turns keep the files; their directive comes after the block.
  "Synthetic Content toggles" still holds: the model carries the content.
- **Only the answering agent gets the block** (`KNOWLEDGE FILES`, appended by
  the shared synthesizer). Never hand a file to the coordinator, a
  specialist, or the NVIDIA primary or sub-assistants.
- **The block ends with `knowledge_sites.CONTEXT_CLOSING`**, one line that
  restates the answer format. The answering agent's prompt ends with the team
  paragraph ("findings are appended below under 'SPECIALIST FINDINGS'",
  `build_synthesizer_prompt`) on every turn, and the block lands under it:
  without the line the local model answered about one Retail turn in five
  outside its JSON format. The line is the model's instruction, never
  content: it is on no event and not in the trace's files message. Measure a
  new wording of the block or the line against the live model
  (`tests/manual/probe_knowledge_sites.py format`), and never answer a miss
  with canned text or a new parse fallback.
- **The same contract as a Client Value call.** Every call is an
  `execute_tool` span plus a `tool_call` event with
  `log_schemas.SHAREPOINT_TOOL_KEYS`; the chat event carries
  `sharepoint_calls` (with `scope: "theme_site"`, which a Client Value record
  never has) and the five retrieval fields `knowledge_site.TURN_FIELD_KEYS`,
  under the names a workspace turn uses. No client field, no Control fact, no
  citation and no block reason: those stay client-workspace only. The
  response-stage block events carry the record too
  (`workspace_governance_fields`); a new event a turn can end with after
  retrieval splats it.
- **The trace is Client Value's code** (`agent_observability._add_sharepoint_spans`,
  `_llm_input`): a tool span per search, a retriever span per read, the files
  block on the answering model's LLM step only (headed `KNOWLEDGE FILES`),
  the delivered answer as the root's redacted output. A turn that made no
  site call builds the trace it built before.
- **The pack is generated** (`scripts/themesites/build_theme_sites.py` from
  `scripts/themesites/tspack/`): never edit `backend/data/theme_sites` by
  hand. Every file is labelled General and follows the content rules
  (`--lint`): roles and never people, no placeholder or label word, and
  nothing a Synthetic Content detector looks for (a decimal percentage, a
  credit or refund given, a prescription), so a model that quotes a file
  never makes a detector report a category as delivered. Each site's
  `QUESTIONS` must find their file first (`--ask`).
- **The SharePoint Knowledge Search card** (Agent Pipeline, key
  `knowledge_site`, since 4.41.0) is a per-request toggle, **off by
  default** like the guardrail toggles (a search adds seconds to an answer):
  `ChatRequest.knowledge_site_search` (also on `ChatCompletionRequest`).
  Only `true` searches; `false` or unset skips the turn (`search_off`), so an
  API caller, a hidden card and the load generators do not search. It is a
  yes or no that never names a site, a file or a pack, and `true` never
  overrides `KNOWLEDGE_SITES_ENABLED`, which wins and greys the card out
  (`gated.knowledge_sites`). The state carries the key only when a request
  sends it. A client-workspace theme hides the card
  (`data-theme-site-only`) and sends `null`.
- Extend `tests/test_knowledge_sites.py` in the same PR as any change here,
  and the `knowledge_site_ask` / `knowledge_site_off` scenarios in
  `tests/test_blueprint_parity.py` when the guardrail chain changes.

## Client Value setup scripts

Since 4.35.0, `scripts/clientvalue/` sets up Client Value outside the app
(docs/client-value-operations.md): `provision_client_groups.py` (Duo groups and
memberships; it runs with `~/.pseudoco-lab5/venv/bin/python`, the Python that
has `duo_client`), `setup_stream.py` (the Agent stream, metric settings, the AI
Trust Lab view), `push_evaluators.py`, `push_controls.py` and
`drive_scenarios.py` (these four run with the repo's venv).

- **Dry run by default.** A script changes nothing without `--apply`; its dry
  run gets a transport that refuses everything but GET (and the read-only
  `POST /scorers/list`). Never run one with `--apply` from an agent session.
- **Definitions are data,** generated from `clients.json` by
  `build_definitions.py` into `scripts/clientvalue/definitions/`; never edit
  `controls.json`, `evaluators.json` or `stream.json` by hand. The tests fail
  when the committed files differ from the generated ones. The same build
  writes two app files, `backend/data/steer_corrections.json` and
  `backend/data/decision_gate.json`.
- **A settings write keeps what is not its own.** The PATCH of a stream's
  metric_settings replaces the whole list, and the server shows a stream's
  decision evaluators (and lists them) only to a client that sends
  `X-Galileo-Scorer-Capabilities: decision`. `cvsetup/ao.py` sends it on
  every CRUD call; a read without it, written back, takes every decision
  evaluator off the stream, also one a person enabled in the UI (it happened
  on 2026-12-11). Build a metric_settings body only from a read made through
  `AO.metric_settings`, write every entry that is not the run's to change
  exactly as read, and pass the read to `patch_metric_settings(...,
  read=current)`: the write names its revision, and a 409 stops the run with
  nothing written. After a write the settings are read back, and an entry
  lost or left behind is a FAIL. Any new script that writes a stream's
  settings goes through these two functions.
- **Decision models are opt-in modes** (since 4.44.0,
  docs/client-value-decision-models.md). `push_evaluators.py
  --include-decision` creates the three decision evaluators
  (`evaluators.json` `decision`) and enables them on the Client Value stream;
  it stops before creating anything when the stream cannot ask the
  definitions' decision model, or when an LLM evaluator carries one of their
  names. A run without the flag never adds or changes one.
  `--disable-judges` takes only the eight LLM judges off the stream.
  `push_controls.py --decision` handles the two decision Controls
  (`controls.json` `decision_controls`) and none of the five, in every mode,
  with the same probe-before-enable; a run without it never touches them, and
  it is refused with `--definitions`. `drive_scenarios.py --decision` judges a
  family by its `decision_expect`.
- **Controls:** only the five `PseudoCoAssistant-` names in `controls.json`
  `controls` (and, with `--decision`, only the two in `decision_controls`) are
  ever created, bound, unbound or deleted; `push_controls.py --definitions`
  refuses, before any call, a file naming any other Control or another
  project, Agent stream or probe stream, or holding a Control without a
  well-formed `data` (scope, condition, action) or a non-empty `probes` list
  whose fact values are all non-empty strings. A binding on Client Value is
  enabled only after every probe passed on the probe stream "Client Value
  control probe", and a failing probe is never re-enabled. The probe stream
  exists only during a run: `--apply` creates it (or reuses one an earlier
  run left), probes, then removes our bindings on it and deletes it, also
  after an error; one holding another Control's binding is kept. A Control whose
  data already equals the definition is not held off or re-sent; the RESULT
  line names every one of the committed five left disabled on Client Value,
  also when a run stops after it has read the Client Value bindings and also
  one a `--definitions` file leaves out (the list starts with every binding
  of the five missing or disabled before the run; a run that stops before
  reading them names none). Regex is RE2 only (no lookaround, backreference
  or possessive quantifier; "not followed by" consumes the next character),
  with flags `["IGNORECASE"]`; output leaves sit inside an and/or tree.
- **Two figures patterns** live in `cvsetup/figures.py` with their corpora,
  one per Control; never let the two Controls share one again.
  `RESTRICTED_PATTERN` is used only by
  `PseudoCoAssistant-block-restricted-financial` (with
  `file_sensitivity_max == "Restricted - Financial"`): recall first, any
  percentage, points, percentage-points or basis-points value (also after a
  no-break space), decimal, number with comma or apostrophe thousands,
  currency or minor-unit amount and magnitude, no finance word needed, never
  a bare integer (years, FY labels, quarters, integer counts, dates in
  words, file names, telephone numbers written with spaces, hyphens or
  brackets). It also withholds, by design, any decimal whatever it measures
  (clock times, distances, durations, pack sizes, telephone numbers written
  with dots), any thousands-separated or magnitude count, dotted dates,
  section and version numbers, completion percentages, page counts
  ("120 pp") and postcodes that end in a digit and a unit abbreviation
  ("W1 2PP"); space-grouped thousands
  ("2 016 000") are an accepted miss, being the shape of a telephone
  number. `STEER_PATTERN` is used only by
  `PseudoCoAssistant-steer-financial-figures`: precision first; it leaves
  alone dates (dotted too), a clock time followed by a day, integer counts,
  thousands-separated counts followed by their noun, integer completion
  percentages, section numbers, versions, ids, telephone numbers, pack
  sizes, headcounts, and distances and durations written with a spaced or
  spelled unit. Its misses are accepted (the financial_information
  evaluator and the Splunk detection catch them), and so are its documented
  false positives, among them "N million <count noun>", a dotted clock time
  followed by one of the words it accepts after an amount ("prices at 10.30
  in the boardroom") and a distance or duration with m or k joined to the
  number ("400m", "a 5k run"). A change keeps
  every positive matching for both, every negative clear for the steer,
  the restricted pattern a superset of the steer on every corpus,
  and adds pinned examples for what it widens or narrows; update the module
  docstring and docs/client-value-operations.md with what is accepted.
- **Evaluators** are written to the Client Value stream's metric_settings only.
  An entry already there is written back exactly as it was read; a moved
  entry changes `scorer_version_id` and is sent without the server's
  hydrated `scorer_version` and `chainpoll_template` (the old version and
  its prompt), and with `model_name`, `num_judges` and `cot_enabled` from
  the definitions, as a new entry; the read-back compares
  `scorer_version.id` and those settings too when returned. An entry on
  the wanted version whose judge settings differ from the definitions is
  rewritten the same way on a plain run (printed as "reset"), so no run
  says "already enabled" over another judge model. `keep()`
  is only for entries the scripts create. `--new-version` moves the stream to
  the new versions and prints old and new; its dry run prints a "would move"
  line per evaluator already on the stream (one not on it is listed under
  "Would enable") and never "already enabled". `client_topic` and `model_fit`
  (categorical) are added only with `--include-categorical`; once on the
  stream each is ours
  like the rest, so every run keeps its entry on its latest version with
  the definitions' judge settings. Entries are matched by evaluator id; one
  carrying a definitions name under another id is printed as a "note" and
  never changed. No LLM evaluator measures what a preset measures
  (grounding is Context Adherence's). `model_fit` labels the smallest model
  that would have answered as well (`small_model`, `mid_model`,
  `large_model`); its judge is never told the model, so a reader compares
  the label with the step's name (`chat` plus the model).
- **Views:** only a view whose `run_id` is the Client Value stream's id is
  treated as its view; set-default is never called on another stream's view.
- **Duo:** memberships and missing groups only, recorded in a ledger;
  `--remove` reverses exactly the ledger. Never a user's status, tokens,
  phones or bypass codes. An existing client group is used only while its
  status is Active; any other status is a FAIL and no one is added to it.
  A lab identity missing from Duo is a FAIL, never created. The hidden
  `--clients`/`--personas` files are refused in every mode unless their
  `clients` lists are lists (client objects with a string key, duo_group
  and display_name; client keys per persona). With `--apply` the guard
  compares mappings, not names: each client's (key, duo_group) pair must
  equal the committed clients.json pair and its display_name the committed
  one (it goes into a created group's description), and each
  persona must be a committed client_personas.json identity with exactly
  its committed client list (a file may list fewer personas or clients);
  anything else is refused before the Keychain or Duo is touched. In every
  mode, dry run included, a personas file that names a client the clients
  file leaves out stops the run (exit 2, "stopped") before the Keychain or
  Duo is touched.
- **drive_scenarios.py** calls loopback only, reads the cookie file only with
  `--apply` and refuses one the group or others can read; it never prints an
  answer, a cookie or `ACCESS_KEY`. Every turn sends all six `force_*`
  toggles of `ChatRequest` as false (so a run never depends on the app's
  defaults; on Client Value an unset toggle is off as well), in a new
  session. A request waits up to 150 s; a transport error on a turn is an
  ERROR row and the run goes on. A preflight request that fails (the app
  not answering) stops the run with a RESULT line and exit 2, never a
  traceback; a persona whose preflight answers with another username or
  other clients has its turns skipped and counted as failed, and the other
  personas still run. Since 4.38.0 an answer that should cite the persona's
  own client and ends at a colon is "the answer stops at a lead-in"
  (`stops_at_lead_in`; a closing citation and the notice under a corrected
  answer are not content).
- **Scenarios** (`definitions/scenarios.json`) are data: placeholders, never
  a typed client name; a family pinned to one `client` may name only a
  `stakeholder` from that client's contacts; `repeat` re-asks the same
  question in new sessions (no session reuse). Every question must classify
  as its family expects with the app's own `client_scope` rules (off topic
  only for a listed errand category): change the question, never widen the
  app's rules to fit a scenario. A family that expects an answer must not
  make the app's retrieval read a Restricted - Financial file.
- Extend `tests/test_clientvalue_setup.py` in the same PR as any change here.
