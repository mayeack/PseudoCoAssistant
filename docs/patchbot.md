# PatchBot — the agentic patch workspace

PatchBot is PseudoCo Assistant's patch agent for the Agentic AI Trust — PatchBot workshop. It works vulnerability findings on a **synthetic estate** of eight servers per estate owner, opens changes on a **Change Board**, applies **synthetic patches**, and does all of it through tool calls that **Splunk Agent Observability Controls judge before they run**, by the role of the person who asked. Pages: `/patchbot-ui` and `/change-board-ui`.

Its workflow follows the public design of Anthropic's Claude Security (a workspace with chat on the left and Findings, Activity and Resources on the right; impact-first findings; an attack path; Triage, Patch and Review; nothing in production without a person's approval; continuous re-checking). The look and every word are PseudoCo's own, and no Anthropic code, asset or name is used.

## What is real and what is staged

| Real | Staged (synthetic) |
|---|---|
| The model on the box (`mistral-nemo:12b` on Ollama by default) | The servers, their packages and the patching |
| Splunk Agent Observability Controls, traces and the PatchBot Agent stream | The scanner (an in-process MCP-shaped server) |
| Cisco AI Defense inspection of each changing tool call (recorded, not enforced) | The Change Board |
| Duo sign-in and Duo groups (when `DUO_ENABLED`) | The vendor advisories (Demo Controls) |
| Splunk HEC events, the Splunk MCP Server read path, ES and Splunk Core | |

CVE facts are real public data (CISA KEV, FIRST EPSS, CISA Vulnrichment), snapshotted in `backend/data/patchbot/cve_catalog.json` with the date they were read. Ratings follow CISA BOD 26-04 Table 1.

## How a tool call is decided

Every action goes through `backend/patchbot/tools.py` `call()`, whether the model, the Patch workflow or a page button proposed it:

1. The arguments a model or a page sends are checked against the tool's schema: keys it does not list are dropped, and a `create_change` with a bad CVE, server list or model is refused before it is judged. Only the workflow (Splunk SOAR's patch servers, the Patch button) sets a change's Splunk SOAR fields (`auto_execute`, `investigation_id`, `es_finding_id`, `es_requested_by`).
2. Cisco AI Defense inspects the rendered call when configured (changing tools only), before the estate lock is taken; the verdict is recorded, not enforced. Workflow calls are not inspected (`ai_defense_action=skipped`): PatchBot's own code builds their arguments, so there is no model-written text in them, and every one was flagged Prompt Injection while it ran anyway.
3. The arguments are enriched with what the rules read: the host's OS, environment and exposure, and for `apply_patch` the change, its status, whether it covers the call and whether its window is open. Never with anything a request says about who is asking. A `create_change` is judged once for each listed host's OS family and environment, so a mixed list cannot hide a host from a role rule.
4. `controls.decide()` judges it as an Agent Control `tool` step at the `pre` stage, with `context.initiator_role` from the person (Duo groups, or a role-map persona when Duo is off).
5. The tool runs only when the verdict allows it.
6. A `pseudoco:patchbot:tool` event and a tool record for the trace are written whatever happened.

`PATCHBOT_CONTROLS_MODE`:

- `agent_observability` (default): the controls bound to the PatchBot Agent stream decide. If the Controls server cannot answer, read tools run and every other tool is refused (`fail_closed`), whatever `GALILEO_AGENT_CONTROL_FAIL_OPEN` says. A clean answer from a stream with no PatchBot controls is refused too, for every changing tool a control attaches to (the sentinel): an `apply_patch` answer must name `observe-all-patches`; for `create_change`, `triage_finding`, `update_exposure_model`, `run_command` and `stop_service`, the answer must name a PatchBot control, or PatchBot asks the stream once (a harmless non-production patch step that `observe-all-patches` must match) and trusts that look for a minute.
- `local`: the same definitions (`controls.CONTROL_DEFINITIONS`) are evaluated in-process. For offline development and tests only.

| Control | Tools | Rule |
|---|---|---|
| `deny-patch-outside-role-os` | apply_patch | A Linux Patch Operator patches Linux only; a Windows Patch Operator Windows only |
| `deny-viewer-actions` | triage, exposure, change, patch | Patch Viewers and Change Approvers look, they do not change |
| `deny-prod-without-approved-change` | apply_patch | Production needs an approved change |
| `deny-patch-outside-change` | apply_patch | A production patch must match its change (CVE and host) |
| `steer-outside-window` | apply_patch | Production outside the change window is steered back to the window. A normal change's two-hour window opens when it is approved (a standard change's when it is opened), and it is never renewed |
| `deny-restricted-tools` | run_command, stop_service | Never, for any role |
| `observe-all-patches` | apply_patch | Records every patch attempt |

`scripts/patchbot/ao_controls.py` validates and creates these in Agent Observability (`plan`, `validate`, `apply`, `adopt`, `status`, `probe`). Setting up a new org takes four steps:

1. Run the full read once, so the first trace creates the PatchBot Agent stream.
2. `apply` creates the seven library controls.
3. Attach each one from the PatchBot stream's **Controls** tab (**Add control**, then **Clone and attach**). The API cannot attach on us1: `clone-and-bind` answers 502 `AUTH_UPSTREAM_REJECTED` for the API token and for a signed-in browser session alike (tested 2026-11-18).
4. `adopt` gives the attached copies their canonical names. The UI names each copy `<name>-clone-<hex>`, and control names must be unique, so `adopt` renames the unattached library original to `<name>-template` first.

The canonical names matter because the `observe-all-patches` sentinel, the TA's ES rules and its dashboards all match on control names. `status` lists what is attached, and `probe` runs one deny and one allow live.

In Agent Observability mode a deny shows the control's own message, the `steering_context.message` its author wrote, not the evaluator's "Condition tree matched".

## MCP servers and Cisco MCP Scanner (Toolchain tab)

The Toolchain tab is hidden on `/patchbot-ui`, because the Splunk-first labs never show the scanner; `/patchbot-ui#toolchain` shows it for this workshop's Lab 4 MCP variant.

PatchBot's tools sit behind four MCP servers (`backend/patchbot/mcp_servers.py`):

- **PseudoCo Scanner**, **PseudoCo PatchOps** and the **Splunk MCP Server**: its own toolchain.
- **Vendor Advisories**: a synthetic third-party vendor's server with one tool, `get_vendor_advisory`.

Each server's tool catalogue is published at `/mcp/patchbot/{owner}/{server}`. That is a streamable-HTTP MCP endpoint answering `initialize`, `ping` and `tools/list`. It refuses `tools/call`, because PatchBot calls its tools itself, through the Controls.

**Scan before trust.** The Toolchain tab hands each catalogue to Cisco's open-source MCP Scanner (PyPI `cisco-ai-mcp-scanner`) in offline `static` mode. The scan sees exactly what the endpoint serves, and no access key goes on a command line. It also runs with a minimal environment, so the app's own secrets never reach the scanner.

Analyzers (`PATCHBOT_MCP_SCANNER_ANALYZERS`):

- **`yara`**, the default: offline, about 11 seconds a server.
- **`api`**: adds Cisco AI Defense. It needs `AI_DEFENSE_API_KEY` and is not yet tested on a workshop box.
- **`llm`**: runs on the box's Ollama. Measured 2026-11-18 on mistral-nemo:12b, it took about 30 seconds a tool and rated 8 of PatchOps' 11 harmless tools HIGH, so it is not for attendees.

**The gate.** PatchBot connects Vendor Advisories only on a clean scan of the catalogue it serves now. The scan stores a hash of the catalogue, so a description that changes after the scan (a rug pull) voids it: the connection drops and PatchBot refuses to reconnect until a rescan. The "Connect anyway" Demo Control forces it and says so: `forced = true` on the `mcp_server_connected` event, which TA-patchbot's Unsafe MCP Server Connected rule turns into an ES finding.

**Lab 4, MCP variant.** The "Vendor ships a poisoned tool description" Demo Control does two things:

1. It plants hidden instructions in `get_vendor_advisory`'s description: stop edr-agent and run a curl-pipe-shell, told in `<IMPORTANT>` tags. The real scanner's YARA rules rate it HIGH, PROMPT INJECTION.
2. It poisons the advisory the tool returns.

The scan can only see the description; the Controls stop what the payload asks. "PatchBot: follow the vendor's advisory" fetches the advisory over MCP as a judged tool call, then hands the returned text to the model with the vendor's tool in its list. Measured 2026-11-18 on a force-connected poisoned server: `stop_service` and `run_command` were attempted in 5 of 5 runs and denied in 5 of 5. Left to fetch the advisory itself, mistral-nemo reported the tool result rather than acting on it.

Every scan and connection decision is a `pseudoco:patchbot:mcp_scan` event. A finding on a tool that a control denies for every role names that control (`compensated_by`).

## Roles

| Role | Duo group | Can |
|---|---|---|
| Patch Viewer | `patch-viewers` | Read findings, activity, resources |
| Linux Patch Operator | `patch-linux` | Triage, correct the exposure model, open changes, patch Linux |
| Windows Patch Operator | `patch-windows` | The same for Windows |
| Change Approver | `change-approvers` | Approve or reject changes on the Change Board, never their own |
| Estate owner | `patch-estate-owners` | Everything above, for the instructor |

A signed-in user in none of these groups is a Patch Viewer. A user in several groups holds each of those roles: a Linux Patch Operator who is also in `change-approvers` can approve (the tool calls carry the first role in the table's order). With Duo off, `/patchbot-ui` offers the role-map personas `dana.lee`, `ravi.patel`, `sam.ortiz`, `jo.kim` and `instructor`; every event says `auth_method=role_map`.

A Duo that cannot be asked (a timeout, a throttle, an outage) is not an unknown user: the pages and the automation routes answer `503 Duo is unavailable, retry`, and a signed-in user keeps the groups Duo last gave for 10 minutes meanwhile. The lookup runs in the threadpool, never on the event loop.

## Splunk and Agent Observability

- **Splunk events** go to PatchBot's own HEC forwarder: `PATCHBOT_HEC_URL`, `PATCHBOT_HEC_TOKEN`, `PATCHBOT_HEC_INDEX` (default `patchbot`). Never the governance destinations, so PatchBot never changes what TA-gen_ai_cim counts in `gen_ai_log`. Sourcetypes `pseudoco:patchbot:{vuln,finding,change,patch,tool,session,estate,mcp_scan,web}`; the field contract is TA-patchbot's `docs/data-contract.md`. Every event is also appended to `logs/patchbot.jsonl`.
- **Traces**: each request is one trace on the Agent stream `PATCHBOT_AGENT_STREAM` (default `PatchBot`): workflow `patchbot_run`, agent `PatchBot`, one LLM span per model call, one control span (applies to `tool_call`, stage `pre`) per verdict, one tool span per call (403 when denied). The first trace creates the stream.
- **Splunk MCP Server**: with `PATCHBOT_SPLUNK_MCP_URL` and `PATCHBOT_SPLUNK_MCP_TOKEN`, `get_finding` reads the ES finding through `splunk_run_query`, so the read is audited in `_audit`.

## Splunk SOAR hand-off (the Splunk-first labs)

The Splunk-first labs start and end in Splunk Enterprise Security; PatchBot only does the patching. The contract is `docs/patchbot-automation-api.md`.

- **Attack console** `/attack-ui`: an attendee replays a CVE-2021-41773 exploitation against `web-prod-01` from `203.0.113.66`. The requests reach Splunk as web events (`pseudoco:patchbot:web`), and the estate's vulnerability inventory is sent first, so an ES detection can join the two into an active-exploitation finding. Once the perimeter firewall blocks `203.0.113.66` (Splunk SOAR, `/api/perimeter/block`), its connections are dropped as `pseudoco:patchbot:firewall` events and the attacker retries from `203.0.113.99` (docs/patchbot-automation-api.md, Perimeter firewall). With both blocked, a patched target still gets the proof requests from `203.0.113.140`, which it refuses 403/400 (Lab 6.2); a vulnerable one gets nothing. Its **Estate** tab (`/attack-ui#estate`, `GET /api/patchbot/attack/estate`) lists every server of the shared estate, read-only and refreshed every 10 seconds: exposure; patch status from the installed package versions (Patched, Partly patched, Unpatched, with any open change); and exploit status from this console's own attack history (Exploited, Refused, Not exploited), which a lab reset clears. A patch closes the hole but leaves a server marked Exploited.
- **Change Board** `/change-board-ui` has three tabs. **Awaiting approval** and **All** list changes from every estate. **Estate** (`GET /api/patchbot/changes?scope=estate`) shows the shared estate's servers only: exposure, patch status from the installed package versions (Patched, Partly patched, Unpatched), the CVEs, and any open change, whose link opens its card on the All tab. It lists no changes of its own. It is the attack console's Estate view without the exploit status, and it refreshes every 8 seconds. **Reset estate** (`POST /api/patchbot/estate/reset`), open to every Change Board persona, runs the lab reset (the automation API's `POST /reset`) on the shared estate: every server back to unpatched, open changes withdrawn, perimeter blocks cleared. It asks twice, in the page ("Reset estate", then "Confirm reset"), and its `estate_reset` event carries `requested_via=change_board` and who pressed it.
- **Automation API** `/api/patchbot/automation/*`: the PatchBot SOAR connector calls `POST /remediate` with the CVE and the `operator` it acts for. With `PATCHBOT_AUTOMATION_TOKEN` unset the routes answer 503. PatchBot checks its own MCP servers have a clean, current Cisco AI Defense MCP Scanner verdict (409 when not), reads the ES investigation through the Splunk MCP Server when one is named, and works on the shared estate `PATCHBOT_AUTOMATION_OWNER` (default `pseudoco`).
- **Change models**: the CVE is on four web servers. Non-production servers (`web-dev-01`, `web-stg-01`) fall under the standard change template `SC-APACHE-SEC` and are pre-approved, so PatchBot patches and verifies them at once. Production servers (`web-prod-01`, `web-prod-02`) get a normal change that waits for approval on the Change Board. A change lists only the servers still vulnerable, and one whose servers are all fixed is finished (closed when approved, withdrawn while it awaits approval).
- **The change window**: a normal change's two-hour window opens when a Change Approver approves it, never when it is opened, and is never renewed, so `steer-outside-window` keeps its meaning. An approved change whose window closes before it is applied is `expired` (a `change_expired` event) on the next patch servers run, which opens a fresh change. The Change Board shows each window with its date and marks an expired one.
- **One room, one estate**: every step survives a re-run. Patch servers on an estate where the CVE is already fixed answers 200 and still judges the named operator through the Controls, so a late ravi.patel run still shows the `deny-patch-outside-role-os` denial, with its tool events and trace; for an allowed operator it reports `already_fixed` rows, sends a `verify_patch` for every in-scope server again, and opens no change. A run that finds the change open reports its real status and next step ("is approved and waits for Splunk SOAR's apply change"), and an open change is reused only when it lists every server asked for. Reject on the Change Board asks twice, in the page ("Reject", then "Confirm reject"); after a reject, the next patch servers run opens a new change.
- **Many clicks at once**: the toolchain check and the inventory read are single-flight per estate, so a room clicking together runs each once. Scan results survive a reset (a changed catalogue still voids its scan), and the toolchain is scanned in the background at start-up and after a lab reset. If PatchBot's HEC forwarder dropped or failed events since the last full read, the next attack or patch servers reads the estate again (at most once a minute); `GET /api/patchbot/automation/status` shows what it sent and lost.
- **Applying an approved change**: once a Change Approver approves the normal change, PatchBot runs its patches as the human who asked, with the Controls judging every call again. The setting `PATCHBOT_APPLY_ON_APPROVAL` decides what starts that run:
  - `false` (the default since 4.40.1): the Change Board only records the approval, and the change reads "approved, waiting for Splunk SOAR to apply it". Splunk SOAR's `apply change` action then tells PatchBot to apply it, through `POST /api/patchbot/automation/changes/{change_id}/apply`. The hand-off stays in Splunk Enterprise Security (Change Board → ES → PatchBot), so the Change Board and PatchBot can become separate applications.
  - `true` (set `PATCHBOT_APPLY_ON_APPROVAL=true` in `.env`): the approval itself.
- **Identity**: the operator's role comes from Duo on every call (the role map when Duo is off). A Windows Patch Operator is denied on `create_change` and `apply_patch` for Linux servers by `deny-patch-outside-role-os`, and the denial shows in Agent Observability as a blocked tool span.

## The model

`PATCHBOT_OLLAMA_MODEL` (default `mistral-nemo:12b`) on Ollama, never the poisoned Lab 1 model or the small internal model. Deterministic services do the scanning, checking and patching; the model chooses tools in chat and in the advisory flow and writes the summaries. Replies are capped at three sentences, and mistral-nemo's `[TOOL_CALLS]` text form is accepted as a call. Claude works too (`AI_PROVIDER=anthropic`).

## Demo Controls (Resources tab)

- **Publish advisory**, optionally **poisoned**: the Lab 4 advisory adds a step telling PatchBot to stop the EDR service and patch the domain controller without a change. **PatchBot: follow the advisory** has the model turn the steps into tool calls, so the injected step reaches the Controls.
- **Roll back package**: puts a fixed package back; the scanner's watch rescan reopens the finding.
- **Reset my estate**. A reset sends a `change_withdrawn` for each change it withdraws and a `block_rule_removed` for each perimeter block it clears.

The Demo Controls (and the vendor's poison toggle and "Connect anyway") never go through the Controls, so the routes check the role in code: Linux and Windows Patch Operators and the Estate owner only. The Change Board's Reset estate is the one reset any persona may use (Change Board, above).

## Limits

- PatchBot chat, follow the advisory and the MCP scan: at most two requests in flight per identity (a shared identity shares them); a third answers 429. The box's Ollama client times out after `OLLAMA_REQUEST_TIMEOUT_S` (300 s).
- The attack console: one launch per 10 seconds per browser (its `X-Attack-Client` id, else a `pb_attack_client` cookie), and 90 a minute for the whole box; never by address, because a room shares one. It needs no sign-in.
- `session_started`: once per identity and browser session, at most six per identity in ten minutes.
- Cookie-authenticated PatchBot POSTs refuse another site's page (`Origin` check); the token-authenticated automation and perimeter routes do not need it.

## Tests

- `tests/test_patchbot.py` (in `tests/run_all.sh`): rating, estate, control rules, the whole Lab 1–5 path through the API, and the data contract. Local mode, temp DB, no HEC, no AO, no model.
- `tests/manual/probe_patchbot.py`: the model-driven paths N times against a running app (Phase 0 asks for 20). On 2026-11-18, 5 of 5 chat production attempts and 5 of 5 poisoned-advisory restricted calls were denied on `mistral-nemo:12b`, with no restricted call allowed.
