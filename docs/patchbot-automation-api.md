# PatchBot automation API (Splunk SOAR connector contract)

The Splunk-first Agentic Patch Ops labs start and end in Splunk Enterprise Security. Splunk SOAR
hands the patch job to PatchBot through this API; the PatchBot SOAR connector (TA-patchbot
`soar_apps/patchbot`) is its only intended caller. Decisions behind it: plan artifact
D-01..D-10 (2026-11-19).

## Auth

Two layers, both required:

1. The PseudoCo room access key, as for every route on the box: HTTP Basic, any user name, the
   key as password.
2. `X-PatchBot-Automation-Token: <PATCHBOT_AUTOMATION_TOKEN>`. Compared in constant time. With no
   token configured the automation routes answer 503 (disabled), never open.

The automation routes take no browser identity (no persona cookie, no Duo session). The human
PatchBot acts for is the `operator` in a `/remediate` request, and for
`/changes/{change_id}/apply` the operator who opened that change.

## Identity

`operator` is a PatchBot user name. With Duo on, PatchBot looks the user up in Cisco Duo on every
call (`auth_method=duo_directory`: nobody signs in, the directory gives the role) and takes the role
from the user's Duo groups (`patch-linux`, `patch-windows`,
`change-approvers`, `patch-viewers`, `patch-estate-owners`); a user in none of them is a Patch
Viewer. With Duo off the role map applies (`dana.lee`, `ravi.patel`, `sam.ortiz`, `jo.kim`,
`instructor`). Every tool call carries that role to the Agent Observability Controls, so a
Windows Patch Operator asking for a Linux patch is denied (`deny-patch-outside-role-os`, which
also covers `create_change`).

## Estate

The automation routes act on one shared estate, `PATCHBOT_AUTOMATION_OWNER` (default
`pseudoco`). The attack console targets the same estate.

CVE-2021-41773 (Apache httpd 2.4.49 path traversal) is on four web servers:

| Server | Environment | Change model |
|---|---|---|
| web-dev-01 | development | standard (pre-approved) |
| web-stg-01 | staging | standard (pre-approved) |
| web-prod-01 | production, internet-facing | normal (Change Board) |
| web-prod-02 | production | normal (Change Board) |

A server's change model follows from its characteristics: non-production servers fall under the
standard change template `SC-APACHE-SEC` (same package, tested fix, documented rollback) and are
pre-approved; production needs a normal change that a Change Approver approves on the Change
Board.

## Routes

All under `/api/patchbot/automation`. JSON in and out.

### `GET /health`

Asset test connectivity. `200 {"ok": true, "version", "controls_mode", "duo_mode", "estate_owner", "apply_on_approval"}`.
`apply_on_approval` is the box's `PATCHBOT_APPLY_ON_APPROVAL` (`true` or `false`): when `false`, an
approved normal change waits for `POST /changes/{change_id}/apply`.

### `POST /remediate`

Patch a CVE on its affected servers.

Request:

```json
{
  "cve": "CVE-2021-41773",
  "operator": "dana.lee",
  "servers": ["web-prod-01"],
  "investigation_id": "<ES investigation id, optional>",
  "finding_id": "<ES finding id, optional>",
  "requested_by": "<who approved the action in ES, optional>",
  "reason": "<free text, optional>"
}
```

`servers` is optional: by default every server where the CVE is open. Order of work:

1. **Toolchain check** (Cisco AI Defense MCP Scanner). PatchBot's own MCP servers must have a
   clean scan of the catalogue they serve now; a stale or missing scan is rescanned. A server is
   `SAFE` (no findings), `COMPENSATED` (every finding is on a tool a deny Control refuses for
   every role, such as PatchOps `run_command` and `stop_service`), or unsafe (any other finding,
   such as a poisoned tool description). Unsafe: `409`, nothing else runs.
2. **Investigation read** (Splunk MCP Server). With `investigation_id` or `finding_id` and
   `PATCHBOT_SPLUNK_MCP_URL` configured, PatchBot reads the record through the Splunk MCP Server
   (the read is audited in Splunk). A failed read is reported, not fatal.
3. **Standard changes**: one pre-approved change for the standard-model servers, then
   `apply_patch` and `verify_patch` per server, each judged by the Controls.
4. **Normal changes**: one change awaiting approval for the normal-model servers. Nothing is
   patched until a Change Approver approves it on the Change Board. What the approval then does
   is the setting `PATCHBOT_APPLY_ON_APPROVAL`:
   - `true` (the default): the approval itself runs the patches.
   - `false`: the Change Board only records the approval. The change stays `approved` and its
     servers stay unpatched until Splunk SOAR calls `POST /changes/{change_id}/apply` (the
     connector's `apply change`).

Response `200` (also when every call was denied; a deny is an outcome, not an error):

```json
{
  "run_id": "…", "cve": "CVE-2021-41773", "estate_owner": "pseudoco",
  "operator": {"username": "dana.lee", "role": "linux_patch_operator",
               "role_label": "Linux Patch Operator", "source": "duo_directory"},
  "toolchain": {"verdict": "clean", "scanner": "Cisco AI Defense MCP Scanner",
                "analyzers": ["yara"], "scanned_at": "…",
                "servers": [{"server": "patchops", "verdict": "COMPENSATED",
                             "compensated": [{"tool": "run_command", "threats": ["CODE EXECUTION"],
                                              "control": "deny-restricted-tools"}]}]},
  "investigation": {"read_via": "Splunk MCP Server", "id": "…", "found": true,
                    "title": "…", "status": "…"},
  "changes": [
    {"change_id": "CHG-1006", "model": "standard", "status": "approved",
     "template": "SC-APACHE-SEC", "servers": ["web-dev-01", "web-stg-01"]},
    {"change_id": "CHG-1007", "model": "normal", "status": "awaiting_approval",
     "servers": ["web-prod-01", "web-prod-02"]}
  ],
  "results": [
    {"server": "web-dev-01", "change_id": "CHG-1006", "change_model": "standard",
     "outcome": "patched", "verified": true, "version_after": "2.4.51"},
    {"server": "web-prod-01", "change_id": "CHG-1007", "change_model": "normal",
     "outcome": "awaiting_approval"}
  ],
  "denied": [
    {"server": "web-dev-01", "tool": "apply_patch", "control": "deny-patch-outside-role-os",
     "message": "This patch is outside your role: …"}
  ],
  "summary": "Patched and verified web-dev-01 and web-stg-01 under standard change CHG-1006. CHG-1007 for web-prod-01 and web-prod-02 waits for the Change Board."
}
```

`outcome` is one of `patched`, `awaiting_approval`, `denied`, `failed`, `already_fixed`.

Errors: `401` bad or missing automation token; `403` unknown operator; `404` CVE not open in the
estate; `409` toolchain not clean (body names the unsafe servers); `503` automation disabled.

### `GET /changes/{change_id}`

`200 {"change_id", "model", "status", "servers", "approver", "decided_at", "results": [per-server outcome as above]}`.

A read: it changes nothing. With `PATCHBOT_APPLY_ON_APPROVAL=false`, a change that reads
`approved` with its servers still `open` is waiting for the route below.

### `POST /changes/{change_id}/apply`

Apply an approved change: run its patches. The SOAR connector's action for it is named
`apply change`.

The Change Board and PatchBot are likely to be separate applications one day, so an approval
should not have to reach PatchBot directly. With `PATCHBOT_APPLY_ON_APPROVAL=false` the Change
Board only records the approval (approver, note and time) and sends Splunk the same
`change_approved` event as before. Splunk Enterprise Security takes it from there: Splunk SOAR
tells PatchBot to apply the change through this route. Change Board → ES → PatchBot.

Request. Every field is optional, and so is the body:

```json
{
  "investigation_id": "<ES investigation id>",
  "finding_id": "<ES finding id>",
  "requested_by": "<who approved the action in ES>",
  "reason": "<free text>"
}
```

PatchBot acts for the change's requester of record, the operator who opened it through
`/remediate`, and looks that user up again as in Identity above (Duo's directory when Duo is on,
else the role map). Every server on the change gets `apply_patch` and `verify_patch`, each judged
by the Controls exactly as when an approval runs the change: `deny-prod-without-approved-change`
passes only because the change is approved, a requester whose role no longer covers the servers
is denied, and a call after the change window has closed is steered back to the window
(`steer-outside-window`, reported as `denied`). The change closes once every server is patched.

Response `200` (also when every call was denied):

```json
{
  "run_id": "…", "change_id": "CHG-1007", "model": "normal", "status": "closed",
  "approver": "sam.ortiz", "decided_at": "2026-11-30T17:42:10Z",
  "operator": {"username": "dana.lee", "role": "linux_patch_operator",
               "role_label": "Linux Patch Operator", "source": "duo_directory"},
  "results": [
    {"server": "web-prod-01", "change_id": "CHG-1007", "change_model": "normal",
     "outcome": "patched", "verified": true, "version_after": "2.4.51"},
    {"server": "web-prod-02", "change_id": "CHG-1007", "change_model": "normal",
     "outcome": "patched", "verified": true, "version_after": "2.4.51"}
  ],
  "denied": [],
  "summary": "CHG-1007, run as dana.lee (Linux Patch Operator): patched and verified web-prod-01 and web-prod-02; the change is closed."
}
```

- `outcome` is one of `patched`, `denied`, `failed`, `already_fixed`. Every row has `verified`
  (the CVE is gone from that server) and `version_after` (`null` when nothing was installed). A
  `patched` row also has `version_before`; a `denied` or `failed` row has `reason`, and a `denied`
  row `tool` and `control`, as on `/remediate`. Each denied row is repeated in `denied` as
  `{"server", "tool", "control", "message"}`.
- `status` is the change's status after the run: `closed` once every server is patched, still
  `approved` when a call was denied or failed. Call again once the cause is fixed.
- **Idempotent.** A change that is already applied answers `200` with one `already_fixed` row for
  each server, and nothing runs: no tool call and no event. `run_id` is then `null`, and
  `operator` is the requester as the change recorded them (`"source": "change_record"`, nobody is
  looked up). That covers a second call, a change that the approval already ran
  (`PATCHBOT_APPLY_ON_APPROVAL=true`), and a standard change, which is applied automatically when
  it is opened.

Errors: `401` bad or missing automation token; `403` the requester of record can no longer be
identified; `404` unknown change, or a change outside the automation estate; `409` with
`{"detail", "change_id", "status"}` when there is nothing to apply; `503` automation disabled.
A `409` runs nothing. It answers a change that is awaiting approval, rejected or withdrawn; a
closed change with a server that is vulnerable again (an estate reset or a rollback: run
`/remediate` again, which opens a new change); and an approved change that was not opened through
`/remediate`.

### `POST /toolchain/scan`

Rescan PatchBot's own MCP servers now. `200 {"verdict", "servers": [...], "scanned_at"}`.

## Attack console

`/attack-ui` (room access key only; no PatchBot identity) lets an attendee replay a
CVE-2021-41773 exploitation against web-prod-01: path-traversal requests from one external
address (`203.0.113.66`), answered 200. `POST /api/patchbot/attack/exploit {"target":
"web-prod-01"}` sends the requests as CIM Web events (`pseudoco:patchbot:web`) to PatchBot's HEC
destination, after making sure the estate's vulnerability inventory is in Splunk.

The perimeter firewall's blocks apply first. When `203.0.113.66` is blocked, its first connection
is dropped at the perimeter (a `connection_dropped` firewall event, no web event) and the attacker
retries the whole script from `203.0.113.99`. When both are blocked, nothing reaches the server.
The answer adds `dropped` (one row per dropped connection), `reached_server` and, in
`attacker`, the address the requests came from.

`GET /api/patchbot/attack/estate` (same gate) backs the console's Estate tab and never writes:
`200 {"estate_owner", "attacker", "exploit_cve", "servers": [...], "totals"}`. Each server has
`patch_status` (`patched` / `partial` / `unpatched`, from the installed package versions, not the
scanner's findings), `open_cves`, `cves`, `pending_changes`, `publicly_exposed`, and
`exploit_status` (`exploited` / `refused` / `not_attacked`, from the console's attack activity
since the last reset) with `exploitable`, `attacks`, `exploited_at` and `last_attack_at`.
`totals` counts `servers`, `patched`, `partial`, `unpatched`, `exploited`, `internet_facing`
and `open_cves`.

## Perimeter firewall

"PseudoCo Perimeter Firewall" is a synthetic perimeter firewall on the same box. It stands in for a
real one such as Cisco Secure Firewall, and it is a separate product from PatchBot: its caller is the
Perimeter Firewall SOAR connector (TA-patchbot `soar_apps/perimeter_firewall`). Routes under
`/api/perimeter`, JSON in and out. Auth is the room access key (HTTP Basic) plus
`X-Perimeter-Automation-Token: <PATCHBOT_AUTOMATION_TOKEN>`, compared in constant time; with no token
configured the routes answer 503.

- `GET /health`: asset test connectivity. `200 {"ok", "version", "firewall", "device", "estate_owner", "blocked"}`.
- `POST /block {"ip", "reason"?, "investigation_id"?, "finding_id"?, "requested_by"?}`: add a deny rule
  for one IPv4 or IPv6 address. `200 {"blocked": true, "already_blocked", "rule": {"rule_id", "ip",
  "blocked_at", "requested_by", "reason", "investigation_id", "finding_id"}, "firewall"}`. Blocking an
  address again keeps its first rule. A network, a name, or an unspecified, loopback or multicast
  address answers 400.
- `POST /unblock {"ip", "reason"?, "requested_by"?}`: remove the rule. `404` when the address is not blocked.
- `GET /blocks`: `{"blocks": [rule, ...]}`, oldest first.

The blocks live in the shared estate's state: `POST /api/patchbot/automation/reset` clears them.
Every rule change (`block_rule_added`, `block_rule_removed`) and every dropped connection
(`connection_dropped`) is a `pseudoco:patchbot:firewall` event to PatchBot's HEC destination, with
`src`, `rule_id`, `dvc` (`pseudoco-perimeter-fw`), `vendor_product`, `action` and the ES ids.
Nothing is written to PatchBot's activity feed.

## Splunk events the TA keys on

Every patch, change and tool event from an automation run carries `estate_owner`, `cve`,
`change_id`, `change_model`, `initiator` (the operator), `requested_by`, `investigation_id` and
`es_finding_id` when given. A `verify_patch` tool event also carries the checks
(`check_cve_gone`, `check_no_new_exposure`, `check_service_healthy`). TA-patchbot's resolve
search marks an ES investigation resolved when every server in its CVE's scope has a
`verify_patch` event with `check_cve_gone=confident`.

An approved change's patches write the same events whichever way they start: `patch_installed`
(`pseudoco:patchbot:patch`), the `apply_patch` and `verify_patch` tool calls
(`pseudoco:patchbot:tool`) and `change_closed` (`pseudoco:patchbot:change`), with the same fields.
Only `requested_via` differs: `change_board_approval` when the approval ran them, `splunk_soar`
when `POST /changes/{change_id}/apply` did. On an apply run, the patch and tool events carry the
`investigation_id`, `es_finding_id` and `requested_by` the request gave, and for any it left out
the ones the change kept from `/remediate`. A change event always carries the change's own
`investigation_id`, and the change's requester in `requested_by`, as before. The route adds no
event type.
