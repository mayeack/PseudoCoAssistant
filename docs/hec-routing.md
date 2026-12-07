# HEC index routing by Application Theme

A Splunk HEC destination sends every governance event to one index in Splunk Core. Since 4.31.0 a destination can also hold a map from Application Theme to index. An event whose `theme` is in the map goes to the mapped index; every other event goes to the destination's own index, as before. An empty map changes nothing.

The first use is the Client Value theme: `clientvalue=client_value` puts its events in the `client_value` index while the other themes stay where they are.

Client Value events reach a destination only when its own map names `clientvalue` (since 4.36.0). A destination whose own map does not name it gets none of its events; see "Client Value is opt-in per destination" below.

## Setting the map

There are three places to set it. All three take the same `theme=index` pairs.

| Where | How | Scope |
|---|---|---|
| Settings page | The **Index by theme** field on a HEC destination card: `clientvalue=client_value`, more pairs separated by commas | That destination |
| HEC API | `theme_index_map` on `POST /api/hec/destinations` and `PUT /api/hec/destinations/{id}`: an object, or the same text | That destination |
| Environment | `HEC_THEME_INDEX_MAP=retail=retail_idx` in `.env` | Every governance destination (not for Client Value, which is set per destination) |

An API example:

```
PUT /api/hec/destinations/{id}
{"theme_index_map": {"clientvalue": "client_value"}}
```

On a `PUT`, leaving `theme_index_map` out keeps the stored map. Sending `null`, `""` or `{}` clears it. The HEC routes need Settings access on a host with a Settings code (`docs/settings-code.md`).

### Which map wins

`HEC_THEME_INDEX_MAP` applies to every governance destination. A destination's own entry for a theme wins over the environment's entry for the same theme, because the destination is the more specific setting: a second Splunk stack may name the index differently. An environment entry for Client Value (a theme with a client workspace) is ignored; see below.

The environment map is read when a forwarder starts, so a change to `.env` needs a restart. A change saved in Settings or through the API restarts the forwarders at once.

### What is accepted

- A theme key is the Application Theme key (`clientvalue`, `medadvice`, `financeadvice`): lowercase letters, digits, `_` and `-`. Keys are lower-cased when saved.
- An index is a Splunk index name: lowercase letters, digits, `_` and `-`, starting with a letter or a digit.
- A map holds at most 32 themes.
- `-` in place of an index means "do not send this theme's events to this destination" (since 4.33.0). It is allowed in a destination's own map only; see "Not sending a theme to a destination" below.

A bad entry saved through Settings or the API is refused with 422 and nothing is written, so a typo never becomes events Splunk rejects. A bad entry in `.env` or in a hand-edited settings file is skipped with one `hec_theme_index_map_invalid` warning in the log; the valid entries still apply, and events never stop flowing to the destination's own index.

The app does not create indexes. The index must exist in Splunk Core, and the HEC token must be allowed to write to it.

## Not sending a theme to a destination

Since 4.33.0 a destination's own map can name `-` as a theme's index: `clientvalue=-` means this destination gets none of that theme's events. Every event type the theme writes is held back (chat, tool_call, decision, error, escalation, `session_started`). Other destinations, other themes and events with no theme are not affected.

- **Per destination only.** `-` is accepted in the Settings field and the HEC API. In `HEC_THEME_INDEX_MAP` it is ignored with one `hec_theme_index_map_invalid` warning, because there it would silence the theme on every destination at once. A destination's `-` wins over an environment entry for the same theme, like any other destination entry.
- **Never queued.** A skipped event is dropped before it reaches the queue, so it is never sent, retried or counted as failed or dropped. It is counted in the destination's `events_skipped` (`GET /api/hec/stats`), which the Settings card shows as "not sent (theme map)" once it is above zero.
- **Batches and Test connection.** What is sent is split by index exactly as before. Test connection has no index to test for a skipped theme, so it tests the others.

With no `-` in a map, the other themes are unchanged: their events are sent as before. Client Value events are skipped on a destination whose own map does not name the theme (next section).

## Client Value is opt-in per destination

Client Value events reach a destination only when its own map names `clientvalue`. Its chat events carry file content the consultant was shown, so a destination receives them only when it has been set up for them. Since 4.36.0:

- **Named in the destination's own map.** `clientvalue=client_value` on a destination card sends every Client Value event to `client_value` on that destination, as before.
- **Not named, or no map at all.** The destination gets none of the theme's events. They are never queued and are counted in `events_skipped`, like a `-` entry. `clientvalue=-` still works and means the same.
- **`HEC_THEME_INDEX_MAP`.** An environment entry for a theme with a client workspace is not an opt-in: one line there would send the theme to every destination. Such an entry is ignored and sends the theme nowhere; start-up logs one `hec_theme_index_map_workspace_ignored` warning. Name the theme on each destination that should receive it.
- **Start-up.** For each enabled destination that will not receive a client-workspace theme, start-up logs one INFO line, `hec_workspace_themes_not_sent`, naming the destination and the themes.
- **Test connection** tests a client-workspace theme's index only when the destination's own map names it.

The other eight themes, and events with no theme, are routed exactly as before.

## Which events are routed

Routing reads the event's top-level `theme` field and nothing else.

Every governance event a chat request writes carries the theme that serves its turn, on the agentic engine and on the legacy engine. The first five are named by `operation_name`; the last two have their own event shapes:

| Event | A chat request writes it for | Carries `theme` |
|---|---|---|
| `chat` | The answer, and every blocked turn: the internal policy, Cisco AI Defense, the Agent Observability Controls, the NeMo rails, the Identity Risk Gate | Yes |
| `tool_call` | An internal document search, an attachment read, a synthetic record lookup, a booking change | Yes |
| `decision` | A clarifying question | Yes |
| `error` | A generation error, a workflow that failed, a turn the agentic engine could not serve | Yes |
| `prompt` | Nothing today. The logger can write it, and it would carry the theme too | Yes |
| `escalation` | A turn sent for human review: an internal policy block, or an answer the escalation rules escalate. It holds the conversation history, so it must land in the same index as the turn's chat event | Yes |
| `audit`, action `session_started` | The first request of a chat session, and every `/api/chat/completions` call | Yes |

These events carry no `theme`, so they stay in the destination's own index whatever the map holds:

| Event | Why it has no theme |
|---|---|
| Every other `audit` event | Identity sign-in, session revocation, Unblock me and appointment changes. No chat request writes them. |
| A `tool_call` from the OpenClaw tool guard | It is not a chat turn and has no Application Theme. |

### How an event gets its theme

No emit site inside a turn has to pass the theme. A turn records its theme once, against its request id, when it starts (`backend/logging/turn_context.py`, called by `graph._build_turn_state` and by the legacy engine's `process_message`). The event builders (`create_governance_log`, `create_escalation_log` and `create_audit_log`) then fill in the theme on any event of that request that was given none. A theme an emit site does pass wins.

So a new event that a chat turn writes follows its theme without further work, as long as it carries the turn's request id. An event whose request id no chat turn recorded is what it was before.

Two events are written by the chat router outside a turn's request id, so their emit sites pass the theme themselves: `session_started`, written before the turn starts, and the `error` event of a turn the agentic engine could not serve.

### Which theme it is

The theme on an event is the registry key of the Application Theme that serves the turn, not the value the request sent. A request with no theme, or with a key the registry does not hold (`Retail` for `retail`), is served by the default theme, `medadvice`, and every event it writes is filed under `medadvice`. Both engines, `session_started` and the router's `error` event resolve it the same way (`get_theme`, through `served_theme_key` outside the graph).

The `theme` field is on these events with or without a map. It is new in 4.31.0 on `tool_call`, `decision`, `error`, `escalation` and `session_started` events and on the legacy engine's `chat` events. The executive overlay reads it on the events named by `operation_name`, so `user_type` on those events now matches the turn's chat event (`patient` on the two medical themes).

A theme that is not in the map, or an event with no theme, uses the destination's index, except Client Value, which is skipped (opt-in). Only the index changes: source, sourcetype (and the per-event-type sourcetype map), host and the event body are the same as without a map.

## Batches

Splunk HEC stops reading a request at the first event it refuses. If one batch held events for two indexes and the token could not write to one of them, the events behind the refused one would be lost with it. So the forwarder splits each batch by index before it sends, one request per index. A refused index then costs only its own events, and the destination's sent and failed counts stay accurate.

With no map every event has the same index, so a batch is one request, as before.

## Test connection

**Test connection** (`POST /api/hec/destinations/{id}/test`) sends one test event to the destination's index, then one to each other index its map can route to, the environment map included. Each goes in its own request. The first refusal ends the test and its error names the index, for example `index client_value: HTTP 400: Incorrect index`. The reported latency is the total.

With no map the test is the single event it always was, and its error text is unchanged. An index that only `HEC_THEME_INDEX_MAP` names for Client Value is not tested, because nothing is sent there.

## PatchBot is not routed

PatchBot sends its own events through its own forwarder, built from its own settings (`PATCHBOT_HEC_INDEX`). That forwarder never reads `HEC_THEME_INDEX_MAP` and has no destination map, so PatchBot events stay in the PatchBot index.

## Where the code lives

| File | What it holds |
|---|---|
| `backend/hec/config.py` | `HECConfig.theme_index_map`, the parser (`parse_theme_index_map`), the environment map, `SKIP_INDEX` (`-`), `workspace_theme_keys` (the opt-in themes) and `index_for`, which picks one event's index |
| `backend/logging/turn_context.py` | The theme of each chat turn, by request id |
| `backend/logging/log_schemas.py` | `create_governance_log`, `create_escalation_log` and `create_audit_log` put the turn's theme on an event that was given none |
| `backend/services/recommendation_engine.py` | `served_theme_key`, the registry key that serves a request's theme |
| `backend/routers/chat.py` | `session_started` and the router's `error` event pass that key |
| `backend/hec/forwarder.py` | `_build_event` sets the index; `submit` drops a skipped theme's event and counts it in `events_skipped`; `_split_by_index` splits a batch |
| `backend/hec/runtime.py` | Folds the environment map into each governance destination at start and logs the client-workspace themes each one will not receive; `test_send` checks every index |
| `backend/routers/settings.py` | `HECDestinationWrite.theme_index_map` and its validation |
| `backend/settings_store.py` | The stored default, an empty map |
| `frontend/js/settings.js` | The **Index by theme** field and the skipped count on the stats line |
| `backend/config.py`, `.env.example` | `HEC_THEME_INDEX_MAP` |
| `tests/test_hec_routing.py` | The checks |
