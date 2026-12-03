# HEC index routing by Application Theme

A Splunk HEC destination sends every governance event to one index in Splunk Core. Since 4.31.0 a destination can also hold a map from Application Theme to index. An event whose `theme` is in the map goes to the mapped index; every other event goes to the destination's own index, as before. An empty map changes nothing.

The first use is the Client Value theme: `clientvalue=client_value` puts its events in the `client_value` index while the other themes stay where they are.

## Setting the map

There are three places to set it. All three take the same `theme=index` pairs.

| Where | How | Scope |
|---|---|---|
| Settings page | The **Index by theme** field on a HEC destination card: `clientvalue=client_value`, more pairs separated by commas | That destination |
| HEC API | `theme_index_map` on `POST /api/hec/destinations` and `PUT /api/hec/destinations/{id}`: an object, or the same text | That destination |
| Environment | `HEC_THEME_INDEX_MAP=clientvalue=client_value` in `.env` | Every governance destination |

An API example:

```
PUT /api/hec/destinations/{id}
{"theme_index_map": {"clientvalue": "client_value"}}
```

On a `PUT`, leaving `theme_index_map` out keeps the stored map. Sending `null`, `""` or `{}` clears it. The HEC routes need Settings access on a host with a Settings code (`docs/settings-code.md`).

### Which map wins

`HEC_THEME_INDEX_MAP` applies to every governance destination. A destination's own entry for a theme wins over the environment's entry for the same theme, because the destination is the more specific setting: a second Splunk stack may name the index differently.

The environment map is read when a forwarder starts, so a change to `.env` needs a restart. A change saved in Settings or through the API restarts the forwarders at once.

### What is accepted

- A theme key is the Application Theme key (`clientvalue`, `medadvice`, `financeadvice`): lowercase letters, digits, `_` and `-`. Keys are lower-cased when saved.
- An index is a Splunk index name: lowercase letters, digits, `_` and `-`, starting with a letter or a digit.
- A map holds at most 32 themes.

A bad entry saved through Settings or the API is refused with 422 and nothing is written, so a typo never becomes events Splunk rejects. A bad entry in `.env` or in a hand-edited settings file is skipped with one `hec_theme_index_map_invalid` warning in the log; the valid entries still apply, and events never stop flowing to the destination's own index.

The app does not create indexes. The index must exist in Splunk Core, and the HEC token must be allowed to write to it.

## Which events are routed

Routing reads the event's top-level `theme` field. The governance events a chat turn writes carry it. Audit and escalation events have no `theme` field, so they stay in the destination's own index whatever the map holds.

A theme that is not in the map, or an event with no theme, uses the destination's index. Only the index changes: source, sourcetype (and the per-event-type sourcetype map), host and the event body are the same as without a map.

## Batches

Splunk HEC stops reading a request at the first event it refuses. If one batch held events for two indexes and the token could not write to one of them, the events behind the refused one would be lost with it. So the forwarder splits each batch by index before it sends, one request per index. A refused index then costs only its own events, and the destination's sent and failed counts stay accurate.

With no map every event has the same index, so a batch is one request, as before.

## Test connection

**Test connection** (`POST /api/hec/destinations/{id}/test`) sends one test event to the destination's index, then one to each other index its map can route to, the environment map included. Each goes in its own request. The first refusal ends the test and its error names the index, for example `index client_value: HTTP 400: Incorrect index`. The reported latency is the total.

With no map the test is the single event it always was, and its error text is unchanged.

## PatchBot is not routed

PatchBot sends its own events through its own forwarder, built from its own settings (`PATCHBOT_HEC_INDEX`). That forwarder never reads `HEC_THEME_INDEX_MAP` and has no destination map, so PatchBot events stay in the PatchBot index.

## Where the code lives

| File | What it holds |
|---|---|
| `backend/hec/config.py` | `HECConfig.theme_index_map`, the parser (`parse_theme_index_map`), the environment map and `index_for`, which picks one event's index |
| `backend/hec/forwarder.py` | `_build_event` sets the index; `_split_by_index` splits a batch |
| `backend/hec/runtime.py` | Folds the environment map into each governance destination at start; `test_send` checks every index |
| `backend/routers/settings.py` | `HECDestinationWrite.theme_index_map` and its validation |
| `backend/settings_store.py` | The stored default, an empty map |
| `frontend/js/settings.js` | The **Index by theme** field |
| `backend/config.py`, `.env.example` | `HEC_THEME_INDEX_MAP` |
| `tests/test_hec_routing.py` | The checks |
