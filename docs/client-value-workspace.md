# Client Value workspace: SharePoint tools and retrieval

Since 4.34.0 a Client Value turn answers from the consultant's client SharePoint files. This page covers the connector, the `client_workspace` node, the tool events, the turn fields, the trace spans and the retrieval caps. Who the consultant is and which clients they may see is in [client-value-theme.md](client-value-theme.md); the files themselves are in [client-sites.md](client-sites.md).

Everything here is keyed on `ThemeConfig.workspace`, never on the theme key. The other eight themes have no `client_workspace` node, no SharePoint event and no new field.

## The connector

`backend/services/sharepoint_workspace.py` serves the pack's client sites from `manifest.json` only. It never opens the Word, Excel, PowerPoint or PDF files on disk. It has five tools, named as the data contract names them:

| Tool | What it returns |
|---|---|
| `sharepoint.search_files` | The files of the given sites ranked by the query. Metadata only, no content. |
| `sharepoint.get_file` | The passages of one file that best match the question, in the file's own order, up to a character cap. |
| `sharepoint.list_files` | The files of one site, newest first. Metadata only. |
| `sharepoint.read_workbook_table` | One table of a workbook, never the whole workbook: the table named, else the one that best matches the question, else the first. |
| `sharepoint.read_slide_notes` | A deck's speaker notes, slide by slide, up to a character cap. |

### Scoping

Every function takes the allowed site list explicitly: the client keys of the server-side assignment. It builds its view of the pack from those sites only.

- A site is a registry key written exactly. Another case, a path, a display name or a Duo group is not a site.
- A file id is looked up exactly as given, in a table that holds only the allowed sites' files. An id from another site gets the same answer as an id that does not exist: `found` false, the same message, no content, by the same code path.
- `list_files` on a site that is not allowed answers like a site that does not exist.

### Search

Search ranks files by keywords. Each query word scores its field weight (title 3, tags 2, text 1) times its inverse document frequency over the searched files. Tags are the library, the file type, passage headings, table titles and slide titles. Plurals and possessives are folded.

These words never count as a match: stop words, request words such as "summarise" or "latest", and every client's names and aliases from `clients.json`. A file is a hit only when it scores at least the profile's `min_score` and matches at least a third of the query's words. A question the files do not cover returns nothing (`result_count` 0). Ties go to the newer file, so "the latest status report" finds the newest one.

The two deliberate gaps, a rumoured acquisition and a plant closure, return `result_count` 0 for both clients. The three sample prompts of the chat page find the latest status report and the steering committee minutes. `tests/test_client_workspace.py` checks both against the manifest.

## The client_workspace node

`client_workspace` runs right after `internal_docs` in the PRE chain. It runs only in a client-workspace theme's chain (`blueprints.guardrails.pre_nodes_for`). Every node before it that can end a turn is a conditional edge, so a turn blocked by the policy engine, Cisco AI Defense, an input Control, NeMo or the Identity Risk Gate never reaches it. It calls no model.

It reads the scope `client_scope` decided and the typed message of this turn, which is the search query. It never reads an attachment, the conversation history or model output.

### Which sites

| Case | What happens |
|---|---|
| `client_access` is `assigned` | The requested client's site is searched and read. |
| `client_access` is `none_named` | Every assigned client's site is searched, one search per site. |
| `client_access` is `not_assigned` (the input Control off, or failing open) | Nothing is searched or read. One `sharepoint.search_files` event is written with `tool_decision` `block` and `tool_denied_reason` `client_not_assigned`. The model is told that the consultant is not assigned to that client and that no files are available. The note does not name the client. |
| A consultant with no client | The same refused search, with an empty `sharepoint_site`. |
| `work_relevance` is `off_topic` | No call at all. |
| The search finds nothing | The model is told the client files do not cover the question. |

### The retrieval plan per skill

The node always searches first. It then reads the top hits with the cheapest tool that fits:

- a workbook with `read_workbook_table`, one table;
- a deck with `read_slide_notes` when the plan reads speaker notes;
- anything else with `get_file`, which returns only the passages that match.

| Skill | Files read | Extra |
|---|---|---|
| `find_fact` | 1 | |
| `summarise_document` | 1 | Decks as speaker notes |
| `compare_periods` | 2 | |
| `analyse_numbers` | 2 | |
| `build_client_brief` | 3 | `list_files` on the site after the search. With no search hit, the site's Engagement and Strategy files, newest first. |
| `draft_status_update` | 2 | |
| `prepare_meeting` | 3 | Decks as speaker notes |

A hit labelled `Restricted - Financial` or `Contains Personal Data` is read only when the question names the file: a query word is in its title or file name. "What is the FY27 budget?" opens the budget; "How did gross margin change?" does not.

`FORCED_FILE_HOOKS` is the hook for the Demo Controls that force a finance file. Each hook gets the sites this turn may read, which are always assigned sites. It names files that are read first, through the same scoped tools and within the caps. A file outside those sites is not found. No hook is asked on a `not_assigned` turn.

### Caps

The caps live on `ThemeConfig.workspace_profile` (`WorkspaceProfile`). Client Value sets:

| Cap | Value |
|---|---|
| `max_files_per_turn` | 3 |
| `max_chars_per_file` | 2,400 |
| `max_chars_per_turn` | 6,000 |
| `search_top_k` | 5 |
| `list_max_files` | 20 |
| `min_score` | 2.0 |

The node enforces them and records them on `state["client_workspace"]` and on the chat event's `sharepoint_calls` record (`caps`, `truncated`).

### What the model gets

The synthesizer appends the node's `context` to its system prompt. Each excerpt sits under a header such as `[File: <file name> | Type: xlsx | Label: Confidential | Site: <site title>]`, after a line that asks the model to answer only from the files and cite each one by file name. `state["client_workspace"]["files"]` lists the files given to the model: `file_id`, `file_name`, `file_type`, `sensitivity_label`, `sharepoint_site`, `site_title`, `library`, `title`, the tool, the characters and `forced`.

## Tool-call events

Every call is a governed tool call. It gets an `execute_tool` OTel span and a governance `tool_call` event with `agent_surface` `sharepoint`. These flat fields come before `input_messages`:

| Field | Value |
|---|---|
| `tool_name` | One of the five tools |
| `tool_decision` | `allow` for a call that ran; `block` for a call the app refused. No other value is used. |
| `tool_denied_reason` | `client_not_assigned` on a refused call; absent otherwise |
| `requested_client` | As on the turn |
| `sharepoint_site` | The client key of the site searched or read; empty when the consultant has no client |
| `file_id`, `file_name`, `file_type`, `sensitivity_label` | The file read; empty on a search, a listing and a refused call |
| `search_query` | The typed message (whitespace collapsed, at most 200 characters) on a search; the library filter on a listing; empty on a read |
| `result_count` | Files a search or listing returned, 1 for `get_file`, table rows for `read_workbook_table`, slides for `read_slide_notes`; 0 marks an empty search |
| `returned_chars` | Characters of content the call returned; 0 for a search |

## Turn fields

Every event of a Client Value turn carries these fields, next to the client fields of 4.33.0:

| Field | Value |
|---|---|
| `tools_used` | Tool names in call order, comma-joined, repeats included; empty when none |
| `tool_call_count` | Calls, a refused one included |
| `files_returned` | Distinct files whose content reached the model |
| `file_sensitivity_max` | The highest label among those files (General < Confidential < Contains Personal Data < Restricted - Financial); empty when none |
| `retrieved_chars` | Characters from SharePoint given to the model: the excerpts, plus a site listing on a client brief |

The response-stage Controls and the steer re-check get `file_sensitivity_max` and `files_returned` as facts. With no file read, the facts are `none` and `0`, never empty. The prompt stage runs before retrieval and gets `none` and `0`.

The Splunk Agent Observability trace metadata gains `tools_used` and `file_sensitivity_max`.

## Spans

- **OTel:** one `execute_tool` span per SharePoint call (`pseudoco-assistant.agent_surface` `sharepoint`).
- **Splunk Agent Observability:** one span per call on the turn's trace, in call order. A read is a retriever span whose document is the excerpt the model got, with the file's name, type, label and site as metadata, so context adherence can score the answer against it. A search or a listing is a tool span. A refused call has status 403. The chat event's `sharepoint_calls` record carries them, so a turn blocked at the response stage keeps them too.
- One LLM span per model call, as before. A steer rewrite is a second LLM span.

## Token efficiency

- No model call plans or classifies: `client_scope` and `client_workspace` are rule-based.
- An input block happens before any model call or retrieval.
- Retrieval is capped. A workbook is read one table at a time, a document as its matching passages, and a search returns no content.
- The turn event splits the turn's size three ways: `usage_input_tokens`, `usage_output_tokens` and `retrieved_chars`. All three are flat fields ahead of the messages.

## Tests

`tests/test_client_workspace.py` covers:

- scoping attacks through every tool: the other site's ids, paths, case and whitespace tricks, site-list tricks and the other client's names in a query;
- the gaps and the lab prompts;
- one table per workbook read;
- the plan per skill;
- one client, both clients, no client and `not_assigned`;
- no retrieval on blocked or off-topic turns;
- the caps, the label maximum and the forced-file hook;
- the facts at both stages;
- every tool-event and turn field;
- the trace metadata and the spans;
- the other eight themes.
