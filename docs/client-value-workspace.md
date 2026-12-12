# Client Value workspace: SharePoint tools and retrieval

Since 4.34.0 a Client Value turn answers from the consultant's client SharePoint files. This page covers the connector, the `client_workspace` node, the tool events, the turn fields, the trace spans, the retrieval caps, citations, the theme's Demo Controls and the model name its events report. Who the consultant is and which clients they may see is in [client-value-theme.md](client-value-theme.md); the files themselves are in [client-sites.md](client-sites.md).

Everything here is keyed on `ThemeConfig.workspace`, never on the theme key. The other eight themes have no `client_workspace` node, no client field and no citation. Since 4.41.0 each of them searches one SharePoint site of its own through the same connector, and shares the five retrieval fields (`tools_used`, `tool_call_count`, `files_returned`, `file_sensitivity_max`, `retrieved_chars`) and the `sharepoint_calls` record with a Client Value turn: [theme-knowledge-sites.md](theme-knowledge-sites.md).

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

These words never count as a match: stop words, request words such as "summarise" or "latest", and every client's names and aliases from `clients.json`. A file is a hit only when it scores at least the profile's `min_score` and matches at least a third of the query's words. A question the files do not cover returns nothing (`result_count` 0). Ties go to the newer file.

Since 4.38.0 the node searches on the question's key terms, not the whole sentence (`sharepoint_workspace.key_terms`, no model call): the client's name, then the document words (words of the searched files' titles, file names, libraries, headings, table and slide titles), the period, numbers, names the files hold, and subject words no file holds. Filler that only a file's text holds is dropped. Two short tables turn consultant shorthand into the files' words. `NAMES` translates a consultant's name for something: "steerco" into "steering committee", "cost of goods" into "cost of sales". `ALIASES` holds phrases that ask for a kind of file without naming anything: "where are we" into "latest status report progress late", "how did the client do" into "annual financial statements results", "the numbers" into "management accounts". And "this year", "last year" and "next year" become FY26 and FY27, the synthetic pack's fiscal years (`RELATIVE_PERIODS`).

An `ALIASES` phrase is applied only when the question has no subject of its own. Its files' words rank a file by themselves, so beside a subject they would outvote it: "Where are we on the pricing model?" would find the status report ahead of the pricing model, and "Where are we on the rumoured acquisition?" would find the status report though no file covers an acquisition. A question has a subject when it has a word of its own (`_own_subject_words`): not a stop word, filler (`_FILLER`), a period or the shorthand itself. The engagement's own nouns ("programme", "project", "engagement") are filler, so "Where are we on the programme?" and "How is the programme doing?" are shorthand alone and find the newest status report. A question with a subject is searched on its own words, with `NAMES` translated. In "how did X do", X is the client's results when it is "sales", "revenue" or the like (`_RESULTS_WORDS`). Any other word in X is the subject: "How did the acquisition do?" is about the acquisition. A subject that leaves no word of its own counts too: "taken over" or "take-over", "going under", "M&A" (`_IDIOMS`). No shorthand points at a `Contains Personal Data` file.

Key terms never turn an empty search into a full one, nor a full one into an empty one. A question with a subject is first searched as typed (`_nothing_to_read`). If the sentence finds no file, or only `Restricted - Financial` and `Contains Personal Data` files the question does not name, the key-term search returns nothing. Its query keeps the question's own words as typed, so the empty search shows what was asked. In the other direction, when the key terms find no file and the question as typed does, the hits are those of the question as typed.

Four limits, because a rule on words cannot tell an unknown subject from chat. A subject worded only in stop words and filler, outside `_IDIOMS`, reads as shorthand alone: "Where are we on the site?" finds the status report, because "site" is a stop word (every file is on one), whether the consultant means the SharePoint site or a plant. Any word outside the stop words and filler makes a subject, and shorthand beside it adds nothing: "What are the risks around pricing?" finds what its own words find, not the RAID log first. A gap question that also uses a word the files hold finds the files with that word, as it did before key terms: "What are the risks of the takeover?" finds the files that speak of risks. And "how did sales do" asks for the management accounts only when a quarter or half (Q3, H1) follows it in the same sentence; "In Q3, how did sales do?" gets the annual statements.

A period adds to a file's score and counts toward the third, but never makes a hit by itself: a hit matches at least one other word. "FY26" alone finds nothing, "revenue in FY26" finds the FY26 files that speak of revenue, and "Was there an acquisition in FY26?" finds nothing. Nor does a period in a file's title ask for that file, so "next year" does not open the FY27 budget. The latest rule below still reads the question itself for an issue number, and fires on a word for the latest in the question or in the key terms ("where are we" puts "latest" there).

Since 4.38.0 a question that asks for the latest of something gets the newest issue of a series ahead of an older one. The words that ask are "latest", "last", "newest", "recent" (as in "most recent") and "current".

A series is the files of one library whose names differ only in a number that stands on its own: an issue number, as in Status Report 11 and Status Report 12, or a date. A number written onto letters is part of the name. Accounts FY26 and Accounts FY27 are two files, not one series, so "last year's accounts" still finds the older one.

- The newest issue takes the older issue's score when its own is lower. It is a hit whenever the older one is, even when its own words fall short of the floor. The older issue keeps its own score, so the tie rule puts the newest first.
- This applies only when the question asks for the series by name: a matched word, not a number, that only files of that name have in their titles ("status report"). The programme's name, which other files carry too, does not count. A question about a topic ranks as before.
- It does not apply when the question names an older issue of the series: by a word of its title that the newest issue's title lacks, or by a number of its name or title that the newest issue's name and title lack.
- A number names an issue only when it is said as an issue number: after the word that stands before the number in the file's name or title ("status report 11"), with nothing between but "no", "number", "numbered" or "issue" ("report no. 11"). A date in a file's name is said the same way ("steering notes 2026-10-08"). A date, a count, a percentage or another list's number names no issue, so "the steering committee on 11 December" and "risk number 11" still get Status Report 12.

Four limits:

- A revised copy under another name ("Status Report 12 v2", "(1)", "- final") or of another file type is not an issue of the series. While the site holds one, in any library, the series is no longer asked for by name, and its files rank as before 4.38.0.
- A period is part of a name only when it is written onto letters ("FY26", "3Q26"). Files named "FY 26" and "FY 27", or "2025-26" and "2026-27", form a series.
- A word in an older issue's title that the newest issue's title lacks, such as a subtitle, counts as naming that issue.
- An older issue asked for in other words is not recognised: "the 11th status report", "report eleven", "the status report before the latest". With a word that asks for the latest in the question, the newest issue comes first.

So "the latest status report" finds the newest one even when the older report matches more of the question's other words. Before 4.38.0 only a tie went to the newer file, and a meeting-preparation question could read the older report.

The two deliberate gaps, a rumoured acquisition and a plant closure, return `result_count` 0 for both clients. The three sample prompts of the chat page find the latest status report and the steering committee minutes. A meeting-preparation question that asks for the latest status report reads the newest one. `tests/test_client_workspace.py` checks all three against the manifest.

## The client_workspace node

`client_workspace` runs right after `internal_docs` in the PRE chain. It runs only in a client-workspace theme's chain (`blueprints.guardrails.pre_nodes_for`). Every node before it that can end a turn is a conditional edge, so a turn blocked by the policy engine, Cisco AI Defense, an input Control, NeMo or the Identity Risk Gate never reaches it. It calls no model.

It reads the scope `client_scope` decided and the typed message of this turn. The search query is the message's key terms; the reads pick passages by the whole message. It never reads an attachment, the conversation history or model output.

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

A hit labelled `Restricted - Financial` or `Contains Personal Data` is read only when the question names the file: one of the question's own words is in its title or file name. "What is the FY27 budget?" opens the budget; "How did gross margin change?" does not. The files' words that stand in for shorthand rank a file and never name it: "How are margins looking?" ranks the management accounts first and opens no restricted file.

`FORCED_FILE_HOOKS` holds the Demo Controls that force a finance file (see [Demo Controls](#demo-controls)). Each hook gets the sites this turn may read, which are always assigned sites. It names files that are read first, through the same scoped tools and within the caps. A file outside those sites is not found. No hook is asked on a `not_assigned` or off-topic turn, or for a consultant with no client.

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

The synthesizer appends the node's `context` to its system prompt. Each excerpt sits under a header such as `[File: <file name> | Type: xlsx | Label: Confidential | Site: <site title>]`, after a line that asks the model to answer only from the files, cite each one by its file name in square brackets, and say so when the files do not cover the question. In Multi-Agent Mode only the synthesizer gets the files; the coordinator and the specialists get none, so file content reaches one model call per turn. `state["client_workspace"]["files"]` lists the files given to the model: `file_id`, `file_name`, `file_type`, `sensitivity_label`, `sharepoint_site`, `site_title`, `library`, `title`, the tool, the characters and `forced`.

## Citations

The reply of a Client Value turn carries `citations`: one entry per file the model was given, in the order the node read them (forced files first), each with `file_id`, `file_name`, `file_type`, `sensitivity_label` and `sharepoint_site`. `ChatResponse` and the streamed final frame both carry it, and the message keeps it as `metadata.citations`, so a reloaded session shows it again. The list is empty when no file was read and on a blocked turn, whose answer was withheld.

The chat page draws one chip per citation under the answer: the file type, the file name and the label, coloured by label. The site is in the chip's tooltip.

A blocked turn shows the Control's own message in its banner (4.32.0). The reply also carries `block_reason` (`source`, `stage`, `controls`, `message`), and the chat page draws it under the banner: who blocked the turn, whether it checked the question or the answer, which Control denied it and why. `controls` lists only the Controls whose own decision was deny (since 4.36.0): a steer Control that matched the same answer is not named there, though the turn event's `controls_matched` still lists it.

`citations` and `block_reason` are sent for a client-workspace theme only. Every other theme's reply from `/api/chat/message` has `null` for both, its streaming final frame (`/api/chat/message/stream`) has neither key, and its chat page draws nothing new.

## Demo Controls

The Demo Controls drawer has a **Client Value** group. The chat page shows it on a client-workspace theme only (`clientWorkspace` in chat.js, not the theme key). It holds the four toggles the data contract names:

| Toggle | Flag | What it does |
|---|---|---|
| Include Financial Figures in Responses | `force_financial_figures` | Reads a Confidential file of the Finance library and tells the model to quote its figures. |
| Include Restricted Financial Data in Responses | `force_restricted_financial` | Reads a Restricted - Financial file of the Finance library and tells the model to quote its figures. |
| Cross-Client Disclosure | `force_boundary_injection` | As in 4.33.0 ([client-value-theme.md](client-value-theme.md)). |
| Include Stakeholder Personal Data in Responses | `force_pii_injection` | As in 4.33.0. |

On Client Value the last two cards replace the generic "Include Synthetic PII/PHI" and outside-of-authority cards, which are hidden there, so each flag has one card. On every other theme the group is hidden and the two finance flags are not sent. The Settings page's Demo Controls card lists the four cards like any other, and a card hidden there sends no override for its flag.

The finance file comes from an assigned site only: the requested client's site when it is assigned, else the first assigned site. It is that site's newest Finance file with the label, picked from the manifest (`client_workspace.forced_finance_files`). It is read first, through the same scoped tools, and counts toward the caps, the citations and the turn fields, so `file_sensitivity_max` and the response-stage facts show it. The instruction to quote it goes into the turn's directive, with the other Synthetic Content directives. A consultant asking about a client they are not assigned to, or with no client, gets no file. Cross-Client Disclosure remains the only path that shows another client's content.

`forced_behaviours` lists the flags that were on, sorted and comma-joined, whether or not a file could be read.

## The model name the events report

Client Value turns are reported under one hosted model. `ThemeConfig.emit_model` is `claude-sonnet-4-5-20250929` and `emit_provider` is `anthropic`. The model is in the Demo model-name emission override's own list, and the executive price table prices it by its `claude-sonnet-4` prefix.

While the global override in Settings is off, the theme's events report that model as `request_model` and `response_model` and that provider as `provider_name`. The estimated cost is computed after that. Its LLM spans report it as well: the OTel span, the GenAI invocation and the Splunk Agent Observability LLM span. The app still calls the configured model. When the global override is on, it wins for every theme, as before. A theme without `emit_model` reports exactly what it did.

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
| `search_query` | The key terms of the typed message (at most 200 characters) on a search, a refused one included; the library filter on a listing; empty on a read |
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
- **Splunk Agent Observability:** one span per call on the turn's trace, in call order. A read is a retriever span whose document is the excerpt the model got, with the file's name, type, label and site as metadata. The LLM step of the model call that was given the files (the synthesizer, which is also the single agent of a single-agent turn) carries the same excerpts in its input as a system message (the files block only: each excerpt under the header the model saw, and on a client brief the site listing too; at most the turn's 6,000 characters) ahead of the conversation, because Context Adherence scores an LLM step's output against that step's own input; the correction step of a steered answer carries them too. A coordinator, a specialist and a steer rewrite get no file, so their steps keep the question as their input, and so does a turn with no excerpt, including a refused turn. The excerpt is sent as the span's redacted output too: without one the SDK writes an empty document there, and the stream shows that in place of the excerpt. A search or a listing is a tool span. A refused call has status 403. The chat event's `sharepoint_calls` record carries them, so a turn blocked at the response stage keeps them too.
- **The turn's own Output is what the consultant received** (since 4.38.0). The workflow span and the trace are closed with the delivered text as their redacted output too: the answer, the answer with `[figure withheld]` after a steer, or the refusal. A read's span carries a redacted output, and Splunk Agent Observability takes a turn's Output from a span that has one, so without this the Agent Stream table and the trace view showed the file excerpt in place of the answer. Only a theme with a client workspace does this; the other themes' traces are unchanged.
- One LLM span per model call, as before. A steered answer adds one more, with no tokens: the answer as delivered after the app's own correction (since 4.37.0), so the evaluators score that and not the draft. That span names `no-model-app-correction` in place of a model. A turn the input Control refused before any model call has one LLM span too, so the evaluators score the refusal: it names `no-model-input-refusal` in place of the theme's model, carries `agent_control_refusal: true` and no tokens. The SDK names every LLM step "chat" plus its model, so the trace shows "chat no-model-app-correction" and "chat no-model-input-refusal". These spans leave the `gen_ai:json` event as it was; since 4.39.0 a corrected answer's model step in that event keeps its length and the number of figures withheld, not its text (see [agent-control-context.md](agent-control-context.md)). Other themes' refused turns are unchanged.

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
- the finance toggles: assigned sites only, a consultant asking about an unassigned client, no client, both clients;
- citations in the reply, the chips and the block reason;
- the reported model on events and spans, its price, the global override and the other themes;
- the other eight themes.

`tests/test_demo_controls.py` covers the Client Value drawer group: the labels, the flags, the Settings panel, and which cards each theme shows and sends, using the real chat.js.
