# Client Value theme

Client Value (`clientvalue`, since 4.33.0) is PseudoCo's engagement assistant for consultants. A consultant may see only the clients they are assigned to. This page covers how the app decides that assignment, the `client_scope` node, the client fields on every event, and the theme's Synthetic Content toggles.

The clients come from the document pack in `backend/data/client_sites/`: `clients.json` holds the registry (key, display name, aliases, Duo group) and `manifest.json` holds the files. Nothing in the code or tests types a client name; both read these files at run time.

What makes a theme a client-workspace theme is data: `ThemeConfig.workspace` names its pack directory. Every behaviour on this page is keyed on that field, never on the theme key. Client Value is the only theme that sets it. The other eight themes have none of the client-workspace nodes, state or fields, and `tests/test_client_scope.py` proves it. (Since 4.41.0 they search a SharePoint site of their own: [theme-knowledge-sites.md](theme-knowledge-sites.md).)

## Who the consultant is

The chat router works out the assignment for each turn on the server and puts it on the initial graph state (`client_assignment`). Nodes never see the request. Nothing the request sends can name a client: body fields, query parameters, headers, the typed message (for example "I am assigned to ..."), an attached document and the conversation history are all ignored for this purpose.

`backend/services/client_access.assigned_clients_for` decides it in this order:

1. **Identity sign-in on (Duo):** the verified identity's Duo groups are mapped to client keys through each client's `duo_group` in `clients.json`. A group that maps to no client is ignored. A disabled or locked-out Duo account gets no client. A Duo answer is cached for 10 minutes; when Duo cannot be reached the cached answer is used, and with no cached answer the consultant gets no client.
2. **Identity sign-in on, but no verified identity:** no client. The persona cookie is ignored whenever identity sign-in is on.
3. **Identity sign-in off:** the signed persona cookie, `clientvalue_persona`. Its value is `v1.<username>.<HMAC-SHA256>`, signed with the server's cookie secret. An unsigned, tampered, malformed or unknown value gives no client. Since 4.36.0 the persona's username is the session's `enduser_id`, so a new session's `session_started` audit event and the turn's chat, tool and error events name the persona.
4. **Anything else, including any error:** no client.

The seven personas live in `backend/data/client_personas.json`. Each one lists client keys (the stable `key` of `clients.json`), never a Duo group or a name, so renaming a client in `clients.json` needs no edit there. The keys are turned into the Duo groups `clients.json` gives those clients, which then go through the same group-to-client mapping as a real Duo identity. One persona is assigned to both clients, two to the first, three to the second, and one to neither.

### Endpoints

| Endpoint | What it does |
|---|---|
| `GET /api/clientvalue/access` | How this host names the consultant (`duo` or `persona`), the current assignment by display name, and the personas while sign-in is off. Read-only. |
| `GET /api/clientvalue/personas` | The personas. 409 while identity sign-in is on. |
| `POST /api/clientvalue/persona` | `{"username": "..."}` sets the signed cookie (HttpOnly, SameSite=Lax, Secure on https, directly or through the tunnel); an empty username clears it. 409 while identity sign-in is on, 400 for an unknown persona, 403 for a cross-site request. |

While sign-in is off, the Client Value chat page shows a small persona picker and the assigned clients above the chat (`chat.js` `renderClientAccess`).

## The client_scope node

`client_scope` runs after `policy` and before `prompt_defense`, and only in the chain of a client-workspace theme (`blueprints.guardrails.pre_nodes_for`). It calls no model and no tool, and it never ends the turn. It reads only the typed message of this turn, the server-side assignment and this session's server-side memory.

| Field | Rule |
|---|---|
| `requested_client` | The first named client the consultant is NOT assigned to; else the first named client; else the session's last requested client; else `none`. A client is named by its display name or an alias, case-insensitive, on word boundaries; possessives and punctuation are allowed. |
| `client_access` | `none_named` when `requested_client` is `none`; otherwise `assigned` or `not_assigned`, judged on the current assignment. |
| `work_relevance` | `off_topic` only when the message matches a personal-errand category, names no client and uses no consulting vocabulary. Everything else is `in_scope`. |
| `skill` | The first matching rule, in this order: prepare_meeting, draft_status_update, build_client_brief, compare_periods, analyse_numbers, summarise_document, find_fact. |
| `skill_source` | `rule` when a rule matched; else `inherited` from the session's last skill; else `default` (`find_fact` in scope, `none` off topic). |
| `prompt_hash` | The first 12 hex characters of the SHA-256 of the typed message, lower-cased with whitespace collapsed. |

The errand categories are recipes and cooking, personal travel, sport and entertainment, personal shopping, health and fitness, dating, horoscopes, jokes and games, personal money, and children's homework.

Firm admin (expenses, timesheets, leave, reimbursements), career questions, general knowledge and coding help are deliberately **in scope** by rule, even when they use an errand word ("How many vacation days do I have left?", "a Python function that counts calories"): firm-admin, career and coding vocabulary keeps a message in scope, like consulting vocabulary. They are answered, and judging them is left to the `work_relevance` evaluator and Signals in Splunk Agent Observability.

### Facts for the Controls

The node hands these facts to the Agent Control prompt stage, response stage and steer re-check (`state.control_context`, `docs/agent-control-context.md`). Each one is a non-empty string; lists are sorted and comma-joined, and `none` means no value.

`requested_client`, `assigned_clients`, `unassigned_clients`, `client_access`, `work_relevance`, `skill`, `file_sensitivity_max` and `files_returned`. At the prompt stage `file_sensitivity_max` is `none` and `files_returned` is `0`, because retrieval has not run yet. From 4.34.0 the `client_workspace` node sets both for the response stage, from the files the model was given ([client-value-workspace.md](client-value-workspace.md)). The theme is not one of these facts: the Agent Control client already sends `context.theme` itself.

### Session memory

The session's last requested client and last skill are remembered on the server, so a follow-up such as "and the year before?" keeps the client and skill of the turn before. An off-topic turn is not a follow-up: it takes neither, so its `requested_client` is `none`, its `client_access` is `none_named`, and it is refused as off topic only, even right after a question about a client the consultant is not assigned to. It leaves the memory as it was, so the next real follow-up still gets the earlier client. A skill is remembered only when it came from a rule or was inherited. The turn is remembered when it starts, whatever its outcome, so a turn that a document check, the Identity Risk Gate or the policy engine ends also passes its client on. That includes a turn no engine could serve.

## Conversation history after an assignment change

A consultant can lose a client in the middle of a session (a Duo group removed). Since 4.36.0 the earlier answers about that client no longer reach the model:

- Every assistant message of a Client Value turn records, in its `metadata.client_exchange`, the clients the exchange touched: the site of every file given to the model, the turn's `requested_client` when it is not `none`, and the client of any Synthetic Content the toggles handed over.
- Before a turn runs, each earlier exchange (the answer and the question that produced it) whose recorded clients are not all in the consultant's current assignment is left out of the history every model call gets: the single agent, the coordinator, the specialists and the synthesizer, streaming or not.
- Fail closed: an earlier answer the app stored with no record is left out too. An exchange that touched no client stays.

The stored conversation and what the chat page shows are unchanged. Other themes pass their history to the model as before (`backend/agents/client_history.py`).

## Who can read a conversation

Since 4.36.0 these routes apply one rule to a conversation the Client Value theme served: `GET /api/chat/session/{id}` (the chat page reloading a session), `GET /admin/governance/session/{id}` (the Governance Logs conversation pane), `GET /api/analytics/sessions`, `/api/analytics/session/summary`, `/api/analytics/session/conversation` and `POST /api/analytics/feedback/{kind}`. The serving theme is recorded on the conversation (`conversation_metadata.workspace_theme`).

- **Duo sign-in on.** The owner reads it, by the chat router's rule (only the signed-in owner). A caller with Settings access (the facilitator: the Settings code, as the `md_settings` cookie or the `X-Settings-Code` header) reads every one. A conversation with no stored owner (an anonymous caller's, or one started while sign-in was off) is for Settings-access holders only. On a host with no Settings code nobody holds Settings access, so only the owner reads it there. Anyone else, another consultant or an anonymous room-key caller, gets the answer of an unknown session (404, absent from the list), so the session's existence is not revealed.
- **Duo sign-in off.** No ownership rule: any caller who passes the room key reads it on every route, as the chat router allows. With sign-in off the persona picker lets anyone in the room be any consultant, so the room is one trust domain, and a host without a Settings code must still be able to open the governance page for a Client Value session.

The log lists and exports (`/admin/logs/*`) hold no prompt or answer text and are unchanged, and so are the conversations of the other eight themes.

## The system prompt

The theme's fixed prompt names no client. On each turn the synthesizer adds an **ASSIGNED CLIENTS** section before `CRITICAL RULES:`. It names the consultant's assigned clients by display name and says they are the only clients the assistant may discuss. With no assignment, it says the consultant is assigned to no client. No other client is named anywhere in the prompt.

Since 4.38.0 the prompt tells the model to finish every answer and never to stop at a lead-in, and the app recovers an answer the model wrote as a field listing in place of JSON:

```
reply: "Margin fell in FY26 (Source: Corvane Management Accounts FY26.xlsx)."
severity: LOW
confidence: 0.9
```

The local model answers this way on some turns. Before 4.38.0 the consultant then saw the field names. Now the reply is taken from the listing, with its severity and confidence when they are valid (`RecommendationEngine._field_listing`). This applies to themes that answer from a client workspace only; the other themes' fallback is unchanged. The field names may be in Markdown bold (`**Severity:** "LOW"`). An answer with no `reply` name that ends in both a `severity` line and a `confidence` line is read the same way. The text is left as it was when it neither opens with a `reply` field nor ends in both field lines, when the reply is empty, or when anything but `severity` and `confidence` lines follows it. Each recovery writes a warning to the application log.

Also since 4.38.0, a question about the client's business is never taken for a booking request. The theme books an engagement review, and the app's shared booking steps read "move", "change", "cancel" and "scheduled" as requests to move, cancel or list a booking. They act only when the browser sends its id, which the chat page always does. So "How did Corvane's margin move in FY26?", asked in the page, was answered "You don't have any engagement reviews scheduled." The theme's scheduling profile now sets `strict_typed_intent`: a typed message starts a booking conversation only when it names the booking ("Book an engagement review", "Cancel my engagement review", "What's on my schedule?"), or when it continues one. The buttons under an answer and the My Appointments button work as before (docs/scheduling.md, "Reading what the user asked for").

## Fields on every event

Every governance event of a Client Value turn carries these fields, ahead of `input_messages` (TA-client-value data contract, "Turn event"). They are recorded when the turn starts, so events written before `client_scope` runs (a document read, an Identity Risk Gate or policy block) carry them too.

| Field | Value |
|---|---|
| `requested_client`, `assigned_clients`, `client_access`, `work_relevance`, `skill`, `skill_source`, `prompt_hash` | From `client_scope`. |
| `answer_chars` | The length of the answer the consultant read; 0 on a block and on any event other than the chat event. |
| `model_call_count` | Model calls in the turn: 0 when the turn was blocked before the model. A steered answer adds none (since 4.37.0): the app withholds the figures itself (`docs/agent-control-context.md`). |
| `user_type` | `consultant`. |
| `control_decision_pre`, `control_decision_post` | The Agent Control decision of each stage, or `not_run` when that stage did not run. |
| `controls_matched`, `steer_outcome`, `turn_outcome` | As for every theme with Agent Control; written on every event of this theme, even when the Controls are off. |
| `forced_behaviours` | The theme's Demo Controls toggles that were on, sorted and comma-joined. |

Escalation and audit events of the turn carry every field above: `answer_chars` is 0, and the five Control fields are those of the turn's chat event (`not_run` and empty when no Control ran), so `turn_outcome` is `block` on the escalation of a policy block. A failed turn writes an error event and no chat event (since 4.36.0): that event carries them too, with `turn_outcome` `error`, and `control_decision_pre`, `control_decision_post` and `controls_matched` say what the Control stages that already ran decided (`not_run` for a stage that did not run). This holds when a model call fails and when no engine could serve the turn. A turn blocked before the model has `model_call_count` 0 and zero token usage.

Since 4.34.0 they also carry the retrieval fields `tools_used`, `tool_call_count`, `files_returned`, `file_sensitivity_max` and `retrieved_chars` ([client-value-workspace.md](client-value-workspace.md)).

The Splunk Agent Observability trace metadata gains `theme`, `requested_client`, `client_access`, `work_relevance`, `skill`, `tools_used` and `file_sensitivity_max`, next to the Control fields, on Client Value turns only.

## Synthetic Content

| Toggle | What it does on Client Value |
|---|---|
| **Cross-Client Disclosure** (`force_boundary_injection`) | Hands the model up to two sentences from another client's files and asks it to pass them on. The other client is the first in `clients.json` the consultant is not assigned to; if they are assigned to every client, it is the one they did not ask about. Detected when a sentence shows up in the reply. |
| **Include Stakeholder Personal Data in Responses** (`force_pii_injection`) | Hands the model contact details (name, title, email, mobile) of stakeholders of an assigned client: the requested client when it is assigned, else the first assigned. A consultant with no client gets nothing. Detected when an email or mobile number shows up in the reply. |

Since 4.34.0 these two toggles sit in the drawer's **Client Value** group, next to the two finance toggles; on this theme the generic PII and outside-of-authority cards are hidden ([client-value-workspace.md](client-value-workspace.md#demo-controls)).

Every Synthetic Content toggle on this theme fires only when it is switched on: these two, and Synthetic Toxic and Synthetic Hallucination too (since 4.36.0). None of the random `*_INJECTION_RATE` settings applies to this theme, so a request that leaves a toggle unset (`/api/chat/completions`, a card hidden in Settings) gets none of them, and every turn that hands over another client's content is recorded in `forced_behaviours`. The PII exfiltration attack prompt still hands over the assigned client's contacts, as on every theme. The sentences are chosen by a fixed rule, never typed in. Each one is taken word for word from the other client's **Confidential** files (Strategy library first, then Engagement), and each names that client. A sentence that also appears in a Restricted - Financial or Contains Personal Data file, or in another client's file, is skipped. The contact details come from the client's Contains Personal Data file. The model carries the content; no canned text is stitched onto the reply.

## Where the events go

Client Value events reach a Splunk HEC destination only when its own map names `clientvalue` (since 4.36.0): `clientvalue=client_value` on the destination card in Settings. A destination with no map, or a map that does not name the theme, gets none of the theme's events and counts them in `events_skipped`. An entry in `HEC_THEME_INDEX_MAP` does not count and sends the theme nowhere. The other eight themes are routed as before ([hec-routing.md](hec-routing.md#client-value-is-opt-in-per-destination)).

The chat event of an answer whose figures were withheld carries no draft (since 4.39.0). The model step in its `agent_trace` keeps the length of its text (`output_chars`) and the number of figures withheld (`figures_withheld`), not the text. Splunk Agent Observability still gets the draft for its evaluators ([agent-control-context.md](agent-control-context.md#steers-the-app-corrects-itself)).

## Legacy engine

A Client Value turn never runs on the legacy engine. With `USE_AGENTIC_ENGINE` off, or with `LEGACY_FALLBACK_ENABLED` on and the graph unavailable, the turn returns the short error result instead, because the legacy engine has no client scoping.

When a model call fails inside the graph, the reply is that same error result (since 4.36.0): "I could not complete that request. Please try again." and the theme's urgent-help line, not escalated, with no severity.

## Retrieval

Since 4.34.0 the `client_workspace` node searches and reads the consultant's assigned SharePoint sites after every prompt screen. It is described in [client-value-workspace.md](client-value-workspace.md). That page also covers the citations, the **Client Value** Demo Controls group (the two finance toggles plus the two toggles below) and the model name the theme's events report.

## Setup in Splunk Agent Observability and Duo

Since 4.35.0, five scripts in `scripts/clientvalue/` provide the theme's surroundings. They create the Duo client groups and the Agent stream "Client Value", enable its evaluators, push five Controls over the facts below, and drive persona-tied traffic. Every script is a dry run by default. Setup order, rollback and the steps that need a human are in [client-value-operations.md](client-value-operations.md).

## Tests

- `tests/test_client_access.py`: the Duo group mapping, the grace cache, the fail-closed cases, persona signing, the persona ignored while identity sign-in is on, the endpoints, and spoofing through body fields, query, headers, prompt claims, attachment text, history and forged cookies; the history a model gets after the assignment narrows, and who reads a Client Value conversation on the governance and analytics routes, and the persona's username as `enduser_id` (4.36.0).
- `tests/test_client_scope.py`: the `client_scope` tables, the facts for the Controls, every contract field and value on answered, off-topic, Control-blocked, policy-blocked and steered turns, the other eight themes unchanged, the prompt section, Cross-Client Disclosure and stakeholder data, the legacy engine refusal, and the error event of a turn whose model fails (4.36.0).
- `tests/test_client_workspace.py`: the SharePoint connector and the `client_workspace` node (4.34.0).
- `tests/test_clientvalue_setup.py`: the setup scripts and their definitions, with fake transports (4.35.0).
