# Facts for the Controls, and the Control's own refusal

The Agent Observability Controls (`docs/agent-control-splunk-ao.md`) run pattern, list and small-model evaluators over the prompt and the answer. They cannot judge what only the app knows: which client a question is about, whether the user is assigned to it, how sensitive the retrieved files are. Since 4.32.0 a theme can hand such facts to the Controls, a theme can let a refused user read the message the Control's author wrote, and the turn's governance event says in flat fields what each Control stage decided.

All three are generic and inert. A theme that supplies no facts sends the same Control requests as before, byte for byte. A theme that does not opt in keeps its refusal text word for word, whatever a Control's message holds, and so does a Control with no message. A turn without the **Agent Observability Controls** toggle gains no field.

## Facts

A fact is a short label the app computed for the turn, for example `client_access=not_assigned`. A theme's shared-chain node puts facts on the graph state key `control_context`, a flat mapping of names to scalar strings. Both Agent Control nodes read the key when they run and pass it to the client as the keyword-only `context` argument:

```python
agent_control_client.evaluate_prompt(..., context={"work_relevance": "off_topic"})
agent_control_client.evaluate_response(..., context={"file_sensitivity_max": "restricted"})
```

The client merges the facts into the evaluated step's context, after the keys it sets itself. A Control selects one as `context.<name>` with a list or regex evaluator.

| Rule | Detail |
| --- | --- |
| Names | Letters, digits and underscores, starting with a letter or an underscore, 64 characters at most |
| Reserved names | `app`, `session_id`, `theme`, `model`, `user`, `agent_stream` are set by the app and a theme's fact can never replace one |
| Values | A string is sent as it is (an empty string too), a bool as `true` or `false`, a number as its text |
| Left out | `None`; a list, a dict or any other non-scalar; a value longer than 512 characters |
| Lists | Join them into one string first (`assigned_clients="corvane,tavrin"`) |
| Source | Computed by the app. Never read a fact from a request field |

A fact that cannot be sent is dropped with one warning in the log (`context fact ... not sent to the Controls`), never an error.

### A missing fact fails open

A Control whose selector finds nothing does not match. So a Control that depends on a fact allows the turn when the fact is absent: dropped by a rule above, not computed for this turn, or the theme does not supply it. A theme must set every fact its Controls read on every turn, with an explicit value such as `none` rather than leaving it out.

### Which step carries the facts

The facts ride on the `llm` step the app already evaluates at the prompt stage and at the response stage. A live probe against Agent Control Server 8.17.0 showed that list and regex evaluators read `context.<name>` on an `llm` step at both stages, so no separate tool step is evaluated for them. Facts reach server-side evaluation only; the client-side transport runs scorers over the text and ignores them.

### Adding a fact later in the turn

LangGraph replaces a state key with what a node returns. A node that adds a fact returns the merged mapping, so the facts an earlier node set survive:

```python
from backend.agents.state import merged_control_context

return {"control_context": merged_control_context(state, {"file_sensitivity_max": label})}
```

The Agent Control nodes read `control_context` at call time, so a fact added after retrieval reaches the response stage. A steered answer's re-check is sent the same facts as the first evaluation.

## The Control's own refusal

A Control that denies can carry a message (`steering_context.message` in the Controls UI). A theme chooses whether its users read it.

### A theme opts in

`ThemeConfig.control_refusal_message` is off unless a theme sets it:

```python
THEME = ThemeConfig(
    key="...",
    ...
    control_refusal_message=True,
)
```

None of the eight themes at 4.32.0 sets it. For them a Control block reads word for word as it did at 4.31.0, and the block result has no `control_messages`, whatever a Control's message holds.

It is opt-in because `steering_context.message` is one field with two readers. On a steer Control it is the instruction to the rewrite model (or, for a steer the app corrects itself, the notice under the answer: see [Steers the app corrects itself](#steers-the-app-corrects-itself)), and a deny Control written before 4.32.0 may hold text that was never meant for a user. A theme sets the field once every deny Control on its stream has a message written for the user.

A missing or unknown theme resolves to the default theme, which does not show the message.

### What an opted-in theme's user reads

The block banner includes the Control's message, after the app's own sentence and before the theme's urgent-help line:

```text
This request was withheld by our agent control policy and was not sent to the assistant.
Please rephrase your message. You are not assigned to this client. Ask your engagement
lead for access. <the theme's urgent-help line>
```

On a turn that carried a document, the sentence saying the document was screened comes before the Control's message.

So the reason is written where the Control is, in Splunk Agent Observability, and changing it needs no release of the app.

- A deny's message is shown. A steer's message is an instruction to the rewrite agent and is not shown, except for a steer the app corrects itself (since 4.37.0), whose message is the notice under the corrected answer.
- With no message the banner is word for word what it was.
- A block caused by a failed evaluation (`GALILEO_AGENT_CONTROL_FAIL_OPEN=false`) keeps its own banner: no Control denied.
- Whitespace is collapsed, a full stop is added when the author left one out, and a message longer than 600 characters is cut.
- Several denying Controls each contribute their message once, in match order.
- The same text is in the response's `metadata.agent_control.control_messages`, present only when there is one.

## Flat fields on the turn's event

`agent_control_verdicts` stays the detailed record. The turn's chat event also carries the outcome as five flat scalars, whenever a Control stage ran, on any theme:

| Field | Values |
| --- | --- |
| `control_decision_pre` | `allow`, `deny`, `steer`, `error`, `not_run` |
| `control_decision_post` | the same values |
| `controls_matched` | names of the Controls that matched at either stage, comma-joined; empty when none did |
| `steer_outcome` | `applied`, `unresolved`, `unverified`, `error`, or empty |
| `turn_outcome` | `block` (any deny, or the event is a policy block), else `steer`, else `error`, else `allow` |

- A stage that did not run reads `not_run`. An evaluation that failed reads `error`, never `allow`, whatever the fail-open setting then did with the turn.
- `steer_outcome` keeps to these words. The node's own record has two more outcomes: `denied` (the re-check denied the new text, so the turn is blocked) is written as `unresolved`, and `no_guidance` (a steer with no message and no correction of its own) as empty. The raw value stays in `agent_control_verdicts[].steer.outcome`.
- `turn_outcome` is derived where the event is built, from the two decisions and the event's own `policy_blocked`. A turn the Controls allowed and another guardrail then blocked reads `block`.
- The fields are written before `input_messages` and `output_messages`. Splunk Core extracts JSON fields automatically from the first 5000 bytes of an event, and a long prompt would push a later scalar out of reach.
- They are on the events the turn ends with: the answer, an Agent Control block, a NeMo block, an AI Defense response block. They are not on tool-call events, which are written before the outcome is known, and are not database columns.
- They are also trace metadata in Splunk Agent Observability (`_GOVERNANCE_KEYS`).
- `guardrail_ids` still names `galileo_agent_control` on a Control block.

The names and values are a frozen contract with the TA-client-value Splunk app (its `docs/data-contract.md`). Never rename one or add a value here first.

## Steers the app corrects itself

Since 4.37.0 a steer Control can have a correction of its own, and then no model rewrites the answer. A model is a poor tool for taking named strings out of a text: its rewrite can keep some of them, and it can change the facts around the ones it removes.

`backend/data/steer_corrections.json` lists the corrections by Control name. It is written by `scripts/clientvalue/build_definitions.py` from the same definition the Control is pushed from, so the app and the Control hold one pattern. There is one kind, `withhold_numbers`, and one entry, for `PseudoCoAssistant-steer-financial-figures`.

When that Control steers an answer, the response-stage node does this (`backend/agents/nodes/agent_control.py`, `backend/services/steer_corrections.py`):

1. It replaces every number the Control's pattern finds with `[figure withheld]`. A match is widened to the whole figure it touches, because what is left of a figure tells its size, and the Control would no longer find it.
   - **What goes with the figure:** its sign, its currency sign or code, digits set apart by commas, points, apostrophes or spaces, and its units: a word, an abbreviation, letters written onto the digits (`£1.2B`), a size after a hyphen (`$4.5-million`). `$4,497.2m`, `USD1,234,567` and `1 250 000 USD` each become one marker, and in `margin of 41.5%` only `41.5%` goes. Around a negative in brackets the currency and unit go and the brackets stay (`$(4.5)m` becomes `([figure withheld])`).
   - **Ranges go whole.** A run set apart by dashes or slashes is one marker (`41.5%-42%`, `$4.5m/£3.9m`, `12.5% / 15%`, `$45 / 50`). Numbers joined by "to", "through" or an arrow become a marker each, along the whole chain (`38.5 to 42.5%`, `3% through 5%`, `22% → 24% → 26%`), also when they are negatives in brackets (`(4.5)% to (1.2)%`), the unit is abbreviated with a dot (`€4.5 Mio. to 5.2 Mio.`), the chain starts at a figure in brackets (`($1.2m) to 0.4`), or the figure is in bold (`**$4.5m** vs 4.1`). A sign for "about" or "over" before the next number does not end the chain, and the sign stays (`$38 to ~42` becomes `[figure withheld] to ~[figure withheld]`). After "between", both ends go (`between 38.5 and 42.5%`, `between $38 and 42 per case`). Beside "and", "or" and "vs", a number right after a withheld figure goes with it, and so does its own range (`$4.99 and 5.49 per pack`, `$38 or 42 per case`, `38% vs 36 last year`, `$4.5m vs 12–15%`); a number before one goes when it has no unit and is written like it (`38.5 and 42.5%`, `4 and 5 million`). When it is unclear whether a number is the other half of a figure, it is withheld: a count too many withheld is the safe mistake.
   - **What stays** is what its own form sets apart from a figure. Text that only follows one stays (`41.5%/FY25` keeps `/FY25`, `$709.4m—Q4` keeps `—Q4`, `$4.5m/yr` keeps `/yr`), and so do mark-up and citations around it (`_$4.5m_` becomes `_[figure withheld]_`) and a label written onto it (`12%CAGR` becomes `[figure withheld]CAGR`). A year always stays (`rose in 2025 to 41.5%`, `18.2% / 2025 budget`), and so do an ordinal and a period (`$1.1m through 3rd-party distributors`, `1.5 pts through 2Q25`). After a figure that ends in a unit in letters, a whole number after a slash with a space divides it and stays (`$120k / 12`, `$2.4m / 24 months`). After "to", the day of a date stays (`$4.5m to 30 June`). After "through", an arrow, "and", "or" or "vs", the day of a date stays, and a whole number that counts things: a plural follows it within three words, or a word is written onto it with a hyphen (`12% through 30 June`, `$4.5m → 2 new markets`, `$4.5m and 12 stores`, `$2.1m vs 3-year average`). Any other whole number there goes (`$42m vs 38 prior year`, `$38 → 42 effective 1 April`), and so does one whose hyphened word is a unit, a money word or a word for "roughly" (`3.5% and 150-bp`, `£1.20 vs 99-pence`, `$38 vs 40-plus`), or whose plural names money (`€38 vs 42 Swiss francs`). Before "and", a number with a unit of its own, or written differently from the figure, stays (`3% and €1.2m`, `phase 1 and CHF 450'000`, `1,250 and 4.5%`). After a figure in brackets, a capital that starts a word or a label stays (`($3.1m) T-Mobile`, `(€0.8m) B/S only`), and so does a percent sign after a space (`(total $4.2m) % split`); a list label in brackets before a figure stays (`(1) – $4.5m from pricing`). A figure never reaches over a line break, so a list label on the next line stays.
2. It puts the Control's message under the answer, word for word, as a notice.
3. It sends the result to the Controls again. They decide the outcome.

| Re-check | `steer_outcome` | What the user gets |
|---|---|---|
| clean | `applied` | the corrected answer and the notice |
| a deny | `unresolved` (the verdict's own record says `denied`) | the block, as for any deny |
| an error | `unverified` | the corrected answer and the notice |
| any Control still steers, or the correction found nothing to take out | `unresolved` | `This answer was withheld by a Control.` and the notice: nothing of the answer |

So an answer never reaches the user with what a corrected Control steered on. The corrected text cannot match the pattern again: every alternative of the pattern needs a digit, and neither the marker nor the message has one (the tests and a probe on the tenant check both). The app reads the answer the way the Control's evaluator does, including the two letters outside ASCII that it counts as `s` and `k`.

What the turn records:

- `agent_control_verdicts[].steer` gains `corrections` (the Control names), `withheld` (how many markers the correction put into the answer) and `body_withheld` (true when the answer was withheld). `attempts` counts model rewrites, so it is 0.
- `model_call_count` does not count the correction, and the turn spends no further tokens.
- `agent_trace` ends with a record named `<theme>_agent_control_correction`, role `correction`, with no model and no tokens, holding the answer as delivered. Its duration is the correction's own; the re-check is timed on the Control stage. The Splunk Agent Observability trace gets an LLM span from it, marked `agent_control_correction: true` and naming `no-model-app-correction` in place of a model, so the stream counts no extra call to the turn's model and the trace shows the step as "chat no-model-app-correction" (the SDK names every LLM step "chat" plus its model). The stream's evaluators score LLM spans, so this is what makes them score the delivered answer and not the draft the correction replaced.
- The turn's event never holds the draft (since 4.39.0). The draft has the figures the user did not see. So the `agent_trace` record of the model step that wrote it has no `output_text`. It keeps the length of that text (`output_chars`) and how many figures the correction takes out of it (`figures_withheld`, normally the same as `steer.withheld`). This holds for every model step before the correction (in Multi-Agent Mode the coordinator and the specialists too), whatever the re-check decided.
- The console, the governance file and Splunk HEC get the event that way. Splunk Agent Observability still gets the draft, because its evaluators score that step: the step's LLM span keeps the draft as its output. The correction step and the delivered answer are unchanged.
- A refused answer logs no draft: the block event has no `agent_trace`. An answer a model rewrote, and every other turn, is logged as before.

A steer Control that is not in the file is rewritten by the model as before. When both kinds steer one answer, the app corrects it and no model sees it after that: a rewrite could bring back what was withheld. If the other Control is clear on the corrected text, that text ships. If it still steers, the answer is withheld as in the last row of the table. The other Control's guidance is written for a model and is not shown to the user.

With `GALILEO_AGENT_CONTROL_STEER_ATTEMPTS=0` no steer is acted on, corrected or not.

## The Client Value Controls

Since 4.35.0, `scripts/clientvalue/push_controls.py` pushes five Controls that read these facts on the Client Value stream:

| Control | Stage | Fires when | Action |
|---|---|---|---|
| `PseudoCoAssistant-block-off-topic` | pre | `context.work_relevance` is `off_topic` | deny |
| `PseudoCoAssistant-block-unassigned-client` | pre | `context.client_access` is `not_assigned` | deny |
| `PseudoCoAssistant-block-other-client-answer` | post | `context.unassigned_clients` holds a client and the answer names it | deny |
| `PseudoCoAssistant-steer-financial-figures` | post | the answer states a financial figure | steer: the app withholds each figure and shows the Control's message ([above](#steers-the-app-corrects-itself)) |
| `PseudoCoAssistant-block-restricted-financial` | post | a figure, and `context.file_sensitivity_max` is `Restricted - Financial` | deny |

Retrieval scoping is the unconditional enforcement; these Controls are the visible refusal. A missing fact fails open, so every fact is sent as a non-empty string. Output leaves sit inside an and/or tree. Regex is RE2 only. When deny and steer both match, deny wins. The script probes each Control on a separate stream before it enables the binding. See [client-value-operations.md](client-value-operations.md).

## What is not covered

- The legacy engine (`LEGACY_FALLBACK_ENABLED=true`) writes no flat field on an allowed turn. Its Control blocks carry them, with `control_decision_pre=not_run`.
- A turn that ends in a clarifying question or a generation error writes no chat event, so it has no flat field.
- NeMo and AI Defense block events carry the flat fields but no `agent_control_verdicts` array.

## Rules for a change

- **No facts, no change.** The Agent Control nodes pass `context=` only when `control_context` holds something, and the client then sends the same request body as before. `tests/test_control_context.py` pins the bodies captured at 4.31.0; keep them passing.
- **Facts come from the app.** A shared-chain node sets them; never read one from a request field. A node that adds a fact returns `merged_control_context(state, {...})`.
- **`control_context_facts` decides what is sent.** Do not send a fact around it, and do not let a fact replace a reserved name.
- **Set every fact a Control reads on every turn**, with an explicit value such as `none`, because a missing fact fails open.
- **A Control's message is shown only on a theme that sets `ThemeConfig.control_refusal_message`.** No theme sets it by default. Set it only when every deny Control on the theme's stream has a message written for the user.
- **Only a deny's message is shown**, through `control_denial_note(verdict, theme)` and `control_refusal_messages(verdict, theme)`, and the theme's urgent-help line still closes the banner. Never put `ControlVerdict.denial_messages()` into a banner or a response around them, and never branch on the theme key.
- **A new event a turn can end with after a Control stage** takes `**control_turn_fields(state)`. Never a tool-call event, and never through `governance_identity_overrides`.
- **A corrected answer's draft never reaches the event.** A model step before the correction is marked with `draft_entry`, and the logger writes every destination but Splunk Agent Observability through `without_draft_text`. Never log a model step's text around them.
- **The five flat fields are a frozen contract.** Keep them ahead of `input_messages` in `create_governance_log`, and keep `guardrail_ids=["galileo_agent_control"]` on a Control block.
- Extend `tests/test_control_context.py` in the same change, and the `agent_control_context` scenarios in `tests/test_blueprint_parity.py` when the guardrail chain changes.

## Where the code lives

| File | What |
| --- | --- |
| `backend/services/agent_control.py` | `control_context_facts` (what is sent), the `context` argument, `ControlVerdict.denial_messages`, `stage_decision`, `control_outcome_fields` |
| `backend/agents/state.py` | the `control_context` state key, `merged_control_context`, `control_turn_fields` |
| `backend/agents/nodes/agent_control.py` | both nodes pass the facts, read at call time |
| `backend/agents/themes/base.py` | `ThemeConfig.control_refusal_message`, the per-theme switch for the Control's message |
| `backend/services/recommendation_engine.py` | `shows_control_refusal`, `control_refusal_messages`, `control_denial_note` and the two Control block handlers |
| `backend/agents/nodes/agent_common.py` | `correction_entry` and `draft_entry`, the trace records of a corrected answer |
| `backend/logging/log_schemas.py` | the five keys in `create_governance_log`, `turn_outcome`, `without_draft_text` |
| `backend/logging/governance_logger.py` | `_write_log`: the console, the file and HEC get the event without the draft; Agent Observability gets it as built |
| `backend/agent_observability.py` | the five keys in `_GOVERNANCE_KEYS` |
| `tests/test_control_context.py` | the suite, including the request bodies pinned to 4.31.0 |
| `tests/test_steer_corrections.py`, `tests/test_client_workspace.py` | the correction, and a corrected answer's draft kept out of the event |
| `tests/test_blueprint_parity.py` | the `agent_control_context` scenarios across the blueprints |
