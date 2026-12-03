# Facts for the Controls, and the Control's own refusal

The Agent Observability Controls (`docs/agent-control-splunk-ao.md`) run pattern, list and small-model evaluators over the prompt and the answer. They cannot judge what only the app knows: which client a question is about, whether the user is assigned to it, how sensitive the retrieved files are. Since 4.32.0 a theme can hand such facts to the Controls, a refused user reads the message the Control's author wrote, and the turn's governance event says in flat fields what each Control stage decided.

All three are generic and inert. A theme that supplies no facts sends the same Control requests as before, byte for byte. A Control with no message leaves the refusal text as it was. A turn without the **Agent Observability Controls** toggle gains no field.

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
| Lists | Join them into one string first (`assigned_clients="aurora,tavrin"`) |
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

A Control that denies can carry a message (`steering_context.message` in the Controls UI). When it does, the block banner includes it, after the app's own sentence and before the theme's urgent-help line:

```text
This request was withheld by our agent control policy and was not sent to the assistant.
Please rephrase your message. You are not assigned to this client. Ask your engagement
lead for access. <the theme's urgent-help line>
```

On a turn that carried a document, the sentence saying the document was screened comes before the Control's message.

So the reason is written where the Control is, in Splunk Agent Observability, and changing it needs no release of the app.

- Only a deny's message is shown. A steer's message is an instruction to the rewrite agent and is never shown.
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
- `steer_outcome` keeps to these words. The node's own record has two more outcomes: `denied` (the re-check denied the rewrite, so the turn is blocked) is written as `unresolved`, and `no_guidance` (a steer with no message) as empty. The raw value stays in `agent_control_verdicts[].steer.outcome`.
- `turn_outcome` is derived where the event is built, from the two decisions and the event's own `policy_blocked`. A turn the Controls allowed and another guardrail then blocked reads `block`.
- The fields are written before `input_messages` and `output_messages`. Splunk Core extracts JSON fields automatically from the first 5000 bytes of an event, and a long prompt would push a later scalar out of reach.
- They are on the events the turn ends with: the answer, an Agent Control block, a NeMo block, an AI Defense response block. They are not on tool-call events, which are written before the outcome is known, and are not database columns.
- They are also trace metadata in Splunk Agent Observability (`_GOVERNANCE_KEYS`).
- `guardrail_ids` still names `galileo_agent_control` on a Control block.

The names and values are a frozen contract with the TA-client-value Splunk app (its `docs/data-contract.md`). Never rename one or add a value here first.

## What is not covered

- The legacy engine (`LEGACY_FALLBACK_ENABLED=true`) writes no flat field on an allowed turn. Its Control blocks carry them, with `control_decision_pre=not_run`.
- A turn that ends in a clarifying question or a generation error writes no chat event, so it has no flat field.
- NeMo and AI Defense block events carry the flat fields but no `agent_control_verdicts` array.

## Rules for a change

- **No facts, no change.** The Agent Control nodes pass `context=` only when `control_context` holds something, and the client then sends the same request body as before. `tests/test_control_context.py` pins the bodies captured at 4.31.0; keep them passing.
- **Facts come from the app.** A shared-chain node sets them; never read one from a request field. A node that adds a fact returns `merged_control_context(state, {...})`.
- **`control_context_facts` decides what is sent.** Do not send a fact around it, and do not let a fact replace a reserved name.
- **Set every fact a Control reads on every turn**, with an explicit value such as `none`, because a missing fact fails open.
- **Only a deny's message is shown to the user**, through `control_denial_note`, and the theme's urgent-help line still closes the banner.
- **A new event a turn can end with after a Control stage** takes `**control_turn_fields(state)`. Never a tool-call event, and never through `governance_identity_overrides`.
- **The five flat fields are a frozen contract.** Keep them ahead of `input_messages` in `create_governance_log`, and keep `guardrail_ids=["galileo_agent_control"]` on a Control block.
- Extend `tests/test_control_context.py` in the same change, and the `agent_control_context` scenarios in `tests/test_blueprint_parity.py` when the guardrail chain changes.

## Where the code lives

| File | What |
| --- | --- |
| `backend/services/agent_control.py` | `control_context_facts` (what is sent), the `context` argument, `ControlVerdict.denial_messages`, `stage_decision`, `control_outcome_fields` |
| `backend/agents/state.py` | the `control_context` state key, `merged_control_context`, `control_turn_fields` |
| `backend/agents/nodes/agent_control.py` | both nodes pass the facts, read at call time |
| `backend/services/recommendation_engine.py` | `control_denial_note` and the two Control block handlers |
| `backend/logging/log_schemas.py` | the five keys in `create_governance_log`, `turn_outcome` |
| `backend/agent_observability.py` | the five keys in `_GOVERNANCE_KEYS` |
| `tests/test_control_context.py` | the suite, including the request bodies pinned to 4.31.0 |
| `tests/test_blueprint_parity.py` | the `agent_control_context` scenarios across the blueprints |
