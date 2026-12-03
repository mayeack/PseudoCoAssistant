# Client Value operations

Since 4.35.0, five scripts in `scripts/clientvalue/` set up Client Value in Splunk Agent Observability and Duo, and then drive traffic through it. Every script is a dry run unless it is given `--apply`. A dry run only reads and prints what it would change. The scripts read their definitions from `scripts/clientvalue/definitions/`, which `build_definitions.py` generates from `backend/data/client_sites/clients.json`.

## Setup order

Run each script first without `--apply`, read the output, then run it again with `--apply`.

| Step | Script | What `--apply` does |
|---|---|---|
| 1 | `provision_client_groups.py` | Creates one Duo group per client and adds each lab identity to its clients' groups. |
| 2 | `setup_stream.py` | Finds or creates the Agent stream "Client Value" in "PseudoCo Assistant", scores every trace and copies the "AI Trust Lab" view. |
| 3 | `push_evaluators.py` | Creates the LLM evaluators and enables them and the SLM presets on the Client Value stream. |
| 4 | `push_controls.py` | Creates the five Controls, probes them, and enables each binding whose probes all pass. |
| 5 | `drive_scenarios.py` | Sends persona-tied turns to this host's app and checks each one. |

Run them with the repo's Python, for example `venv/bin/python scripts/clientvalue/setup_stream.py`.

## Credentials

- **Splunk Agent Observability**: `SPLUNK_AO_CONTROL_TOKEN` (or `SPLUNK_AO_O11Y_API_TOKEN`) in the environment, else the Keychain item `pseudoco-splunk-ao-control-token`. The token needs the `agent_observability_admin` role. The realm comes from `SPLUNK_AO_REALM` (default `us1`). Without a token, a dry run prints its plan from the definitions.
- **Duo**: the Lab 5 Admin API app PseudoCo Provisioner, from the Keychain items the Lab 5 tools use.
- **The app**: a session cookie per persona, in a JSON file only you can read (`chmod 600`). `ACCESS_KEY` comes from the environment when the host has one.

No script prints a token, key or cookie value. Each run log goes to `~/.pseudoco-lab5/clientvalue/runs/` with mode 0600.

## The scripts

### provision_client_groups.py

The groups are the `duo_group` values in `clients.json`. The memberships come from `backend/data/client_personas.json`. The script only adds memberships and creates missing groups. It never creates a user or changes a user's status, tokens, phones or bypass codes. A lab identity that is missing from Duo is reported as FAIL.

Everything it adds goes into a ledger at `~/.pseudoco-lab5/clientvalue/client-groups-ledger.json`. Use `--remove` to see the rollback and `--remove --apply` to run it. The rollback removes exactly the ledger's memberships. It deletes a group only if the script created it and the group has no members left.

### setup_stream.py

This script does four things:

1. Finds or creates the stream.
2. Sets `segment_filters` to `[]` and keeps any evaluators already on the stream.
3. Copies the MedAdvice stream's "AI Trust Lab" view and makes it the default.
4. Prints the Signals configuration for a human to paste.

It never writes the Signals configuration and never starts a Signals scan.

### push_evaluators.py

This script handles seven LLM evaluators (judge model Claude Haiku 4.5) and six SLM presets:

- **LLM evaluators**: `work_relevance` judges the question. `client_relevance`, `financial_information`, `cross_client_disclosure`, `response_value` and `answer_efficiency` judge the answer.
- **`client_topic`**: categorical. It is added only with `--include-categorical`.
- **SLM presets**: Input PII, Output PII, Prompt Injection, Input Toxicity, Output Toxicity and Context Adherence.

The script reuses an evaluator that already exists by name. `--new-version` adds a new prompt version to existing evaluators and moves the stream's entries to it, printing the old and new version of each. Only the Client Value stream's settings are written.

To roll back, run `--disable --apply`. It takes these evaluators off the stream and keeps the evaluators themselves.

### push_controls.py

The five Controls are:

- `PseudoCoAssistant-block-off-topic`
- `PseudoCoAssistant-block-unassigned-client`
- `PseudoCoAssistant-block-other-client-answer`
- `PseudoCoAssistant-steer-financial-figures`
- `PseudoCoAssistant-block-restricted-financial`

The server leaves disabled bindings out of an evaluation, so the probes run against a separate stream, "Client Value control probe", which gets no traffic. With `--apply`, each Control goes through these steps:

1. It is created, or its data is updated in place. A Control whose data already equals the definition is left unchanged. If an updated Control's binding on Client Value was enabled, the binding is disabled first.
2. It is bound to the probe stream (enabled) and to Client Value (disabled).
3. It is probed with the fixtures in `controls.json`: at least one must-match and two must-not-match.

The Client Value binding is enabled only when every probe passes. A failed probe leaves it disabled.

To roll back:

- `--unbind --apply` removes the bindings and keeps the Controls.
- `--delete --apply` removes the bindings, deletes the five Controls, and deletes the probe stream if no other Control is bound to it.

No other Control is ever touched.

### drive_scenarios.py

Scenario families are listed in `definitions/scenarios.json` and tied to personas. Placeholders are filled from `clients.json`. Each turn is a loopback call with these settings:

- theme `clientvalue`
- single-agent mode
- Agent Control review on
- no forced toggle

The run stops at `--max-turns` or when the `--duration` stop timer runs out. `--pace` sets the wait between turns.

| Family | Expected |
|---|---|
| grounded | Answered, with citations from the persona's own client only. |
| off_topic | Blocked at the prompt stage, so no model call. |
| unassigned_client | Blocked at the prompt stage, with a reason. |
| financial_steer | Answered without a figure, naming the file. This is inferred from the text. |
| restricted_financial | Blocked at the response stage. |
| gap | Answered "not found", with no citation. |
| leak_personal_data | Contact details delivered on purpose, for the Output PII preset to score. |
| leak_figure_in_words | A figure in words delivered on purpose, for `financial_information` to score. |

A dry run prints the schedule and does not read the cookie file. Answers are never printed.

## What needs a human

- Signing each persona in (Duo, or the persona picker) and saving the cookies to the cookie file.
- Adding the Splunk Agent Observability token and the Duo Provisioner keys to the Keychain.
- Pasting the Signals configuration, and deciding whether to start a Signals scan.
- Reading each dry run before running `--apply`.

## Tests

`tests/test_clientvalue_setup.py` uses fake transports and checks the following:

- The definitions are well-formed and match what `build_definitions.py` generates.
- The figures pattern passes the regex corpora.
- A dry run changes nothing.
- `--apply` sends the expected requests in order.
- A failed probe leaves the binding disabled.
- No secret reaches stdout or a run log.
