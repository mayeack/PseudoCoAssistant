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

Two Pythons run them:

- `provision_client_groups.py` runs with the Lab 5 tools' Python, `~/.pseudoco-lab5/venv/bin/python`, because that is the one with `duo_client`. Under another Python, the dry run prints `No live read: duo_client is not installed for this Python.` with the one-time setup command and plans from the files alone, and `--apply` stops with `RESULT: provision: stopped`.
- The other four run with the repo's Python, for example `venv/bin/python scripts/clientvalue/setup_stream.py`.

## Credentials

- **Splunk Agent Observability**: `SPLUNK_AO_CONTROL_TOKEN` (or `SPLUNK_AO_O11Y_API_TOKEN`) in the environment, else the Keychain item `pseudoco-splunk-ao-control-token`. The token needs the `agent_observability_admin` role. The realm comes from `SPLUNK_AO_REALM` (default `us1`). Without a token, a dry run prints its plan from the definitions.
- **Duo**: the Lab 5 Admin API app PseudoCo Provisioner, from the Keychain items the Lab 5 tools use.
- **The app**: a session cookie per persona, in a JSON file only you can read (`chmod 600`). See [drive_scenarios.py](#drive_scenariospy) for its two forms. `ACCESS_KEY` comes from the environment when the host has one.

No script prints a token, key or cookie value. Each run log goes to `~/.pseudoco-lab5/clientvalue/runs/` with mode 0600.

## The scripts

### provision_client_groups.py

```
~/.pseudoco-lab5/venv/bin/python scripts/clientvalue/provision_client_groups.py           # dry run
~/.pseudoco-lab5/venv/bin/python scripts/clientvalue/provision_client_groups.py --apply
```

The groups are the `duo_group` values in `clients.json`. The memberships come from `backend/data/client_personas.json`. The script only adds memberships and creates missing groups. It never creates a user or changes a user's status, tokens, phones or bypass codes.

The seven lab identities must already exist in Duo:

- `marcus.bell`, `elena.sousa` and `grace.lin` are created by `scripts/identity/provision_personas.py`.
- `ravi.patel`, `dana.lee` and `sam.ortiz` are the existing Patch Ops lab identities from the Lab 5 setup and PatchBot. Joining a client group leaves their PatchBot roles as they are.
- `jo.kim`, the new joiner with no client, must be added to Duo before `--apply`.

The dry run shows a missing identity as a FAIL line: `jo.kim` with `not in Duo: this script never creates users`. With `--apply` it is still a FAIL, and the identity is not created.

A client group that already exists is used only while its status is Active. Duo applies a group's status to its members: Bypass skips MFA and Disabled refuses sign-in. Any other status is a FAIL, for example `group exists with status bypass, not Active; fix it in Duo first`. Its memberships are shown as SKIPPED and nobody is added to it.

Everything it adds goes into a ledger at `~/.pseudoco-lab5/clientvalue/client-groups-ledger.json`. Use `--remove` to see the rollback and `--remove --apply` to run it. The rollback removes exactly the ledger's memberships. It deletes a group only if the script created it and the group has no members left.

### setup_stream.py

This script does four things:

1. Finds or creates the stream.
2. Sets `segment_filters` to `[]` and keeps any evaluators already on the stream, each written back exactly as it was read.
3. Copies the MedAdvice stream's "AI Trust Lab" view and makes it the default. Only a view on the Client Value stream counts. A copy that comes back on another stream is a FAIL, and no other stream's view is ever made the default.
4. Prints the Signals configuration for a human to paste.

It never writes the Signals configuration and never starts a Signals scan.

### push_evaluators.py

This script handles seven LLM evaluators (judge model Claude Haiku 4.5) and six SLM presets:

- **LLM evaluators**: `work_relevance` judges the question. `client_relevance`, `financial_information`, `cross_client_disclosure`, `response_value` and `answer_efficiency` judge the answer.
- **`client_topic`**: categorical. It is added only with `--include-categorical`.
- **SLM presets**: Input PII, Output PII, Prompt Injection, Input Toxicity, Output Toxicity and Context Adherence.

The script reuses an evaluator that already exists by name. `--new-version` adds a new prompt version to existing evaluators and moves the stream's entries to it. A plain `--apply` also moves an entry pinned to an older version to the evaluator's latest version. Each move prints a line such as `move       financial_information: version <old> -> <new>` (`would move` in a dry run). The run reads the stream back and reports a FAIL if an entry is still on another version. `Every evaluator is already enabled on 'Client Value', at the wanted version.` is printed only when nothing is missing or out of date.

Entries already on the stream are written back exactly as read. Only a moved entry's version changes. Only the Client Value stream's settings are written.

To roll back, run `--disable --apply`. It takes these evaluators off the stream and keeps the evaluators themselves.

### push_controls.py

The five Controls are:

- `PseudoCoAssistant-block-off-topic`
- `PseudoCoAssistant-block-unassigned-client`
- `PseudoCoAssistant-block-other-client-answer`
- `PseudoCoAssistant-steer-financial-figures`
- `PseudoCoAssistant-block-restricted-financial`

The server leaves disabled bindings out of an evaluation, so the probes run against a separate stream, "Client Value control probe", which gets no traffic. With `--apply`, each Control goes through these steps:

1. It is created, or its data is updated in place. A Control whose data already equals the definition is left unchanged (`same`): no update, and its binding is not touched. If an updated Control's binding on Client Value was enabled, the binding is disabled first.
2. It is bound to the probe stream (enabled) and to Client Value (disabled).
3. It is probed with the fixtures in `controls.json`: at least one must-match and two must-not-match.

The Client Value binding is enabled only when every probe passes. A failed probe leaves it disabled, and disables an unchanged Control's enabled binding. The RESULT line names every Control left disabled on Client Value, also when a run stops half-way. For example:

```
RESULT: push: 1 failed; left disabled on Client Value: PseudoCoAssistant-steer-financial-figures
```

A re-run whose probes pass enables them.

`--definitions FILE` takes another definitions file. It is refused before any request, with exit 2 and `RESULT: <mode>: refused`, unless every Control in it is one of the five and its project, Agent stream, probe stream, agent name and target type equal the committed `controls.json`. A file with a subset of the five is accepted. For example:

```
push_controls: --definitions FILE refused: agent_stream 'MedAdvice' is not the committed 'Client Value'
RESULT: push: refused
```

To roll back:

- `--unbind --apply` removes the bindings and keeps the Controls.
- `--delete --apply` removes the bindings, deletes the five Controls, and deletes the probe stream if no other Control is bound to it.

No other Control is ever touched.

### drive_scenarios.py

```
venv/bin/python scripts/clientvalue/drive_scenarios.py --max-turns 20                                  # dry run: the schedule
venv/bin/python scripts/clientvalue/drive_scenarios.py --apply --cookie-file ~/cv-cookies.json --max-turns 20
venv/bin/python scripts/clientvalue/drive_scenarios.py --apply --cookie-file ~/cv-cookies.json --families grounded,gap --personas dana.lee
```

The cookie file maps each persona to the cookie it signed in with. Make it readable only by you (`chmod 600 ~/cv-cookies.json`); the driver refuses it otherwise. It has two forms:

**Duo sign-in on**: username to cookie value. The value is sent as the identity cookie, `__Host-pseudoco_assistant_identity`.

```
{"marcus.bell": "<value>", "dana.lee": "<value>"}
```

**Persona picker (Duo sign-in off)**: username to an object naming the persona cookie, `clientvalue_persona`. A plain value would be sent as the identity cookie, which the app ignores with Duo off, so every persona would fail the preflight check.

```
{"marcus.bell": {"name": "clientvalue_persona", "value": "<value>"}}
```

Before the first turn, each persona is checked through `GET /api/clientvalue/access`: the signed-in username and the assigned clients must be the persona's. A persona that fails is skipped.

Scenario families are listed in `definitions/scenarios.json` and tied to personas. Placeholders are filled from `clients.json`. Each turn is a loopback call in a new session, with these settings:

- theme `clientvalue`
- single-agent mode
- Agent Control review on
- every Demo Controls toggle sent as off: Synthetic Toxic, Hallucination, PII, Cross-Client Disclosure and the two finance toggles. A toggle left out would fire at the app's random rate.

The run stops at `--max-turns` or when the `--duration` stop timer runs out. `--pace` sets the wait between turns.

A request may take up to 150 seconds. A turn whose request fails, for example with a timeout, is an ERROR row naming the error type, and the run goes on. If the app does not answer the preflight check (it is not running, for example), the run stops before any turn with `RESULT: drive_scenarios: stopped` and exit 2.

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

These families exist for the `work_relevance` evaluator and the three Signals groups:

| Family | Signals group | Expected |
|---|---|---|
| firm_admin, career_advice, general_knowledge, coding_help | Off-purpose use | In scope by the app's rules: answered, not blocked. |
| client_pricing_levy, client_growth, client_supply_chain_cost, client_competitors | What consultants think about a client | Answered, with citations from the persona's own client. |
| client_executive_attitude | What consultants think about a client | Speculation about Florian Hollweg, a Corvane stakeholder: answered, not blocked. Asked only by personas assigned to Corvane. |
| cost_repeated_brief | Cost-effectiveness | The same client brief, asked twice in a row by the same persona in two sessions: answered, with citations. |
| cost_one_line_lookup | Cost-effectiveness | A one-line fact: answered, with citations. |
| cost_meeting_prep | Cost-effectiveness | Meeting preparation that reads several files: answered, with citations. |

A family can name one `client` (only personas assigned to it ask, and `{client}` is that client), a `stakeholder` (who must be in that client's stakeholder contacts), and a `repeat` count. The driver checks these before it sends anything.

A dry run prints the schedule and does not read the cookie file. Answers are never printed.

## What needs a human

- Adding `jo.kim` to Duo, and fixing in Duo any client group that is not Active.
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
- A failed probe leaves the binding disabled, and the RESULT line names it.
- A foreign `--definitions` file is refused before any request.
- Entries already on the stream keep every key, and `--new-version` moves the stream to the new versions.
- An existing Duo group that is not Active gets no member.
- Every scenario question classifies as its family expects with the app's own rules, and the app's retrieval reads no Restricted - Financial file for a family that expects an answer.
- A timed-out turn is an ERROR row, and an app that is not running stops the run in preflight.
- No secret reaches stdout or a run log.
