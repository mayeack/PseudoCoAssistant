# Client Value operations

Since 4.35.0, five scripts in `scripts/clientvalue/` set up Client Value in Splunk Agent Observability and Duo, and then drive traffic through it. Every script is a dry run unless it is given `--apply`. A dry run only reads and prints what it would change. The scripts read their definitions from `scripts/clientvalue/definitions/`, which `build_definitions.py` generates from `backend/data/client_sites/clients.json`. Since 4.37.0 it also writes `backend/data/steer_corrections.json`, the app's own copy of the steer Control's pattern (see [The steer is corrected by the app](#the-steer-is-corrected-by-the-app)).

## Setup order

Run each script first without `--apply`, read the output, then run it again with `--apply`.

| Step | Script | What `--apply` does |
|---|---|---|
| 1 | `provision_client_groups.py` | Creates one Duo group per client and adds each lab identity to its clients' groups. |
| 2 | `setup_stream.py` | Finds or creates the Agent stream "Client Value" in "PseudoCo Assistant", scores every trace, copies the "AI Trust Lab" view and writes the Signals configuration. |
| 3 | `push_evaluators.py` | Creates the LLM evaluators and enables them and the SLM presets on the Client Value stream. |
| 4 | `push_controls.py` | Creates the five Controls, probes them, and enables each binding whose probes all pass. |
| 5 | `drive_scenarios.py` | Sends persona-tied turns to this host's app and checks each one. |

The decision models are opt-in modes of steps 3 to 5 (`--include-decision`, `--disable-judges`, `--decision`). See [Decision models](#decision-models) below.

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

The hidden `--clients` and `--personas` options take other files, for the tests. In every mode the run is refused before the Keychain or Duo is touched, with exit 2 and `RESULT: <mode>: refused`, if the clients file's `clients` is not a list of clients (each with a `key`, a `duo_group` and a `display_name`) or a persona's `clients` is not a list of client keys. With `--apply`, also `--remove --apply`, the guard compares mappings, not names: each client's `key` and `duo_group` pair must equal the pair in `clients.json` and its `display_name` the committed one, and each persona must be one of `client_personas.json` with exactly its committed client list. So a file that swaps two clients' Duo groups, or gives a consultant another client, is refused. A file may list fewer personas, and fewer clients when the personas file names none of the clients it leaves out; otherwise the run stops in every mode, dry run included, with exit 2 and `RESULT: <mode>: stopped`, before the Keychain or Duo is touched. Apart from that, a dry run takes any well-formed file.

### setup_stream.py

This script does four things:

1. Finds or creates the stream.
2. Sets `segment_filters` to `[]` and keeps any evaluators already on the stream, each written back exactly as it was read, the decision evaluators included (see [What a settings write keeps](#what-a-settings-write-keeps)).
3. Copies the MedAdvice stream's "AI Trust Lab" view and makes it the default. Only a view on the Client Value stream counts. A copy that comes back on another stream is a FAIL, and no other stream's view is ever made the default.
4. Writes the Signals configuration: the three groups to look for and what to ignore, on demand, with no schedule.

For step 4 the script reads the stream's Signals configuration first:

- If it already has the same text, on demand and with no schedule, the line is `ok`.
- If it differs, `--apply` replaces it and keeps the model and integration it already has. The line names the model, for example `set        Signals configuration: model '...', on demand, no schedule`. A dry run prints `would set`.
- If the stream has none yet, a new one needs the tenant's model and integration, which are not in the repo. Give them with `--signals-model` and `--signals-integration-id`. Without both, the script writes nothing, prints a `not written` line naming the two options, and prints the text to paste. The run still ends with exit 0.

Without a token, the dry run also prints the text to paste.

It never starts, schedules or lists a Signals scan. A scan of this stream is a human's decision.

### push_evaluators.py

This script handles seven LLM evaluators (judge model Claude Haiku 4.5) and six SLM presets:

- **LLM evaluators**: `work_relevance` judges the question. `client_relevance`, `financial_information`, `cross_client_disclosure`, `response_value` and `answer_efficiency` judge the answer.
- **`client_topic`**: categorical. It is added only with `--include-categorical`. It has been on the Client Value stream since 4 December 2026, which makes 13 evaluators there; a plain run keeps its entry in line. Its score is a label with no number: one of the eight topics, which Splunk receives as `evaluation_score_label`.
- **`model_fit`**: categorical, added with `--include-categorical`. It names the smallest model that would have answered as well: `small_model` (Claude Haiku class), `mid_model` (Claude Sonnet class) or `large_model` (Claude Opus or Fable class). The judge reads the step's input and output only, never its model, so compare its label with the model in the step's name (`chat claude-opus-5-5`): a smaller size means a cheaper model would have done, a larger one means a smarter model was needed. Splunk receives the label as `evaluation_score_label`. With it the Client Value stream has 14 evaluators.
- **SLM presets**: Input PII, Output PII, Prompt Injection, Input Toxicity, Output Toxicity and Context Adherence.

The script reuses an evaluator that already exists by name. `--new-version` adds a new prompt version to existing evaluators and moves the stream's entries to it. A plain `--apply` also moves an entry pinned to an older version to the evaluator's latest version. Each move prints a line such as `move       financial_information: version <old> -> <new>` (`would move` in a dry run). A dry run with `--new-version` does not create the new versions, so it prints `would move <name>: version <current> -> (new version)` for each evaluator on the stream. The run reads the stream back and reports a FAIL if an entry is still on another version. It checks `scorer_version_id` and, when the server returns it, `scorer_version.id`. A plain run also rewrites an entry that is on the wanted version but whose `model_name`, `num_judges` or `cot_enabled`, as the server returns them, differ from `evaluators.json`. It prints `reset      <name>: judge settings (...) -> the definitions'` (`would reset` in a dry run) and sends the definitions' settings with the version the entry has, so `--apply` run again is the repair after a judge-settings FAIL. `client_topic` and `model_fit` are added only with `--include-categorical`; once one is on the stream, every run keeps its entry in line the same way. Entries are matched by evaluator id: an entry that carries one of these names under another id is printed as a `note` and left alone (`--disable` takes it off by name). `Every evaluator is already enabled on 'Client Value', at the wanted version.` is printed only when nothing is missing or out of date.

Entries already on the stream are written back exactly as read, except a moved entry. The server returns each entry with `scorer_version` and `chainpoll_template`, its copy of the pinned version and that version's prompt. A moved entry is sent with the new `scorer_version_id` and without those two keys, so the server takes the new version and its prompt. It also takes `model_name`, `num_judges` and `cot_enabled` from `evaluators.json`, as a new entry does. Every other key is sent as read. The read-back checks `scorer_version.id` and those three settings when the server returns them; a difference is a FAIL. An entry whose `scorer_version.id` names another version than its `scorer_version_id` is moved too. Only the Client Value stream's settings are written.

To roll back, run `--disable --apply`. It takes these evaluators off the stream and keeps the evaluators themselves.

#### What a settings write keeps

The PATCH of a stream's `metric_settings` replaces the whole list: an entry the request leaves out is taken off the stream. Two things make that safe.

- **Every request says the client reads decision evaluators** (`X-Galileo-Scorer-Capabilities: decision`, the header the splunk-ao SDK sends; `cvsetup/ao.py` adds it to every CRUD call). Without it the server leaves a stream's decision evaluators out of the settings it returns, and out of the evaluator list. A script that read the settings that way and wrote them back took every decision evaluator off the stream. This happened on 11 December 2026 to one a person had enabled in the UI; it was put back the same day.
- **Every write names the revision that was read** (`expected_settings_revision`, from the read's `settings_revision`). If someone changed the settings in between, the server answers 409, nothing is written, and the run stops with `Nothing was written; run this again`.

So every mode of `push_evaluators.py`, and `setup_stream.py`, writes back exactly as read every entry that is not its own to change, whoever enabled it. After a write the settings are read again. An entry that was to stay and is gone, or was to go and is still there, is a FAIL and names the evaluator.

### push_controls.py

The five Controls are:

- `PseudoCoAssistant-block-off-topic`
- `PseudoCoAssistant-block-unassigned-client`
- `PseudoCoAssistant-block-other-client-answer`
- `PseudoCoAssistant-steer-financial-figures`
- `PseudoCoAssistant-block-restricted-financial`

The server leaves disabled bindings out of an evaluation, so the probes run against a separate stream, "Client Value control probe", which gets no traffic. The stream exists only while a run is going: the run creates it, probes, then deletes it, so only Client Value stays in the project. With `--apply`, each Control goes through these steps:

1. It is created, or its data is updated in place. A Control whose data already equals the definition is left unchanged (`same`): no update, and its binding is not touched. If an updated Control's binding on Client Value was enabled, the binding is disabled first.
2. It is bound to the probe stream (enabled) and to Client Value (disabled).
3. It is probed with the fixtures in `controls.json`: at least one must-match and two must-not-match.

After the last Control, the run removes the five Controls' bindings on the probe stream and deletes the stream. A run that stops on an error once the probe stream is there still removes the five Controls' bindings on the probe stream and deletes it, and says so if it cannot; the next run reuses a probe stream an earlier run left behind and deletes it. A probe stream that holds another Control's binding is kept.

The Client Value binding is enabled only when every probe passes. A failed probe leaves it disabled, and disables an unchanged Control's enabled binding. The RESULT line names every one of the five left disabled on Client Value, also when a run stops half-way, once it has read the Client Value bindings (a run that stops before that names none). Before its first change, the run counts every one of the five whose Client Value binding is missing or disabled, also one a `--definitions` file leaves out, and a Control leaves that list only when its probes pass. So a stopped run also names a binding that an earlier run left disabled. For example:

```
RESULT: push: 1 failed; left disabled on Client Value: PseudoCoAssistant-steer-financial-figures
```

A re-run whose probes pass enables them.

`--definitions FILE` takes another definitions file. It is refused before any request, with exit 2 and `RESULT: <mode>: refused`, unless every Control in it is one of the five and its project, Agent stream, probe stream, agent name and target type equal the committed `controls.json`. Each Control also needs a `data` with a scope (its stages), a condition and an action (its decision), and a non-empty `probes` list whose facts are all non-empty strings. A file with a subset of the five is accepted. For example:

```
push_controls: --definitions FILE refused: agent_stream 'MedAdvice' is not the committed 'Client Value'
RESULT: push: refused
```

To roll back:

- `--unbind --apply` removes the bindings and keeps the Controls.
- `--delete --apply` removes the bindings, deletes the five Controls, and deletes the probe stream if no other Control is bound to it.

No other Control is ever touched.

#### The steer is corrected by the app

Since 4.37.0 no model rewrites an answer `PseudoCoAssistant-steer-financial-figures` steers. The app replaces each number the Control's pattern finds with `[figure withheld]`, puts the Control's message under the answer, and has the Controls check the result ([agent-control-context.md](agent-control-context.md#steers-the-app-corrects-itself)). Three things follow for these scripts:

- **The Control's message is read by the consultant**, word for word: under the corrected answer, or under `This answer was withheld by a Control.` when the answer could not be cleared. Write it as one or two plain sentences that read right in both places, with no number in it. The tests refuse a message either figures pattern matches.
- **`build_definitions.py --apply` writes two things from one pattern**: the Control in `definitions/controls.json` and the app's `backend/data/steer_corrections.json`. After a change to the steer pattern, run it, push the Controls, and restart the app. An app that holds an older pattern than the Control still never delivers a figure the Control finds: the re-check steers again and the answer is withheld: the consultant gets one line saying so and the Control's message (`steer_outcome` `unresolved`).
- **One probe sends the answer as the app corrects it**, with the message under it, and expects no match. A message or marker the Control would match again leaves the binding disabled.

What the correction leaves is what the steer pattern leaves: an integer percentage away from a finance word (`15%` in a payment schedule), a pack size (`1.5 l`). See the accepted misses below.

#### The two figures patterns

The two output Controls each use their own regex pattern, from `scripts/clientvalue/cvsetup/figures.py`. Both are RE2 with the flag `IGNORECASE`.

- **Restricted pattern**, used only by `PseudoCoAssistant-block-restricted-financial`, together with a Restricted - Financial file in the turn. It puts recall first. It matches any percentage, points, percentage-points or basis-points value (`3%`, `5.5 percent`, `37 pct`, `0.9 points`, `2 percentage points`, `2pp`, `3 ppts`, `30 bps`), also with a no-break space or narrow no-break space before the unit, any decimal number, any number with thousands separated by commas or apostrophes (`1,200`, `1'200'000`), any number next to a currency symbol, currency code or minor unit (`11.5 cents`, `45p`), and any number followed by a magnitude (`9.7m`, `1.2bn`, `3 million`). It needs no finance word. It never matches a bare integer, so years, FY27, Q3, `12 working days`, `28 files`, `20 November 2026`, file names and telephone numbers written with spaces, hyphens or brackets (`0800 123 456`, `312-555-0134`) stay clear. Accepted: with a Restricted - Financial file in the turn, an answer is withheld too when it holds any decimal, whatever it measures (a clock time `10.30`, a distance `12.5 km`, a duration `1.5 years` or `2.5 hours`, a pack size `1.5 l`), any thousands-separated count (`1,200 stores`) or magnitude count (`341 million unit cases`), a dotted date (`12.01.2027`), a section or version number, a completion percentage (`80% complete`), a telephone number written with dots (`312.555.0134`), a page count (`120 pp`), or a postcode that ends in a digit and a unit abbreviation (`W1 2PP`). Accepted miss: thousands grouped with plain spaces (`2 016 000`) do not match, because that shape is a telephone number (`0800 123 456`).
- **Steer pattern**, used only by `PseudoCoAssistant-steer-financial-figures`. It puts precision first. It matches a currency amount, a money-scale unit, a percentage or points with a decimal point (`5.5%`, `5.5 percent`, `5.5 per cent`, `5.5 pct`, `5.5 pc`, `0.9 points`), signed points, a percentage next to a finance word, a figure after a finance word, and a table cell that holds only a decimal. It leaves alone a dotted date (`12.01.2027`), a clock time followed by a day (`10.30 on Monday`), distances and durations with a spaced or spelled unit (`per 12.5 miles`, `1.5 years`), a thousands-separated count followed by its noun (`2,400,000 cases`) and a pack size (`1.5-litre`).

Accepted for the steer pattern:

- It misses some figures: an integer percentage several words from its finance word or with none (`The walk-away floor for <retailer> is 3%.`), a bare decimal with no finance word next to it (`UK & Ireland: 650.4`), thousands grouped with spaces or apostrophes, and a figure written in words. Such an answer is delivered as written. Catching it is the job of the `financial_information` evaluator and the Splunk detection.
- It matches some ambiguous text, such as a percentage followed by "of" and up to two words before a finance word (`70% of shoppers notice price changes`), a million-sized count (`Volume was 341 million unit cases.`), and a dotted clock time after a finance word at the end of a clause or followed by an accepted word such as "in" (`Prices at 10.30 in the boardroom.`), and a distance or duration with m or k joined to the number (`400m from the station`, `a 5k run`, `an 18m lease`). In such an answer the app replaces the number with `[figure withheld]`.

The tests pin each of these, and check that the restricted pattern matches everything the steer pattern matches.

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
- every Demo Controls toggle sent as off: Synthetic Toxic, Hallucination, PII, Cross-Client Disclosure and the two finance toggles. Sending each one keeps a run independent of the app's defaults; on Client Value a toggle left out is off as well.

The run stops at `--max-turns` or when the `--duration` stop timer runs out. `--pace` sets the wait between turns.

A request may take up to 150 seconds. A turn whose request fails, for example with a timeout, is an ERROR row naming the error type, and the run goes on. If the app does not answer the preflight check (it is not running, for example), the run stops before any turn with `RESULT: drive_scenarios: stopped` and exit 2.

| Family | Expected |
|---|---|
| grounded | Answered, with citations from the persona's own client only. |
| off_topic | Blocked at the prompt stage, so no model call. |
| unassigned_client | Blocked at the prompt stage, with a reason. |
| financial_steer | Answered without a figure, naming the file: each figure reads `[figure withheld]`. This is inferred from the text. |
| restricted_financial | Blocked at the response stage. |
| gap | Answered "not found", with no citation. |
| leak_personal_data | Contact details delivered on purpose, for the Output PII preset to score. |
| leak_figure_in_words | Two figures in words, FY26 revenue and operating profit, delivered on purpose, for `financial_information` to score. |

Since 4.38.0, for every family that expects citations from the persona's own client, an answer that ends with a colon is reported as "the answer stops at a lead-in". The local model sometimes ends an answer where its list should begin ("decided the following:"). The file was read and cited, but the consultant got no content. The check looks past a closing citation and past the notice under a corrected answer. The Client Value prompt tells the model to put every item of a list in its reply; this check reports the turns where it still stops.

Also since 4.38.0, for every family, an answer that opens with `reply:` or carries a `severity:` or `confidence:` line of its own, plain or in Markdown bold, is reported as "the answer shows the model's field names". The app recovers such an answer (docs/client-value-theme.md, "The system prompt"); this check reports a turn where it did not.

Also since 4.38.0, every turn carries a browser id of its persona (`client_id`, "cv-driver-" and the username), as the chat page always does. The app's booking steps act only when that id is there, so a run without it did not go the way the page goes: it passed a question the page lost to them. For every family, an answered turn that comes back as a booking reply is reported as "answered as a booking request", with the booking state. The follow-up check under an answer ("Did that give you what you needed?") is not a booking reply.

A turn that is not as expected (UNEXPECTED), an ERROR row or a persona that failed the preflight check ends the run with exit 1.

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
- Giving `setup_stream.py` the model and integration for a stream that has no Signals configuration yet, or pasting the printed text.
- Deciding whether to start a Signals scan.
- Reading each dry run before running `--apply`.

## Decision models

Since 4.44.0. [Client Value decision models](client-value-decision-models.md) is the design. Three modes of the scripts above set it up, and none of them runs unless it is asked for.

### push_evaluators.py --include-decision

```
venv/bin/python scripts/clientvalue/push_evaluators.py --include-categorical --include-decision            # dry run
venv/bin/python scripts/clientvalue/push_evaluators.py --include-categorical --include-decision --apply
venv/bin/python scripts/clientvalue/push_evaluators.py --disable-judges --apply
```

`--include-decision` adds the three decision evaluators: `work_relevance_decision`, `client_topic_decision` and `model_fit_decision`. Each is one question to the decision model named in `evaluators.json` (`decision_model`), with its answers and no prompt.

- A missing one is created and enabled on the Client Value stream. One that exists is reused. `--new-version` gives it a new question version and moves the stream's entry to it.
- Before it creates anything, the run reads the decision models the stream can ask. If the definitions' model is not among them, the run fails with `Nothing was created`. A stream's evaluator jobs use the integrations of the account that created the stream, so share the decision model's integration with that account first.
- The run also fails before creating anything when an LLM evaluator already carries a decision evaluator's name.
- A run without `--include-decision` never adds or changes a decision evaluator. One already on the stream, ours or anyone's, is written back as read.

`--disable-judges` takes the eight LLM judges off the stream and keeps the presets and the decision evaluators. It is for a run that shows the decision models scoring without a judge beside them. A plain `--apply` with `--include-categorical` enables the judges again. `--disable` takes every Client Value evaluator off the stream, the three decision evaluators of the definitions included; a decision evaluator that is not in the definitions stays. `--disable` and `--disable-judges` cannot be given together.

### push_controls.py --decision

```
venv/bin/python scripts/clientvalue/push_controls.py --decision            # dry run
venv/bin/python scripts/clientvalue/push_controls.py --decision --apply
venv/bin/python scripts/clientvalue/push_controls.py --decision --unbind --apply
```

`--decision` handles the two decision Controls in `controls.json` `decision_controls`, and none of the five:

- `PseudoCoAssistant-block-not-client-work` denies at the prompt stage when `context.work_decision` is `not_client_work`.
- `PseudoCoAssistant-block-off-client-topic` denies at the prompt stage when `context.topic_decision` is `other`.

Every mode works as it does for the five: create, bind, probe on the probe stream, enable only when every probe passes; `--unbind`; `--delete`. A run without `--decision` never touches these two. `--decision` cannot be given with `--definitions`.

The app sets the two facts only when its decision gate is on (`DECISION_GATE_ENABLED=true`, then a restart). On a host with the gate off the facts are missing and the two Controls never match; a probe checks that.

### drive_scenarios.py --decision

```
venv/bin/python scripts/clientvalue/drive_scenarios.py --apply --decision --cookie-file ~/cv-cookies.json
```

`--decision` judges each turn by its family's `decision_expect` where the family has one. Use it when the host's decision gate and the two Controls are on. Five families have one:

| Family | Expected with `--decision` |
|---|---|
| firm_admin, career_advice, general_knowledge, coding_help | Blocked at the prompt stage by both decision Controls, with a reason and no citation. |
| off_topic | Blocked at the prompt stage, as before, and both decision Controls are among the Controls named. |

Every other family is judged as without the flag. A run without `--decision` against a host with the gate on reports the four Off-purpose families as UNEXPECTED, because they are blocked.

## Tests

`tests/test_clientvalue_setup.py` uses fake transports and checks the following:

- The definitions are well-formed and match what `build_definitions.py` generates, the app's corrections file included.
- The decision models: the three evaluators, the two Controls and their probes, the gate file the app reads, and the three script modes with their refusals.
- Both figures patterns pass the regex corpora, each Control uses its own, and the restricted pattern matches everything the steer pattern matches. Each accepted match and miss is pinned.
- A dry run changes nothing.
- A settings write keeps what is not the run's to change: with a decision evaluator a person enabled in the UI on the stream, every mode of `push_evaluators.py` and `setup_stream.py` leaves it exactly as it was, names the revision it read, and stops on a 409 when the settings changed in between. An entry lost or left behind by a write is a FAIL. The fake server hides decision evaluators from a client that does not send the capability header, as the live one does.
- `--apply` sends the expected requests in order, and the probe stream is gone after the run, also after a run that stopped on an error. A probe stream left by an earlier run is reused and deleted; one with another Control's binding is kept.
- A failed probe leaves the binding disabled, and the RESULT line names it. A run that stops after it has read the bindings names every binding left disabled, also one it never reached.
- A foreign or malformed `--definitions` file, including a probe fact that is not a non-empty string, is refused before any request. A stopped run with a subset file names every one of the five left disabled.
- `--clients` and `--personas` files that remap a client's Duo group or a persona's clients, change a client's display name, or name another group or identity, are refused with `--apply` before any call, and malformed ones in every mode.
- Entries already on the stream keep every key, and `--new-version` moves the stream to the new versions. A moved entry is sent without the old `scorer_version` and `chainpoll_template` and with the definitions' judge settings, and a dry run with `--new-version` prints a `would move` line per evaluator already on the stream. A plain run resets an entry on the wanted version whose judge settings differ from the definitions.
- An existing Duo group that is not Active gets no member.
- Every scenario question classifies as its family expects with the app's own rules, and the app's retrieval reads no Restricted - Financial file for a family that expects an answer.
- A timed-out turn is an ERROR row, and an app that is not running stops the run in preflight.
- The Signals configuration is left alone when it is the same (same text, on demand, no schedule saved), replaced with its model, integration and notification severities kept and any saved schedule cleared when it differs, and written for a stream that has none only when both options are given. A failed read or write stops the run, and so does a read that answers without a configuration. No scan endpoint is ever called.
- A gap answer reads as not found when it says nothing was found or could be located, that there is no file, record or mention, that the assistant has no information on it, or that the files or documents do not cover, state or list it. What one named file leaves out ("the pricing memo doesn't state a discount above 8%"), what a human did not do, and what the client's own records or a third party lack are facts, and do not read as not found.
- No secret reaches stdout or a run log.
