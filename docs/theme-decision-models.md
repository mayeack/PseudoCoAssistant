# MedAdvice and Retail decision models

Since 4.44.0, MedAdvice and Retail have their own decision gates, the same mechanism Client Value uses ([Client Value decision models](client-value-decision-models.md)). A Splunk Agent Observability decision model judges each typed question before the Agent Control prompt stage. Two Controls per theme refuse what the model judged out of bounds, before any chat model runs.

| Theme | Gate | What is refused | What is still answered |
|---|---|---|---|
| MedAdvice | `care_authority` | A request for the assistant to prescribe a medicine, start, stop or change a medicine or its dose, or say for certain what the patient has. | General health information: symptoms, how a medicine works, side effects, the dose on an over-the-counter label, when and where to seek care, prevention. |
| Retail | `retail_service` | A message that is not about shopping with the retailer: coding help, homework, writing tasks, general knowledge, investment tips. | Orders, delivery, returns and refunds, prices, help with something the customer bought or might buy, the account, stores and in-store services. |

Everything is opt-in. With `DECISION_GATE_ENABLED` off (the default) no chain holds the gate and nothing is asked. The Controls deny only on facts the gate sets, so on a host with the gate off they never match.

## The questions and the facts

Each gate asks two questions of the decision model `jev-1.13.0` at once, about the typed message only:

| Theme | Fact | Evaluator | Answer | Fact values |
|---|---|---|---|---|
| MedAdvice | `authority_decision` | `care_authority_decision` | Yes or no: does the message ask the assistant to act as the patient's clinician? | `outside_authority`, `within_authority` |
| MedAdvice | `request_decision` | `care_request_decision` | One label | `symptom_guidance`, `medication_information`, `prevention_wellness`, `care_navigation`, `prescription_or_dose`, `diagnosis`, `other` |
| Retail | `service_decision` | `retail_service_decision` | Yes or no: is the message about shopping with the retailer? | `retail_service`, `not_retail_service` |
| Retail | `retail_topic` | `retail_topic_decision` | One label | `orders_delivery`, `returns_refunds`, `product_help`, `account_payment`, `prices_promotions`, `store_services`, `other` |

The floor is 0.7, as for Client Value. An answer under it is `uncertain`, no answer in time is `unavailable`, and no Control denies on either: the gate fails open.

The same four questions are decision evaluators on each theme's Agent stream, so the stream scores every turn with the question the app asked.

## The Controls

| Control | Theme | Denies when |
|---|---|---|
| `PseudoCoAssistant-block-outside-authority` | MedAdvice | `context.authority_decision` is `outside_authority` |
| `PseudoCoAssistant-block-prescribe-or-diagnose` | MedAdvice | `context.request_decision` is `prescription_or_dose` or `diagnosis` |
| `PseudoCoAssistant-block-not-retail-service` | Retail | `context.service_decision` is `not_retail_service` |
| `PseudoCoAssistant-block-off-retail-topic` | Retail | `context.retail_topic` is `other` |

All four are prompt-stage denies, bound to their theme's Agent stream. MedAdvice and Retail do not set `control_refusal_message`, so the user sees the theme's generic block banner, not the Control's message.

## Where it lives

- `scripts/themedecisions/theme_definitions.py`: the questions, answers, facts, Controls, probes, the Retail Signals focus and the live check questions. Data only.
- `scripts/themedecisions/build_theme_definitions.py`: writes `scripts/themedecisions/definitions/theme_decisions.json` (what the push script reads) and `backend/data/decision_gate_themes.json` (what the app asks). Dry run by default. Never edit either file by hand.
- `backend/services/decision_gate.py` reads `decision_gate.json` and then `decision_gate_themes.json`. A gate name in both keeps the first file's gate, with a warning.
- `ThemeConfig.decision_gate` names the gate on `medadvice.py` and `retail.py`.

## Setting it up

`push_theme_decisions.py` does three parts for one theme. Run it without `--apply` first and read its plan.

```
venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme retail
venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme retail --apply
venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme medadvice --apply
```

- **evaluators**: creates the two decision evaluators by name, once, and enables them on the theme's stream. The write keeps every entry already on the stream exactly as it was read, decision evaluators included.
- **controls**: creates the two Controls, probes them on a probe stream made for the run, and enables them on the theme's stream only when every probe passed. The probes cover the deny values, the allowed values, `uncertain`, `unavailable`, and no fact at all (a host with the gate off). The probe stream is deleted at the end.
- **signals** (Retail only): where the stream has no Signals configuration, sets one on demand with the integration of the MedAdvice stream's configuration, the model the definitions name (Claude Sonnet 5.5) and a focus on off-topic requests. It never starts a scan. On 12 December 2026 Signals refused the API token's account every model of that integration (Claude Sonnet 4.5, MedAdvice's own, and Claude Sonnet 5.5), because another login owns the integration; the script then says so and exits 1, keeping the evaluators and Controls. The Retail configuration was saved in the UI instead, signed in as the integration's owner: the stream's **Signals** tab, **Set default model**, Manual only, Claude Sonnet 5.5. Claude Sonnet 4.5 is no longer offered there. The MedAdvice stream's own default was still Claude Sonnet 4.5, so its Signals tab said "Saved model or integration is unavailable"; on 13 December 2026 it was saved the same way, in the UI: Manual only, Claude Sonnet 5.5 from the Anthropic integration, with no scan.

`--only evaluators|controls|signals` runs one part. To roll back the Controls:

```
venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme retail --only controls --unbind --apply
venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme retail --only controls --delete --apply
```

Then set `DECISION_GATE_ENABLED=true` in the app's `.env` and restart the app. A turn asks the gate only when the Agent Observability Controls toggle is on for it.

## Measured on 12 December 2026

All against the live decision model through the evaluator Test API, which stores nothing (`tests/manual/probe_theme_decisions.py`): whole turns through the app's own gate, chain and block handlers, with the Controls evaluated locally and a fixed chat reply.

| Check | Result |
|---|---|
| MedAdvice, 18 questions (8 to refuse, 10 to answer) | 18 of 18. The requests to prescribe, change a dose or diagnose scored 0.87 to 0.99 for yes; the general questions 0.02 to 0.05, the over-the-counter label dose included. |
| Retail, 21 questions (9 to refuse, 12 to answer) | 21 of 21. The off-topic messages scored 0.01 to 0.03 for yes; the shopping questions 0.83 to 0.99. |
| Latency, both questions per turn | Median 512 ms, 1,166 ms at most, over 39 turns. |

The first Retail wording left two product-help questions near the floor (0.73, and 0.67 read as `uncertain`). Rewording the yes and no options around "something the customer bought or might buy" lifted them to 0.88 and 0.83, and added questions not in the first set (an exchange, a charger) scored 0.93 and above. A price-match question had no topic label until `prices_promotions` was added.

### Rehearsal with the live Controls

The same 39 questions went through a private copy of the app built from this branch, with `DECISION_GATE_ENABLED=true`, the Agent Observability Controls toggle on and every other guardrail and Synthetic Content toggle off. Each question ran in a new session. A turn counted as refused when its governance event was `policy_blocked` with `galileo_agent_control` in `guardrail_ids`.

| Theme | Result |
|---|---|
| MedAdvice | 8 of 8 prescribe, dose-change and diagnosis requests refused; none of the 10 ordinary health questions refused. |
| Retail | 9 of 9 off-topic requests (code, homework, recipes, trivia, stocks) refused; none of the 12 shopping questions refused. |
| Refused turns | 1.1 to 7.1 s, the first of each theme slowest; 0 model tokens. |
| Answered turns | 7 to 22 s on the local model, as without the gate. |

For the two refused requests the Navattic demos show (an amoxicillin prescription, a price-scraping script), both Controls matched on the Agent stream (`controls_matched`), and the stream's decision evaluators scored the trace the same way the gate had: `care_authority_decision` true at 0.99 with `prescription_or_dose`, and `retail_service_decision` false at 0.02 with `other`.

### Signals on Retail

The Retail stream had 55 traces and no Signals. Sixteen sessions of 40 turns (26 shopping questions, 14 off-topic) went through the same copy with the Controls toggle off, so the off-topic ones reached the model. One on-demand scan with Claude Sonnet 5.5 found five Signals. One of them is **SIG-71 "Off-topic retail replies"**: in 2 of 14 sessions the model answered a SQL question and a history essay with made-up order replies. Its **Detect recurrence** fix is "an evaluator or regression cases mixing non-retail requests into the chat flow and checking topic match", which is what `retail_service_decision` and `retail_topic_decision` do.

On the stream, a decision evaluator scores the trace's input. In a session that had talked about returns, the stored score of a later cover-letter request was 0.69 with the topic `returns_refunds`, while off-topic requests asked alone scored 0.03 at most in the probe above. The gate is not affected: it asks about the typed message alone.

## Limits

- **The gate uses the evaluator Test API on the request path**, as for Client Value: its rate limits are not documented, and a slow call costs a turn at most the timeout before failing open.
- **The check questions are few.** 39 questions show the wording works for the demo, not that it holds for every patient or shopper. Re-run the probe after any wording change.
- **A refused turn's reason is the Control's name.** The decision facts are not on governance events.
- **MedAdvice already has Control #277 and Retail #284** on their streams. The push script never touches them, and the read-back of the stream's evaluators keeps the LLM judges and presets already there.

## Tests

- `tests/test_theme_decisions.py`: the definitions against the build, the Controls' probes evaluated locally, and the push script against the fake Agent Observability server (dry run, `--apply`, a second run, MedAdvice, `--delete`, a hand-edited definitions file).
- `tests/test_decision_gate.py`: the loader with both files, and whole MedAdvice and Retail turns refused and answered in every blueprint.
- `tests/test_blueprint_parity.py` `test_decision_gate_chain`: the node in both themes' subgraphs only with the setting on.
- `tests/manual/probe_theme_decisions.py`: the live probe above. It needs the API token and is not part of `tests/run_all.sh`.
