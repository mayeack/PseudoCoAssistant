# AI Trust Console

The AI Trust Console is the facilitator's page for the identity labs. It triggers the synthetic Duo sign-in scenarios, issues single-use passcodes for the lab identities, and sets the workshop code. Since 4.25.0 it is a page of PseudoCo Assistant, at `/trust-console-ui`. Before that it was a separate server on port 8766.

It runs **the same terminal commands** the facilitator would type, shows their output live, and answers their prompts ("Press Enter", "Type yes") with buttons. It adds no sign-in logic of its own, so the page and the terminal always behave the same.

## Open it

In the app, open **Settings** (unlock it with the Settings code), then click **AI Trust Console** in the header, next to **Lock Settings**. Or go straight to:

```
https://pseudocoassistant.com/trust-console-ui
http://localhost:8001/trust-console-ui
```

A browser that has not unlocked Settings is sent to the Settings login first, then on to the console. The chat page's Application Theme picker also lists the console, under **Facilitator**, once this browser has unlocked Settings.

Since 4.26.0 the console is part of the live app: it opens through the public URL and from any computer, behind the Settings code. Up to 4.25.0 it opened only in the browser of the computer running the app. See "Who can open it".

## What it needs

The console's tools, registry and state stay **outside the repository**, in `TRUST_CONSOLE_HOME` (default `~/.pseudoco-lab5`):

| Path | What it is |
|---|---|
| `console/registry.json` | Scenarios, batch titles, the fixed argv of every action, notes and commands |
| `scripts/spike_batch*.py` | The batch runners. Each one's `ARMS` is read on the fly |
| `scripts/next_passcode.py` | The roster, and the next HOTP passcode for one identity |
| `scripts/workshop_code.py` | Sets, shows, checks and revokes the workshop code in Duo |
| `venv/bin/python` | The interpreter the tools run in |
| `console/runs/` | One log per run, plus `index.jsonl` (mode 600) |
| `console/workshop-code.json` | The workshop code's state. It holds no secret |

They stay out of the repository because the batch scripts and the registry carry third-party addresses, and the secrets the tools read live in the macOS Keychain. A host without that folder has no console: the page and every route answer 404. Nothing needs to be set on a workshop box.

| Setting | Default | Meaning |
|---|---|---|
| `TRUST_CONSOLE_ENABLED` | `true` | `false` turns the page and the API off |
| `TRUST_CONSOLE_HOME` | `~/.pseudoco-lab5` | Where the tools, the registry and the state are |

For a test copy, the variables the standalone server read still repoint single paths: `LAB5_CONSOLE_REGISTRY`, `LAB5_CONSOLE_SCRIPTS`, `LAB5_CONSOLE_RUNS`, `LAB5_CONSOLE_PYTHON`, `LAB5_CONSOLE_WT` and `WORKSHOP_CODE_STATE`.

## Who can open it

The console issues real Duo passcodes, starts real sign-ins and sets the workshop code. The room access key is not enough to protect that: every attendee holds it. So the console sits behind the **Settings code**, the second gate the Settings page already had (`backend/middleware/settings_gate.py`).

### The Settings code

- It comes only from `SETTINGS_ACCESS_CODE` in `.env`. There is no built-in code: the repository is public, and the code it used to carry (up to 4.25.0) no longer unlocks anything.
- `scripts/settings_code.py` makes one. It generates a random code (five groups of four characters, about 99 bits), writes it to `.env` (after a 0600 backup), prints it once, and with `--restart` restarts the app. The app reads `.env` at start, so the new code works after the restart.

  ```bash
  venv/bin/python scripts/settings_code.py --restart
  ```

- Running it again **rotates** the code. The Settings cookie is derived from the code, so every browser that unlocked Settings or the console with the old one is locked out at once.
- `--status` says whether a code is set, and never prints it.
- A host without a code (or with one under 12 characters) keeps Settings and the console locked: the login page says so and accepts nothing.
- The code is on the log-redaction list, like `ACCESS_KEY`.

### What every request needs

`backend/trust_console/guard.py` checks, in order:

1. **A console on this host.** The switch is on and the tools folder is there. Otherwise the page and every route answer the 404 an unknown path gets.
2. **The Settings unlock**: the `md_settings` cookie for this host's current code. Without it the page redirects to `/settings-login?next=/trust-console-ui`, and the API answers 403 ("Settings is locked"). **Lock Settings** locks the console too.
3. For the API, **the per-launch token** the page carries (`X-Console-Token`). Another site cannot read it. After the app restarts, reload the page.
4. For the API, **the page's own `Origin`** when the browser sends one: the scheme and host serving the page (`https://pseudocoassistant.com` through the tunnel, `http://localhost:8001` on the Mac). Anything else is refused.

The room access key stays the outer gate in front of all of it. `GET /api/server-info` answers `trust_console: true` only to a browser that passed 1 and 2, which is what shows the picker entry and the Settings link.

The page is `backend/trust_console/page.html`, not a file in `frontend/`, so the `/static` mount never serves it.

## What the page shows

- **Dashboard.** The next CII judging, the cut-off countdown, runnable arms, the last run, and a table of login scenarios.
- **Run Console.** One tile per login scenario. **Trigger Now** sends every runnable arm of the scenario in one `run --only A,B` of its batch, after a confirmation. **Dry run** walks the same arms and sends nothing. **How it's judged** opens the details. The run's output, its prompts and Stop sit under the tiles.
- **Run History.** Every run, with its log.
- **Batch pages.** Plan, Dry run, Run and Verify for a whole batch, and one card per arm.
- **Persona Tools.** The registry's other commands.
- **Passcodes.** The workshop code card, and one card per lab identity with **Get passcode**.
- **Chat.** Back to the chat page.

## Rules the code keeps

- **argv comes from the registry.** The browser names a registry id (a batch action, an arm, a scenario tile or a command) and ticks options that entry lists. `engine.build` makes the argv from `registry.json` and the scripts' own `ARMS`, never from text the page sent. A free-text answer to a prompt is one short line without control characters.
- **One run at a time.** The HOTP counters and the Duo pushes must not interleave. A second run is refused while one is running or stopping.
- **A passcode or the workshop code is never logged.** `issue_passcode` and `workshop_code_action` are separate paths from `start_run`. They return the value in that one response and write no run log, no index row and no log record. The workshop code reaches its tool on stdin, never in argv. The routes log no body.
- **The tools get a small environment** (`engine._child_env`): home, path, locale, proxy and CA settings. The app's environment holds provider and Splunk credentials the tools have no use for.
- **No request spans.** `run.sh` adds `trust-console` to the excluded URLs, so the page and its API never appear in APM.
- **The registry, the scripts and their state never enter the repository.**

## Keeping scenarios in sync

Nothing changed here. The batch scripts are discovered automatically, and `registry.json` holds everything else. When a sign-in scenario is added, changed, confirmed, refuted or retired, update `registry.json` (and the batch script) in the same change. The page picks it up on its next refresh.

## The standalone server

`~/.pseudoco-lab5/console/start.sh` still starts the old server on port 8766, from its own copies of the page and the engine. Those copies are frozen: new work goes into `backend/trust_console/`. The two share the registry, the scripts and the run history, and each allows one run at a time on its own, so use one of them at a time.

## Files

| File | What it is |
|---|---|
| `backend/trust_console/engine.py` | Registry loader, argv builder and run manager. No FastAPI |
| `backend/trust_console/guard.py` | The Settings-code rule, the token and the Origin check |
| `backend/trust_console/page.html` | The page (inline CSS and JS, no external assets, dark only) |
| `backend/routers/trust_console.py` | `/api/trust-console/*` |
| `tests/test_trust_console.py` | The regression suite, over a fake home (`tests/trust_console_fakes.py`) |
| `backend/middleware/settings_gate.py` | The Settings code and its cookie |
| `scripts/settings_code.py` | Generates (or rotates) the Settings code in `.env` |

## API

Every route is under `/api/trust-console`, behind the Settings unlock, with the token.

| Route | What it does |
|---|---|
| `GET /state` | Everything the page draws: batches, scenarios, commands, roster, workshop-code status, history, the live run |
| `POST /run` | Starts a registry target: `{target: {type: action\|arm\|command\|scenario, ...}, options: {...}}` |
| `GET /runs/{id}?offset=N` | A run's output from `offset`, its status, and whether it waits for an answer |
| `POST /runs/{id}/input` | Answers a prompt: `{text}` |
| `POST /runs/{id}/stop` | Ctrl-C, then terminate after 5 s |
| `POST /passcode` | `{user}`: the identity's next passcode, in this response only |
| `POST /workshop-code/{set\|show\|revoke\|check}` | The workshop code in Duo |

A refusal from the engine is a 409 with `{"error": "..."}` in its own words.

## Testing without sending anything

```bash
venv/bin/python tests/test_trust_console.py
```

The suite runs the console over a temp folder with fake tools. It never reads `~/.pseudoco-lab5` and sends nothing to Duo. Against the real tools, a tile's **Dry run** is the end-to-end check: it walks the arms and sends nothing.
