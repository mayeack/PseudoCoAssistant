#!/usr/bin/env python3
"""push_theme_decisions.py: the decision evaluators and Controls of the MedAdvice and Retail gates.

    venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme retail            # dry run
    venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme retail --apply    # create, probe, enable
    venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme medadvice --only controls --unbind --apply
    venv/bin/python scripts/themedecisions/push_theme_decisions.py --theme retail --only signals --apply

What it changes, all of it on the theme's own Agent stream in the project
"PseudoCo Assistant" (docs/theme-decision-models.md):

- **evaluators**: the gate's two decision evaluators (created once, in the
  project, by name) enabled on the stream. The run reads the stream's whole
  evaluator list, decision evaluators included, and writes every entry it
  does not add back exactly as it was read (push_evaluators.push).
- **controls**: the gate's two deny Controls, probed on a probe stream made
  for the run and enabled on the theme's stream only when every probe passed
  (push_controls.push). Only the Controls named in
  scripts/themedecisions/definitions/theme_decisions.json are ever created,
  bound, unbound or deleted. They deny only on facts the app's decision gate
  sets, so on a host with DECISION_GATE_ENABLED off they never match.
- **signals** (Retail only): a Signals configuration where the stream has
  none, on demand, with the integration of the MedAdvice stream's
  configuration and the definitions' model and focus (the MedAdvice model when
  the definitions name none). Never starts a scan; a stream
  that already has one is left as it is.

Dry run by default: the transport refuses everything but GET (and the
read-only scorer list query). Credential and realm: as
scripts/clientvalue/push_controls.py (SPLUNK_AO_CONTROL_TOKEN, else the
Keychain). The definitions are generated: run build_theme_definitions.py, never
edit theme_decisions.json by hand; a file that differs from what
theme_definitions.py builds is refused before any call.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

HERE = Path(__file__).resolve().parent
CLIENTVALUE = HERE.parent / "clientvalue"
for p in (str(CLIENTVALUE), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import theme_definitions as D  # noqa: E402
import push_controls  # noqa: E402
import push_evaluators  # noqa: E402

DEFINITIONS_FILE, REPO = D.DEFINITIONS_FILE, D.REPO
from cvsetup.cli import Deps, connect, reporter  # noqa: E402
from cvsetup.common import Redactor, Run, SetupError  # noqa: E402

SCRIPT = "push_theme_decisions"
PARTS = ("evaluators", "controls", "signals")
#: Whose Signals configuration a new one copies its model and integration from.
SIGNALS_TEMPLATE_STREAM = "MedAdvice"


def committed(repo: Optional[Path] = None) -> Dict[str, Any]:
    """The committed definitions, refused when they differ from what
    theme_definitions.py builds (a hand edit, or a build not run)."""
    path = Path(repo or REPO) / DEFINITIONS_FILE
    data = json.loads(path.read_text(encoding="utf-8"))
    if data != json.loads(json.dumps(D.build_definitions_file())):
        raise SetupError(f"{DEFINITIONS_FILE} differs from what theme_definitions.py builds: run "
                         "scripts/themedecisions/build_theme_definitions.py --apply")
    return data


def signals(ao, run: Run, theme: Dict[str, Any], prefs: Optional[Dict[str, str]]) -> int:
    if not prefs:
        run.line(f"skip       Signals: the {theme['evaluators']['agent_stream']} definitions name none")
        return 0
    pid = ao.project_id(D.PROJECT)
    streams = ao.streams(pid)
    name = theme["evaluators"]["agent_stream"]
    sid = streams.get(name)
    if not sid:
        run.fail(f"Agent stream {name!r} does not exist")
        return 1
    current = ao.signals_configuration(pid, sid)
    if current is not None:
        run.line(f"ok         Signals configuration on {name!r} exists; left as it is (model "
                 f"{current.get('model')!r}, {current.get('run_mode')})")
        return 0
    tsid = streams.get(SIGNALS_TEMPLATE_STREAM)
    template = ao.signals_configuration(pid, tsid) if tsid else None
    if not template or not template.get("model"):
        run.fail(f"no Signals configuration on {SIGNALS_TEMPLATE_STREAM!r} to take the model and integration from")
        return 1
    model = prefs.get("model") or template["model"]
    body = {"model": model, "integration_id": template.get("integration_id"), "run_mode": "ON_DEMAND",
            "schedule": None, "scheduled_runs_enabled": False,
            "user_preferences": {"focus_on": prefs["focus_on"], "dont_focus_on": prefs["dont_focus_on"]}}
    if run.apply:
        try:
            ao.put_signals_configuration(pid, sid, body)
        except SetupError as exc:
            # Seen on 12 December 2026: the token's account was refused every
            # model of an integration another login owns, which that login could
            # save in the UI. Say what to do; the other parts are not undone.
            run.fail(f"Signals configuration on {name!r} not set: {exc}. Set it on the stream's Signals "
                     "settings page (Set default model) signed in as the integration's owner: Manual only, "
                     f"model {model!r}")
            return 1
        run.line(f"set        Signals configuration on {name!r}: model {model!r}, on demand, no "
                 "schedule (no scan started)")
    else:
        run.line(f"would set  Signals configuration on {name!r}: model {model!r} and the integration "
                 f"of {SIGNALS_TEMPLATE_STREAM!r}, on demand, no schedule")
    return 0


def main(argv: Optional[Sequence[str]] = None, deps: Optional[Deps] = None, repo: Optional[Path] = None) -> int:
    deps = deps or Deps()
    ap = argparse.ArgumentParser(prog="push_theme_decisions.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--theme", required=True, choices=sorted(D.THEMES))
    ap.add_argument("--only", choices=PARTS, action="append", help="one part (repeatable; default: all three)")
    ap.add_argument("--apply", action="store_true", help="change things (default: dry run)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--unbind", action="store_true", help="controls: remove the two Controls' bindings")
    mode.add_argument("--delete", action="store_true", help="controls: remove their bindings and delete them")
    args = ap.parse_args(argv)
    parts: List[str] = args.only or list(PARTS)
    if (args.unbind or args.delete) and parts != ["controls"]:
        ap.error("--unbind and --delete work on the Controls only: add --only controls")
    redactor = Redactor()
    mode_name = "delete" if args.delete else "unbind" if args.unbind else "push"
    out = reporter(SCRIPT, deps, redactor, f"{args.theme}-{mode_name}" + ("" if args.apply else "-dry-run"))
    run = Run(out=out, apply=args.apply)
    try:
        theme = committed(repo)["themes"][args.theme]
        ao, where = connect(deps, redactor, args.apply, need=True)
        run.line(f"push_theme_decisions {args.theme} {mode_name}{'' if args.apply else ' (dry run)'}: "
                 f"{', '.join(parts)}; token from {where}")
        rc = 0
        for part in parts:
            run.line("")
            run.line(f"== {part}")
            if part == "evaluators":
                rc |= push_evaluators.push(ao, run, theme["evaluators"], categorical=False, new_version=False,
                                           decision=True)
            elif part == "controls":
                defs = theme["controls"]
                if args.unbind or args.delete:
                    rc |= push_controls.rollback(ao, run, defs, delete=args.delete)
                else:
                    left: List[str] = []
                    rc |= push_controls.push(ao, run, defs, left, defs)
                    if left:
                        run.line(f"left disabled on {defs['agent_stream']}: {', '.join(left)}")
            else:
                rc |= signals(ao, run, theme, theme.get("signals"))
        run.line(f"RESULT: {args.theme} {mode_name}: {run.failed} failed")
        return rc or (1 if run.failed else 0)
    except SetupError as exc:
        run.line(f"push_theme_decisions: {exc}")
        run.line(f"RESULT: {args.theme} {mode_name}: stopped")
        return 2
    finally:
        out.close()


if __name__ == "__main__":
    sys.exit(main())
