#!/usr/bin/env python3
"""setup_stream.py: the Agent stream "Client Value" in Splunk Agent Observability.

    venv/bin/python scripts/clientvalue/setup_stream.py            # dry run: what exists, what would change
    venv/bin/python scripts/clientvalue/setup_stream.py --apply    # create it and set it up

Definitions: scripts/clientvalue/definitions/stream.json. --apply, in order:
  1. finds the stream "Client Value" in the project "PseudoCo Assistant", or
     creates it (POST /projects/{id}/log_streams). The app's first logged
     Client Value turn would also create it; creating it first means the
     Controls and evaluators can be attached before any traffic;
  2. applies the stream's metric settings: every trace scored, no sampling
     (segment_filters []), keeping whatever evaluators are already enabled,
     each written back exactly as it was read (push_evaluators.py enables
     them);
  3. copies the project view "AI Trust Lab" of the MedAdvice stream (its
     Tracing table layout) to the Client Value stream and makes it the
     stream's default, unless a view of that name is already there. Only a
     view whose run_id is the Client Value stream's id counts as its view,
     and set-default is only ever called on one;
  4. writes the stream's Signals configuration (PUT .../signals/configuration):
     the three groups to look for and what to ignore, on demand, no
     schedule. A configuration that already says that is left alone; one
     that differs is replaced, keeping the model and integration it has. A
     stream with no configuration yet needs the tenant's model and
     integration, given with --signals-model and --signals-integration-id;
     without both, nothing is written and the text is printed to paste. It
     never starts, schedules or lists a Signals scan: a scan of this stream
     is a human's decision.

Credential and realm: as push_controls.py. A dry run only reads.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvsetup.cli import Deps, connect, reporter  # noqa: E402
from cvsetup.common import Redactor, Run, SetupError, definition  # noqa: E402

SCRIPT = "setup_stream"
VIEW_COPY_KEYS = ("description", "view_data", "filter_tree")


def signals_preferences(defs: Dict[str, Any]) -> Dict[str, str]:
    """The Signals user_preferences the definitions give: each group as one
    numbered line with its examples, then what to ignore."""
    sig = defs["signals"]
    focus = "\n".join(f"{i}. {g['group']}: {g['look_for']} Examples: " + "; ".join(g["examples"]) + "."
                      for i, g in enumerate(sig["groups"], 1))
    return {"focus_on": focus, "dont_focus_on": sig["ignore"]}


def signals_text(defs: Dict[str, Any]) -> str:
    """The same two texts this script writes, laid out for pasting by hand."""
    prefs = signals_preferences(defs)
    return "\n".join([
        f"Signals configuration for the Agent stream {defs['agent_stream']!r}, to paste in the stream's "
        "Signals settings (shown when this run could not write it; pasting it starts no scan):", "",
        "Focus on:", prefs["focus_on"], "",
        "Don't focus on:", prefs["dont_focus_on"]])


def signals(ao, run: Run, defs: Dict[str, Any], pid: str, sid: str,
            model: Optional[str] = None, integration_id: Optional[str] = None) -> None:
    """Step 4: the stream's Signals configuration, on demand, no schedule.
    Only GET and PUT .../signals/configuration; no scan is ever started."""
    prefs = signals_preferences(defs)
    current = ao.signals_configuration(pid, sid)
    if current is None:
        if not (model and integration_id):
            run.line("not written  Signals configuration: the stream has none yet, and a new one needs "
                     "--signals-model and --signals-integration-id (the tenant's model and integration)")
            run.line("")
            run.line(signals_text(defs))
            return
        severities = None
    else:
        have = current.get("user_preferences")
        have = have if isinstance(have, dict) else {}
        if (have.get("focus_on") == prefs["focus_on"] and have.get("dont_focus_on") == prefs["dont_focus_on"]
                and current.get("run_mode") == "ON_DEMAND" and current.get("scheduled_runs_enabled") is False
                and current.get("schedule") is None):
            run.line("ok         Signals configuration: the three groups and what to ignore, on demand, no schedule")
            return
        # the tenant's own choices stay: its model, its integration (which may
        # be none) and who is notified
        model, integration_id = current.get("model") or model, current.get("integration_id")
        if not model:
            raise SetupError("the stream's Signals configuration names no model: pass --signals-model")
        severities = current.get("notification_severities")
    body: Dict[str, Any] = {"model": model, "integration_id": integration_id, "run_mode": "ON_DEMAND",
                            "schedule": None, "scheduled_runs_enabled": False, "user_preferences": prefs}
    if severities is not None:
        body["notification_severities"] = severities
    if run.apply:
        ao.put_signals_configuration(pid, sid, body)
        run.line(f"set        Signals configuration: model {model!r}, on demand, no schedule")
    else:
        run.line(f"would set  Signals configuration: model {model!r}, on demand, no schedule")


def setup(ao, run: Run, defs: Dict[str, Any], model: Optional[str] = None,
          integration_id: Optional[str] = None) -> int:
    pid = ao.project_id(defs["project"])
    streams = ao.streams(pid)
    name = defs["agent_stream"]
    sid = streams.get(name)
    if sid:
        run.line(f"ok         Agent stream {name!r} exists ({sid})")
    elif run.apply:
        sid = ao.create_stream(pid, name)
        run.line(f"created    Agent stream {name!r} ({sid})")
    else:
        run.line(f"would create the Agent stream {name!r}; the rest needs it, so the dry run stops here")
        run.line("")
        run.line(signals_text(defs))
        return 0

    # metric settings
    current = ao.metric_settings(pid, sid)
    want = defs["metric_settings"]["segment_filters"]
    if (current.get("segment_filters") or []) == want and current.get("segment_filters") is not None:
        run.line("ok         metric settings: every trace scored, no sampling")
    elif run.apply:
        # The evaluators already enabled go back exactly as they were read:
        # every one of them, the decision evaluators included (cvsetup/ao.py
        # reads them with the capability header), at the revision read.
        ao.patch_metric_settings(pid, sid, {"scorers": [s for s in current.get("scorers") or []
                                                        if isinstance(s, dict)],
                                            "segment_filters": want}, read=current)
        run.line("set        metric settings: every trace scored, no sampling (evaluators kept)")
    else:
        run.line("would set  metric settings: every trace scored, no sampling")

    # the view
    v = defs["view"]
    src = streams.get(v["source_stream"])
    mine = {x.get("name"): x for x in ao.views(pid, sid)}
    have = mine.get(v["name"])
    if have:
        default = have.get("is_default")
        if default or not v.get("set_default"):
            run.line(f"ok         view {v['name']!r} is on the stream{' (default)' if default else ''}")
        elif run.apply:
            ao.set_default_view(pid, have["id"])
            run.line(f"set        view {v['name']!r} as the stream's default")
        else:
            run.line(f"would set  view {v['name']!r} as the stream's default")
    elif not src:
        run.fail(f"the source stream {v['source_stream']!r} for the view {v['name']!r} does not exist")
    else:
        source = {x.get("name"): x for x in ao.views(pid, src)}.get(v["name"])
        if not source:
            run.fail(f"no project view {v['name']!r} on {v['source_stream']!r} to copy")
        elif run.apply:
            body = {"project_id": pid, "run_id": sid, "component": v["component"], "visibility": "project",
                    "name": v["name"], "filter_schema_version": 1}
            body.update({k: source.get(k) for k in VIEW_COPY_KEYS if source.get(k) is not None})
            created = ao.create_view(pid, body)
            run.line(f"copied     view {v['name']!r} from {v['source_stream']!r}")
            if created.get("run_id") not in (None, sid):
                run.fail(f"the copied view {v['name']!r} came back on another stream; not made a default")
            elif v.get("set_default") and created.get("id"):
                ao.set_default_view(pid, created["id"])
                run.line(f"set        view {v['name']!r} as the stream's default")
        else:
            run.line(f"would copy view {v['name']!r} from {v['source_stream']!r} and make it the default")

    signals(ao, run, defs, pid, sid, model, integration_id)
    if not run.apply:
        run.line("")
        run.line("Dry run: nothing changed.")
    return 1 if run.failed else 0


def main(argv: Optional[Sequence[str]] = None, deps: Optional[Deps] = None) -> int:
    deps = deps or Deps()
    ap = argparse.ArgumentParser(prog="setup_stream.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--apply", action="store_true", help="change things (default: dry run)")
    ap.add_argument("--signals-model", metavar="MODEL",
                    help="model for a new Signals configuration (only used when the stream has none)")
    ap.add_argument("--signals-integration-id", metavar="ID",
                    help="integration for a new Signals configuration (only used when the stream has none)")
    args = ap.parse_args(argv)
    defs = definition("stream.json")
    redactor = Redactor()
    out = reporter(SCRIPT, deps, redactor, "apply" if args.apply else "dry-run")
    run = Run(out=out, apply=args.apply)
    try:
        ao, where = connect(deps, redactor, args.apply)
        run.line(f"setup_stream{'' if args.apply else ' (dry run)'}: {defs['agent_stream']!r} in {defs['project']!r}")
        if ao is None:
            run.line(f"No live read: {where}")
            run.line("")
            run.line(signals_text(defs))
            return 0
        run.line(f"token from {where}")
        rc = setup(ao, run, defs, args.signals_model, args.signals_integration_id)
        run.line(f"RESULT: setup_stream: {run.failed} failed")
        return rc
    except SetupError as exc:
        run.line(f"setup_stream: {exc}")
        run.line("RESULT: setup_stream: stopped")
        return 2
    finally:
        out.close()


if __name__ == "__main__":
    sys.exit(main())
