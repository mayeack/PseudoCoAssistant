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
  4. prints the Signals configuration to paste: the three groups to look for
     and what to ignore. The probe of 2026-12-03 did not show how to write
     it through the API, so this script does not try. It never starts a
     Signals scan: a scan of this stream is a human's decision.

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


def signals_text(defs: Dict[str, Any]) -> str:
    sig = defs["signals"]
    lines = [f"Signals configuration for the Agent stream {defs['agent_stream']!r} "
             "(paste it in the stream's Signals settings; this script does not write it and never starts a scan):", ""]
    for i, g in enumerate(sig["groups"], 1):
        lines.append(f"{i}. {g['group']}: {g['look_for']}")
        for ex in g["examples"]:
            lines.append(f"   - {ex}")
    lines += ["", sig["ignore"]]
    return "\n".join(lines)


def setup(ao, run: Run, defs: Dict[str, Any]) -> int:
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
        # The evaluators already enabled go back exactly as they were read.
        ao.patch_metric_settings(pid, sid, {"scorers": [s for s in current.get("scorers") or []
                                                        if isinstance(s, dict)],
                                            "segment_filters": want})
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

    run.line("")
    run.line(signals_text(defs))
    if not run.apply:
        run.line("")
        run.line("Dry run: nothing changed.")
    return 1 if run.failed else 0


def main(argv: Optional[Sequence[str]] = None, deps: Optional[Deps] = None) -> int:
    deps = deps or Deps()
    ap = argparse.ArgumentParser(prog="setup_stream.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--apply", action="store_true", help="change things (default: dry run)")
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
        rc = setup(ao, run, defs)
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
