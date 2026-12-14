#!/usr/bin/env python3
"""push_controls.py: the five Client Value Controls in Splunk Agent Observability.

    venv/bin/python scripts/clientvalue/push_controls.py                    # dry run: what exists, what would change
    venv/bin/python scripts/clientvalue/push_controls.py --apply            # create or update, probe, then enable
    venv/bin/python scripts/clientvalue/push_controls.py --unbind [--apply] # rollback: remove their bindings
    venv/bin/python scripts/clientvalue/push_controls.py --delete [--apply] # rollback: delete them and the probe stream
    venv/bin/python scripts/clientvalue/push_controls.py --decision [--apply | --unbind | --delete]
                                                                            # the two decision Controls instead

The definitions are scripts/clientvalue/definitions/controls.json (generated
from clients.json by build_definitions.py). Only the five Controls named
there are ever created, changed, bound, unbound or deleted: a file passed
with --definitions that names any other Control, or another project, Agent
stream or probe stream, or holds a Control without a well-formed ``data``
(scope, condition, action) or without a non-empty ``probes`` list, or a
probe fact that is not a non-empty string, is refused (exit 2) before any
call.

--apply, in order:
  1. finds the project and the Agent stream "Client Value" (setup_stream.py
     creates it), and creates the probe stream "Client Value control probe"
     for this run's probes (one an earlier run left behind is reused); it
     never receives traffic;
  2. creates each Control (PUT /controls) or updates its data in place
     (PUT /controls/{id}/data). A Control whose data already equals the
     definition is left as it is (no PUT, its binding untouched). A Control
     that is updated and already bound and enabled on the Client Value
     stream has that binding switched off first;
  3. binds each Control to the probe stream (enabled) and to the Client Value
     stream (DISABLED);
  4. probes each Control through POST /evaluation against the probe stream,
     with the fixtures in controls.json (at least one must-match and two
     must-not-match each), under the agent pseudoco-assistant-agent;
  5. enables a Control's binding on the Client Value stream only when every
     probe gave the expected action and no Control errored (one erroring
     Control fails the whole stage open). A failed probe leaves it disabled
     (and disables an unchanged one that was enabled);
  6. removes the five Controls' bindings on the probe stream and deletes it,
     so only "Client Value" stays in the project between runs. A probe
     stream that holds another Control's binding is kept. A run that stops
     on an error still tries this, and says so if it cannot.

The RESULT line names every one of the committed five left disabled on the
Client Value stream, also when the run stops half-way (an API error after a
binding was held off) and also one a --definitions file leaves out: before
the first change, the list starts with every one of the five whose Client
Value binding is missing or disabled, and a Control leaves it only when its
probes pass. A re-run that passes its probes enables them.

--decision (docs/client-value-decision-models.md): the run handles the two
Controls of ``decision_controls`` in controls.json in place of the five, in
every mode, the same way: created or updated, probed on the probe stream,
enabled on the Client Value stream only when every probe passed; --unbind
and --delete remove these two and leave the five alone. A run without
--decision never reads, creates, binds or deletes them. Each of the two
denies on a fact the app's decision gate sets from a decision model's answer
(``context.work_decision``, ``context.topic_decision``), so on a host whose
gate is off (DECISION_GATE_ENABLED, the default) they never match. Not with
--definitions.

Credential: SPLUNK_AO_CONTROL_TOKEN (or SPLUNK_AO_O11Y_API_TOKEN) in the
environment, else the Keychain item pseudoco-splunk-ao-control-token: an API
token with the agent_observability_admin role. Never printed. Realm from
SPLUNK_AO_REALM (default us1). A dry run only reads (GET); with no token it
prints the plan from the definitions file.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvsetup.cli import Deps, connect, reporter  # noqa: E402
from cvsetup.common import Redactor, Run, SetupError, definition, table  # noqa: E402

SCRIPT = "push_controls"


def _cid(c: Dict[str, Any]) -> int:
    return int(c.get("id") or c.get("control_id"))


def _by_control(bindings: List[Dict[str, Any]], ours: Dict[int, str]) -> Dict[int, Dict[str, Any]]:
    return {int(b["control_id"]): b for b in bindings if int(b.get("control_id") or 0) in ours}


def probe_body(defs: Dict[str, Any], probe: Dict[str, Any], target_id: str) -> Dict[str, Any]:
    context: Dict[str, Any] = {"app": "pseudoco-assistant", "session_id": "push-controls-probe",
                               "theme": defs.get("probe_theme") or "clientvalue", "model": "probe", "user": "push-controls-probe",
                               "agent_stream": defs["probe_stream"]}
    context.update(probe["facts"])
    step: Dict[str, Any] = {"type": "llm", "name": "complete_chat", "input": probe["input"], "context": context}
    if probe["stage"] == "post":
        step["output"] = probe.get("output", "")
    return {"agent_name": defs["agent_name"], "stage": probe["stage"], "step": step,
            "target_type": defs["target_type"], "target_id": target_id}


def _action(entry: Dict[str, Any]) -> str:
    action = entry.get("action")
    if isinstance(action, dict):
        action = action.get("decision")
    return str(action or "")


def judge(response: Dict[str, Any], name: str, expect: str) -> Tuple[bool, str]:
    """Did this Control do what the probe expects? Never echoes evaluator text."""
    errors = [e for e in (response.get("errors") or []) if isinstance(e, dict)]
    if errors:
        names = ", ".join(sorted({str(e.get("control_name") or e.get("control_id")) for e in errors}))
        return False, f"error in {names}"
    hit = [m for m in (response.get("matches") or []) if isinstance(m, dict) and m.get("control_name") == name]
    if expect == "no_match":
        return (not hit), ("no match" if not hit else f"matched ({_action(hit[0])})")
    if not hit:
        return False, "no match"
    got = _action(hit[0])
    return got == expect, got


def offline_plan(run: Run, defs: Dict[str, Any], why: str) -> int:
    run.line(f"No live read: {why}")
    run.line("Plan from scripts/clientvalue/definitions/controls.json (nothing sent):")
    rows = [[c["name"], c["data"]["scope"]["stages"][0], c["data"]["action"]["decision"], str(len(c["probes"]))]
            for c in defs["controls"]]
    run.line(table(rows, ["Control", "stage", "action", "probes"]))
    run.line(f"With --apply: create or update each, bind to {defs['probe_stream']!r} (enabled, made for this "
             f"run) and to {defs['agent_stream']!r} (disabled), probe, enable each one whose probes all pass, "
             "then delete the probe stream.")
    return 0


def push(ao, run: Run, defs: Dict[str, Any], left_disabled: Optional[List[str]] = None,
         committed: Optional[Dict[str, Any]] = None) -> int:
    """Create or update, bind, probe, enable. ``left_disabled`` collects, as
    the run goes, every one of the committed five whose binding on the
    Client Value stream is disabled at that moment (also one a --definitions
    file leaves out), so a run that stops half-way can name them."""
    left_disabled = left_disabled if left_disabled is not None else []
    committed = committed or defs
    names = [c["name"] for c in defs["controls"]]
    all_names = [c["name"] for c in committed["controls"]]
    pid = ao.project_id(defs["project"])
    streams = ao.streams(pid)
    sid = streams.get(defs["agent_stream"])
    if not sid:
        run.fail(f"Agent stream {defs['agent_stream']!r} does not exist: run setup_stream.py --apply first")
        return 1
    probe_sid = streams.get(defs["probe_stream"])
    named = ao.controls_named("PseudoCoAssistant-")
    existing = {n: c for n, c in named.items() if n in names}
    ours = {_cid(c): n for n, c in existing.items()}
    stream_bindings = ao.bindings(sid)
    if run.apply:
        # Before any change, and before the next read: every one of the
        # committed five whose binding on the Client Value stream is missing
        # or disabled is left disabled until its probes pass, so a run that
        # stops before reaching it, or a --definitions file that leaves it
        # out, still names it.
        all_existing = {n: c for n, c in named.items() if n in all_names}
        all_real = _by_control(stream_bindings, {_cid(c): n for n, c in all_existing.items()})
        for name in all_names:
            hit = all_existing.get(name)
            b = all_real.get(_cid(hit)) if hit else None
            if not (b and b.get("enabled")) and name not in left_disabled:
                left_disabled.append(name)
    real = _by_control(stream_bindings, ours)
    probe_b = _by_control(ao.bindings(probe_sid), ours) if probe_sid else {}

    if not run.apply:
        rows = []
        for c in defs["controls"]:
            hit = existing.get(c["name"])
            cid = _cid(hit) if hit else None
            b = real.get(cid) if cid else None
            same = bool(hit) and subset(c["data"], ao.control_data(cid))
            state = "missing" if not hit else ("same data" if same else "data differs")
            bound = "not bound" if not b else ("enabled" if b.get("enabled") else "disabled")
            plan = ("create, bind, probe, enable" if not hit else
                    "probe only" if same and b and b.get("enabled") else
                    "probe, enable" if same else
                    "hold off, update, probe, enable" if b and b.get("enabled") else "update, probe, enable")
            rows.append([c["name"], f"#{cid}" if cid else "-", state, bound, plan])
        run.line(table(rows, ["Control", "id", "now", f"on {defs['agent_stream']}", "with --apply"]))
        if probe_sid:
            run.line(f"The probe stream {defs['probe_stream']!r} is left from an earlier run; --apply probes "
                     "there, then deletes it.")
        else:
            run.line(f"--apply creates the probe stream {defs['probe_stream']!r} for its probes and deletes it "
                     "at the end.")
        run.line("Dry run: nothing changed.")
        return 0

    if not probe_sid:
        probe_sid = ao.create_stream(pid, defs["probe_stream"])
        run.line(f"created    the probe stream {defs['probe_stream']!r} for this run's probes")
    # Ours on the probe stream: the committed five that exist now, and any this
    # run creates (added to ``ids`` as it goes).
    known = {_cid(c) for n, c in named.items() if n in all_names}
    ids: Dict[str, int] = {}
    try:
        rc = _probe_and_enable(ao, run, defs, sid, probe_sid, existing, real, probe_b, left_disabled, ids)
    except BaseException:
        try:
            drop_probe_stream(ao, run, defs, pid, probe_sid, known | set(ids.values()))
        except Exception as exc:  # the first error is the one reported
            run.line(f"could not delete the probe stream {defs['probe_stream']!r} ({type(exc).__name__}); "
                     "the next --apply deletes it")
        raise
    drop_probe_stream(ao, run, defs, pid, probe_sid, known | set(ids.values()))
    return rc


def drop_probe_stream(ao, run: Run, defs: Dict[str, Any], pid: str, probe_sid: str, ours: set) -> None:
    """Remove our bindings on the probe stream, then the stream itself, unless
    another Control is still bound to it."""
    bindings = ao.bindings(probe_sid)
    for b in bindings:
        if int(b.get("control_id") or 0) in ours:
            ao.delete_binding(int(b["id"]))
    others = [b for b in bindings if int(b.get("control_id") or 0) not in ours]
    if others:
        run.line(f"kept       the probe stream {defs['probe_stream']!r}: {len(others)} other binding(s) on it")
        return
    ao.delete_stream(pid, probe_sid)
    run.line(f"deleted    the probe stream {defs['probe_stream']!r}: it exists only during a run")


def _probe_and_enable(ao, run: Run, defs: Dict[str, Any], sid: str, probe_sid: str,
                      existing: Dict[str, Any], real: Dict[int, Dict[str, Any]],
                      probe_b: Dict[int, Dict[str, Any]], left_disabled: List[str], ids: Dict[str, int]) -> int:
    binding: Dict[str, int] = {}
    enabled: Dict[str, bool] = {}
    for c in defs["controls"]:
        name, hit = c["name"], existing.get(c["name"])
        if hit:
            cid = _cid(hit)
            b = real.get(cid)
            if subset(c["data"], ao.control_data(cid)):
                # Nothing to change: no hold-off, no PUT. It is probed below.
                run.line(f"same       {name} (#{cid}): data already equals the definition")
            else:
                if b and b.get("enabled"):
                    ao.set_binding_enabled(int(b["id"]), False)
                    b["enabled"] = False
                    if name not in left_disabled:
                        left_disabled.append(name)
                    run.line(f"held off   {name}: its binding on {defs['agent_stream']} is disabled while it is "
                             "updated and probed")
                ao.set_control_data(cid, c["data"])
                run.line(f"updated    {name} (#{cid})")
        else:
            cid = ao.create_control(name, c["data"])
            run.line(f"created    {name} (#{cid})")
        ids[name] = cid
        if cid not in probe_b:
            ao.bind(probe_sid, cid, True)
        b = real.get(cid)
        if b:
            binding[name] = int(b["id"])
            enabled[name] = bool(b.get("enabled"))
        else:
            binding[name] = ao.bind(sid, cid, False)
            enabled[name] = False
        if not enabled[name] and name not in left_disabled:
            left_disabled.append(name)

    runtime = ao.runtime_token(probe_sid)
    rows, failed = [], 0
    for c in defs["controls"]:
        name = c["name"]
        results = []
        for p in c["probes"]:
            resp = ao.evaluate(runtime, probe_body(defs, p, probe_sid))
            ok, got = judge(resp, name, p["expect"])
            results.append(ok)
            run.line(f"  probe {'ok  ' if ok else 'FAIL'} {name}: {p['note']}: expected {p['expect']}, got {got}")
        passed = all(results)
        if passed:
            if not enabled[name]:
                ao.set_binding_enabled(binding[name], True)
                enabled[name] = True
            if name in left_disabled:
                left_disabled.remove(name)
            state = "enabled"
        else:
            failed += 1
            if enabled[name]:
                # Unchanged data, but a probe fails: the binding is enabled only
                # while every probe passes.
                ao.set_binding_enabled(binding[name], False)
                enabled[name] = False
                if name not in left_disabled:
                    left_disabled.append(name)
            state = "left disabled"
        rows.append([name, f"#{ids[name]}", c["data"]["scope"]["stages"][0], c["data"]["action"]["decision"],
                     f"{sum(results)}/{len(results)}", state])
    run.line("")
    run.line(table(rows, ["Control", "id", "stage", "action", "probes", f"binding on {defs['agent_stream']}"]))
    if failed:
        run.fail(f"{failed} Control(s) failed a probe and stay disabled on {defs['agent_stream']}")
    return 1 if failed else 0


def subset(ours: Any, theirs: Any) -> bool:
    """Is every key and value we send present in what the server holds? The
    server fills in defaults of its own, so equality would never hold."""
    if isinstance(ours, dict):
        return isinstance(theirs, dict) and all(subset(v, theirs.get(k)) for k, v in ours.items())
    if isinstance(ours, list):
        return isinstance(theirs, list) and len(ours) == len(theirs) and all(
            subset(a, b) for a, b in zip(ours, theirs))
    return ours == theirs


def rollback(ao, run: Run, defs: Dict[str, Any], delete: bool) -> int:
    names = [c["name"] for c in defs["controls"]]
    pid = ao.project_id(defs["project"])
    streams = ao.streams(pid)
    existing = {n: c for n, c in ao.controls_named("PseudoCoAssistant-").items() if n in names}
    ours = {_cid(c): n for n, c in existing.items()}
    targets = [(label, streams[label]) for label in (defs["agent_stream"], defs["probe_stream"]) if label in streams]
    for label, target in targets:
        for cid, b in _by_control(ao.bindings(target), ours).items():
            if run.apply:
                ao.delete_binding(int(b["id"]))
                run.line(f"unbound    {ours[cid]} from {label}")
            else:
                run.line(f"would unbind {ours[cid]} from {label}")
    if delete:
        for name in names:
            hit = existing.get(name)
            if not hit:
                run.line(f"absent     {name}")
                continue
            if run.apply:
                ao.delete_control(_cid(hit))
                run.line(f"deleted    {name} (#{_cid(hit)})")
            else:
                run.line(f"would delete {name} (#{_cid(hit)})")
        probe_sid = streams.get(defs["probe_stream"])
        if probe_sid:
            left = [b for b in ao.bindings(probe_sid) if int(b.get("control_id") or 0) not in ours] \
                if run.apply else []
            if left:
                run.line(f"kept       the probe stream {defs['probe_stream']!r}: {len(left)} other binding(s) on it")
            elif run.apply:
                ao.delete_stream(pid, probe_sid)
                run.line(f"deleted    the probe stream {defs['probe_stream']!r}")
            else:
                run.line(f"would delete the probe stream {defs['probe_stream']!r} if no other Control is bound to it")
    if not run.apply:
        run.line("Dry run: nothing changed.")
    return 0


def malformed(c: Any) -> List[str]:
    """What is wrong with one Control of a definitions file (empty when
    nothing): a ``data`` dict with a scope (its stages), a condition and an
    action (its decision), and a non-empty ``probes`` list whose entries the
    run can send and judge."""
    if not isinstance(c, dict):
        return ["an entry is not a Control"]
    name = c.get("name")
    out = []
    d = c.get("data")
    if not isinstance(d, dict):
        out.append(f"{name}: no data")
    else:
        scope, cond, action = d.get("scope"), d.get("condition"), d.get("action")
        if not (isinstance(scope, dict) and isinstance(scope.get("stages"), list) and scope["stages"]
                and all(isinstance(x, str) for x in scope["stages"])):
            out.append(f"{name}: data has no scope with stages")
        if not (isinstance(cond, dict) and cond):
            out.append(f"{name}: data has no condition")
        if not (isinstance(action, dict) and isinstance(action.get("decision"), str) and action["decision"]):
            out.append(f"{name}: data has no action with a decision")
    probes = c.get("probes")
    if not (isinstance(probes, list) and probes):
        out.append(f"{name}: no probes")
    elif not all(isinstance(p, dict) and p.get("stage") in ("pre", "post") and isinstance(p.get("expect"), str)
                 and isinstance(p.get("input"), str) and isinstance(p.get("facts"), dict)
                 and isinstance(p.get("note", ""), str) and isinstance(p.get("output", ""), str)
                 for p in probes):
        out.append(f"{name}: a probe lacks a stage, expect, input or facts")
    elif not all(isinstance(v, str) and v for p in probes for v in p["facts"].values()):
        # Facts are scalar strings by contract (docs/agent-control-context.md).
        out.append(f"{name}: a probe fact is not a non-empty string")
    return out


def foreign(defs: Any, committed: Dict[str, Any]) -> List[str]:
    """Why a --definitions file may not be used (empty when it may): it must
    name only Controls among the committed five, each well-formed (see
    malformed), and the same project, Agent stream, probe stream, agent and
    target type as the committed file, so no other Control or stream can be
    created, bound, changed or deleted, and the run cannot stop half-way on
    a missing key."""
    if not isinstance(defs, dict) or not isinstance(defs.get("controls"), list) or not defs["controls"]:
        return ["it holds no list of Controls"]
    problems = []
    for c in defs["controls"]:
        problems.extend(malformed(c))
    allowed = {c["name"] for c in committed["controls"]}
    names = [c.get("name") if isinstance(c, dict) and isinstance(c.get("name"), str) else None
             for c in defs["controls"]]
    outside = [str(n) for n in names if n not in allowed]
    if outside:
        problems.append(f"Control(s) outside the committed five: {', '.join(outside)}")
    if len(set(names)) != len(names):
        problems.append("a Control is named twice")
    for key in ("project", "agent_stream", "probe_stream", "agent_name", "target_type"):
        if defs.get(key) != committed.get(key):
            problems.append(f"{key} {defs.get(key)!r} is not the committed {committed.get(key)!r}")
    return problems


def _left(defs: Dict[str, Any], left_disabled: List[str]) -> str:
    if not left_disabled:
        return ""
    return f"; left disabled on {defs['agent_stream']}: {', '.join(left_disabled)}"


def main(argv: Optional[Sequence[str]] = None, deps: Optional[Deps] = None) -> int:
    deps = deps or Deps()
    ap = argparse.ArgumentParser(prog="push_controls.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--unbind", action="store_true", help="remove the five Controls' bindings")
    mode.add_argument("--delete", action="store_true", help="remove their bindings, delete them and the probe stream")
    ap.add_argument("--apply", action="store_true", help="change things (default: dry run)")
    ap.add_argument("--definitions", type=Path, default=None,
                    help="a controls.json other than the committed one: only the committed five Controls, project "
                         "and streams (anything else is refused before any call)")
    ap.add_argument("--decision", action="store_true",
                    help="handle the two Controls a decision model decides (decision_controls), not the five")
    args = ap.parse_args(argv)
    if args.decision and args.definitions:
        ap.error("--decision works on the committed definitions only; it cannot be used with --definitions")
    redactor = Redactor()
    left_disabled: List[str] = []
    mode_name = "delete" if args.delete else "unbind" if args.unbind else "push"
    out = reporter(SCRIPT, deps, redactor, mode_name + ("" if args.apply else "-dry-run"))
    run = Run(out=out, apply=args.apply)
    committed = definition("controls.json")
    if args.decision:
        # The same file, the other list: everything below sees only these two.
        committed = dict(committed, controls=list(committed["decision_controls"]))
    defs = committed
    if args.definitions:
        try:
            defs = json.loads(args.definitions.read_text(encoding="utf-8"))
            problems = foreign(defs, committed)
        except (OSError, ValueError) as exc:
            problems = [f"cannot read it ({type(exc).__name__})"]
        if problems:
            # Refused before any connection: nothing is read or sent.
            run.line(f"push_controls: --definitions {args.definitions} refused: {'; '.join(problems)}")
            run.line(f"RESULT: {mode_name}: refused")
            out.close()
            return 2
    try:
        ao, where = connect(deps, redactor, args.apply)
        run.line(f"push_controls {mode_name}{'' if args.apply else ' (dry run)'}: {len(defs['controls'])} Control(s), "
                 f"stream {defs['agent_stream']!r}")
        if ao is None:
            return offline_plan(run, defs, where)
        run.line(f"token from {where}")
        if args.unbind or args.delete:
            rc = rollback(ao, run, defs, delete=args.delete)
        else:
            rc = push(ao, run, defs, left_disabled, committed)
        run.line(f"RESULT: {mode_name}: {run.failed} failed{_left(defs, left_disabled)}")
        return rc or (1 if run.failed else 0)
    except SetupError as exc:
        run.line(f"push_controls: {exc}")
        run.line(f"RESULT: {mode_name}: stopped{_left(defs, left_disabled)}")
        return 2
    finally:
        out.close()


if __name__ == "__main__":
    sys.exit(main())
