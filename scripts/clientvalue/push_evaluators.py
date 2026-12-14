#!/usr/bin/env python3
"""push_evaluators.py: the Client Value evaluators in Splunk Agent Observability.

    venv/bin/python scripts/clientvalue/push_evaluators.py                          # dry run
    venv/bin/python scripts/clientvalue/push_evaluators.py --apply                  # create, then enable on the stream
    venv/bin/python scripts/clientvalue/push_evaluators.py --apply --include-categorical   # also client_topic, model_fit
    venv/bin/python scripts/clientvalue/push_evaluators.py --apply --include-decision      # also the decision evaluators
    venv/bin/python scripts/clientvalue/push_evaluators.py --disable-judges [--apply]      # take only the LLM judges off
    venv/bin/python scripts/clientvalue/push_evaluators.py --disable [--apply]      # rollback: take them off the stream

Definitions: scripts/clientvalue/definitions/evaluators.json. Six LLM
evaluators scored 0-1 (work_relevance judges the question; client_relevance,
financial_information, cross_client_disclosure, response_value and
answer_efficiency judge the answer) and two categorical, behind
--include-categorical: client_topic (on the Client Value stream since
2026-12-04, where it labels every question with its topic) and model_fit
(the smallest model that would have answered as well: small_model,
mid_model or large_model, set against the model in the step's name). A plain
run keeps a categorical entry already on the stream in line and never adds
one. Judge model Claude
Haiku 4.5, one judge, chain of thought on, on LLM spans. Plus the small-model
presets by id: Input PII, Output PII, Prompt Injection, Input Toxicity,
Output Toxicity and Context Adherence. No LLM evaluator measures what a
preset measures.

--apply: an evaluator that exists by name is reused (a new version only with
--new-version); a missing one is created (POST /scorers, then its prompt
with POST /scorers/{id}/version/llm). Then the Client Value stream's
metric_settings are read and PATCHed: the entries already there are written
back exactly as they were read, the missing ones are added, and an LLM
evaluator pinned to a version other than the wanted one (the new one with
--new-version, else the latest) is moved to it, printed as "old -> new". A
moved entry is sent without the server's hydrated copy of its old version
(``scorer_version`` and ``chainpoll_template``, which hold the old prompt),
so the server takes the version from ``scorer_version_id``, and with
``model_name``, ``num_judges`` and ``cot_enabled`` from the definitions, as a
newly built entry; the read-back checks ``scorer_version_id`` and, when the
server returns them, ``scorer_version.id`` and those three settings. An
evaluator on the wanted version whose judge settings, as the server returns
them, differ from the definitions is rewritten with the definitions'
settings and the version it has, printed as "reset" ("would reset" in a dry
run), so a plain --apply repairs it and never calls it "already enabled".
client_topic and model_fit are added only with --include-categorical; once one
is on the stream every run keeps its entry in line the same way (latest version, the
definitions' judge settings). Entries are matched by evaluator id: one that
carries a definitions name under another id is printed as a "note" and left
alone (--disable takes it off by name).
A dry run with --new-version prints a "would move" line for every evaluator
on the stream that would get a new version.
Preset entries are copied from the reference stream's
metric_settings (MedAdvice, read only) or, for a preset no stream runs, built
from GET /scorers/{id}. No other stream's settings are ever written.

Decision evaluators (--include-decision, docs/client-value-decision-models.md):
work_relevance_decision, client_topic_decision and model_fit_decision, the
decision-model twins of the three judges that label a turn. Each is one
question to the decision model in the definitions (``decision_model``), with
its answers, and no prompt. A missing one is created (POST /scorers with
scorer_type decision, then POST /scorers/{id}/version/decision) and enabled
on the Client Value stream; one that exists is reused (a new version only
with --new-version) and its stream entry kept on its latest version with the
definitions' model. Before anything is created the run reads the decision
models the stream itself can ask, and stops when the definitions' model is
not among them: a stream's evaluator jobs use the integrations of the account
that created the stream, and without the model every score is an error.
A run without --include-decision never adds or changes a decision evaluator.
--disable-judges takes only the eight LLM judges off the stream and keeps the
presets and the decision evaluators, for a run that shows the decision models
scoring alone; a plain --apply (with --include-categorical for the two
categorical judges) puts the judges back. --disable takes the decision
evaluators of the definitions off with the rest.

Every write keeps what it does not mean to change. The PATCH replaces the
stream's whole list, and the server shows a stream's decision evaluators only
to a client that says it reads them (cvsetup/ao.py sends that header on every
request). So every run reads the full list, decision evaluators included, and
writes back exactly as read every entry that is not its own to change: also a
decision evaluator a person enabled in the UI, in every mode, --disable
included. The write names the revision that was read, so a change made in
between is refused (HTTP 409, nothing written). After a write the settings
are read again: an entry that was to stay and is gone, or one that was to go
and is still there, is a FAIL.

Credential and realm: as push_controls.py. A dry run only reads (GET and the
scorer list query); with no token it prints the plan from the definitions.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvsetup.ao import keep  # noqa: E402
from cvsetup.cli import Deps, connect, reporter  # noqa: E402
from cvsetup.common import Redactor, Run, SetupError, definition, table  # noqa: E402

SCRIPT = "push_evaluators"
#: The roll-up each LLM output type is enabled with. "category_count" is what
#: the server filled in for a categorical scorer; client_topic has scored with
#: it on the Client Value stream since 2026-12-04.
ROLL_UP = {"percentage": "average", "categorical": "category_count"}


def wanted_llm(defs: Dict[str, Any], categorical: bool) -> List[Dict[str, Any]]:
    return [e for e in defs["llm"] if e["output_type"] != "categorical" or categorical]


def scorer_body(defs: Dict[str, Any], e: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": e["name"], "scorer_type": "llm", "description": e["description"], "tags": ["custom", "clientvalue"],
            "defaults": {"model_name": defs["judge_model"], "num_judges": defs["num_judges"],
                         "cot_enabled": defs["cot_enabled"]},
            "scoreable_node_types": list(defs["scoreable_node_types"]), "output_type": e["output_type"],
            "ground_truth": False}


def version_body(defs: Dict[str, Any], e: Dict[str, Any]) -> Dict[str, Any]:
    return {"user_prompt": e["user_prompt"], "model_name": defs["judge_model"], "num_judges": defs["num_judges"],
            "cot_enabled": defs["cot_enabled"], "output_type": e["output_type"],
            "scoreable_node_types": list(defs["scoreable_node_types"])}


def wanted_decision(defs: Dict[str, Any], decision: bool) -> List[Dict[str, Any]]:
    return list(defs.get("decision") or []) if decision else []


def decision_scorer_body(defs: Dict[str, Any], e: Dict[str, Any]) -> Dict[str, Any]:
    return {"name": e["name"], "scorer_type": "decision", "description": e["description"],
            "tags": list(defs.get("tags") or ["custom", "clientvalue"]),
            "defaults": {"model_name": defs["decision_model"]},
            "scoreable_node_types": list(e["scoreable_node_types"]), "output_type": e["output_type"],
            "input_type": e["input_type"], "ground_truth": False}


def decision_version_body(defs: Dict[str, Any], e: Dict[str, Any]) -> Dict[str, Any]:
    """The version of a decision evaluator: one question, its answers, the
    model. No prompt, no judges, no chain of thought."""
    return {"model_name": defs["decision_model"], "question": e["question"], "answer_options": e["answer_options"],
            "output_type": e["output_type"], "scoreable_node_types": list(e["scoreable_node_types"]),
            "input_type": e["input_type"]}


def decision_entry(defs: Dict[str, Any], e: Dict[str, Any], scorer_id: str, version_id: str) -> Dict[str, Any]:
    return {"id": scorer_id, "scorer_type": "decision", "name": e["name"], "model_name": defs["decision_model"],
            "scoreable_node_types": list(e["scoreable_node_types"]), "output_type": e["output_type"],
            "input_type": e["input_type"], "scorer_version_id": version_id}


def decision_settings(defs: Dict[str, Any]) -> Dict[str, Any]:
    """What a decision evaluator's stream entry must hold besides its version: the model."""
    return {"model_name": defs["decision_model"]}


def llm_entry(defs: Dict[str, Any], e: Dict[str, Any], scorer_id: str, version_id: str) -> Dict[str, Any]:
    return {"id": scorer_id, "scorer_type": "llm", "name": e["name"], "model_name": defs["judge_model"],
            "num_judges": defs["num_judges"], "scoreable_node_types": list(defs["scoreable_node_types"]),
            "cot_enabled": defs["cot_enabled"], "output_type": e["output_type"], "input_type": defs["input_type"],
            "scorer_version_id": version_id, "roll_up_method": ROLL_UP[e["output_type"]]}


#: Keys of a metric_settings entry that the server fills in from the pinned
#: version (the saved MedAdvice response carries both): the version object,
#: with its prompt, and the prompt template. A moved entry is sent without
#: them, so they cannot hold the old version.
HYDRATED_VERSION_KEYS = ("scorer_version", "chainpoll_template")


#: The judge settings of an LLM entry. A moved entry takes them from the
#: definitions, as a newly built entry (llm_entry) does, because the entry
#: read back holds the old version's values.
JUDGE_KEYS = ("model_name", "num_judges", "cot_enabled")


def judge_settings(defs: Dict[str, Any]) -> Dict[str, Any]:
    return {"model_name": defs["judge_model"], "num_judges": defs["num_judges"], "cot_enabled": defs["cot_enabled"]}


def moved_entry(entry: Dict[str, Any], version_id: str, want: Dict[str, Any]) -> Dict[str, Any]:
    """``entry`` as read, pinned to ``version_id``, without the hydrated copy
    of its old version, and with the definitions' settings for it (``want``:
    the judge settings of an LLM evaluator, the model of a decision
    evaluator). Every other key is kept."""
    out = {k: v for k, v in entry.items() if k not in HYDRATED_VERSION_KEYS}
    out["scorer_version_id"] = version_id
    out.update(want)
    return out


def judge_differs(entry: Dict[str, Any], want: Dict[str, Any]) -> List[str]:
    """The settings an entry read back holds that differ from the
    definitions' (``want``; only the keys the server returns)."""
    return [f"{k} {entry[k]!r}" for k in want if k in entry and entry[k] != want[k]]


def pinned_versions(entry: Dict[str, Any]) -> List[str]:
    """The version ids an entry read back names: scorer_version_id and, when
    the server returns it, scorer_version.id."""
    ids = [entry.get("scorer_version_id")]
    sv = entry.get("scorer_version")
    if isinstance(sv, dict) and "id" in sv:
        ids.append(sv.get("id"))
    return [str(i) if i is not None else "(none)" for i in ids]


def _version_id(ao, scorer: Dict[str, Any]) -> Optional[str]:
    vid = (scorer.get("latest_version") or {}).get("id") or scorer.get("default_version_id")
    if not vid:
        full = ao.scorer(scorer["id"])
        vid = (full.get("latest_version") or {}).get("id") or full.get("default_version_id")
    return vid


def preset_entries(ao, defs: Dict[str, Any], ref_settings: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One metric_settings entry per preset: the reference stream's own entry
    when it runs that preset, else one built from the scorer's defaults."""
    by_id = {s.get("id"): s for s in ref_settings.get("scorers") or [] if isinstance(s, dict)}
    out = []
    for p in defs["presets"]:
        if p["id"] in by_id:
            entry = keep(by_id[p["id"]])
        else:
            s = ao.scorer(p["id"])
            d = s.get("defaults") or {}
            entry = keep({"id": p["id"], "scorer_type": s.get("scorer_type") or "preset", "name": s.get("name") or p["name"],
                          "model_name": d.get("model_name"), "num_judges": d.get("num_judges"),
                          "scoreable_node_types": d.get("scoreable_node_types"),
                          "output_type": d.get("output_type") or p["output_type"],
                          "input_type": d.get("input_type") or p["input_type"],
                          "scorer_version_id": s.get("default_version_id") or p["version_id"]})
        if entry.get("name") != p["name"]:
            raise SetupError(f"preset {p['id']} is named {entry.get('name')!r} here, not {p['name']!r}; "
                             "check the ids in evaluators.json")
        out.append(entry)
    return out


def offline_plan(run: Run, defs: Dict[str, Any], categorical: bool, why: str, decision: bool = False) -> int:
    run.line(f"No live read: {why}")
    rows = [[e["name"], "llm", e["output_type"], e["judges"]] for e in wanted_llm(defs, categorical)]
    rows += [[e["name"], "decision", e["output_type"], e["judges"]] for e in wanted_decision(defs, decision)]
    rows += [[p["name"], "preset", p["output_type"], p["input_type"]] for p in defs["presets"]]
    run.line(table(rows, ["evaluator", "kind", "output", "judges / input"]))
    if not categorical:
        run.line("client_topic (categorical) is left out; add --include-categorical to include it.")
    run.line(f"With --apply: create the missing LLM evaluators, then enable all of the above on "
             f"{defs['agent_stream']!r} only.")
    return 0


def push(ao, run: Run, defs: Dict[str, Any], categorical: bool, new_version: bool, decision: bool = False) -> int:
    pid = ao.project_id(defs["project"])
    streams = ao.streams(pid)
    sid = streams.get(defs["agent_stream"])
    if not sid:
        run.fail(f"Agent stream {defs['agent_stream']!r} does not exist: run setup_stream.py --apply first")
        return 1
    ref_sid = streams.get(defs["reference_stream"])
    ref = ao.metric_settings(pid, ref_sid) if ref_sid else {}
    # The scorer list is a POST query that only reads; a dry run may send it
    # (common.READ_ONLY_POSTS).
    have = ao.llm_scorers()
    decisions = wanted_decision(defs, decision)
    if decisions:
        # Before anything is created: can this stream's own jobs ask the model?
        models = ao.decision_models(pid, sid)
        if defs["decision_model"] not in models:
            run.fail(f"the decision model {defs['decision_model']!r} is not available to {defs['agent_stream']!r} "
                     f"(it can ask: {', '.join(models) or 'none'}). A stream's evaluator jobs use the integrations "
                     "of the account that created the stream: share the decision model's integration with that "
                     "account in Settings, Integrations, then run this again. Nothing was created.")
            return 1
        taken = [e["name"] for e in decisions if e["name"] in have]
        if taken:
            run.fail(f"an LLM evaluator already carries the name of a decision evaluator ({', '.join(taken)}): "
                     "rename or delete it, then run this again. Nothing was created.")
            return 1
        have = {**have, **ao.decision_scorers()}
    entries: List[Dict[str, Any]] = []
    rows = []
    # scorer id -> the settings its stream entry must hold besides its version:
    # the judge settings of an LLM evaluator, the model of a decision evaluator.
    settings: Dict[str, Dict[str, Any]] = {}
    would_version: Dict[str, str] = {}   # dry run, --new-version: scorer id -> name
    would_create: List[str] = []         # dry run: evaluators that do not exist yet
    kinds = [(e, "llm") for e in wanted_llm(defs, categorical)] + [(e, "decision") for e in decisions]
    for e, kind in kinds:
        is_decision = kind == "decision"
        entry_of = decision_entry if is_decision else llm_entry
        want = decision_settings(defs) if is_decision else judge_settings(defs)
        s = have.get(e["name"])
        if s and not new_version:
            vid = _version_id(ao, s)
            rows.append([e["name"], "exists", s["id"]])
            entries.append(entry_of(defs, e, s["id"], vid))
            settings[s["id"]] = want
            continue
        if not run.apply:
            rows.append([e["name"], "would add a version" if s else "would create", s["id"] if s else "-"])
            if s:
                would_version[s["id"]] = e["name"]
            else:
                would_create.append(e["name"])
            continue
        if s:
            sid_ = s["id"]
        else:
            created = ao.create_scorer(decision_scorer_body(defs, e) if is_decision else scorer_body(defs, e))
            sid_ = created.get("id")
            if not sid_:
                raise SetupError(f"creating evaluator {e['name']} returned no id")
        version = (ao.create_decision_version(sid_, decision_version_body(defs, e)) if is_decision
                   else ao.create_llm_version(sid_, version_body(defs, e)))
        if not version.get("id"):
            raise SetupError(f"the {'question' if is_decision else 'prompt'} version of {e['name']} returned no id")
        rows.append([e["name"], "new version" if s else "created", sid_])
        entries.append(entry_of(defs, e, sid_, version["id"]))
        settings[sid_] = want
    presets = preset_entries(ao, defs, ref)
    for p in presets:
        rows.append([p["name"], "preset", p["id"]])
    run.line(table(rows, ["evaluator", "state", "id"]))

    current = ao.metric_settings(pid, sid)
    now = [s for s in current.get("scorers") or [] if isinstance(s, dict)]
    present = {s.get("id") for s in now}
    add = [x for x in entries + presets if x["id"] not in present]
    # An LLM evaluator already on the stream but pinned to another version
    # (after --new-version, or left behind by an earlier run) moves to the
    # wanted one. scorer_version_id changes and the hydrated copy of the old
    # version (HYDRATED_VERSION_KEYS) is left out; every other key the entry
    # holds is written back as it was read.
    want_version = {x["id"]: x for x in entries if x.get("scorer_version_id")}
    # An evaluator of the definitions that this run leaves out (client_topic
    # without --include-categorical) but that is on the stream is ours too
    # (--disable takes it off): its entry is kept on its latest version, with
    # the definitions' judge settings. It is never added here.
    for e in defs["llm"]:
        s = have.get(e["name"])
        if s and s["id"] in present and s["id"] not in want_version and s["id"] not in would_version:
            vid = _version_id(ao, s)
            if vid:
                want_version[s["id"]] = llm_entry(defs, e, s["id"], vid)
                settings[s["id"]] = judge_settings(defs)
    # (An entry whose scorer_version_id is right but whose hydrated
    # scorer_version names another version, left by an earlier run, moves too.)
    # An entry on the wanted version whose judge settings differ from the
    # definitions (kept by the server after a move, or changed by hand) is
    # rewritten the same way, with the version it already has: "reset".
    moves = [(s, want_version[s.get("id")]["scorer_version_id"]) for s in now
             if s.get("id") in want_version
             and (set(pinned_versions(s)) != {want_version[s["id"]]["scorer_version_id"]}
                  or judge_differs(s, settings[s["id"]]))]
    for s, new in moves:
        old = pinned_versions(s)
        if set(old) == {new}:
            run.line(f"{'reset' if run.apply else 'would reset':<10} {s.get('name')}: judge settings "
                     f"({', '.join(judge_differs(s, settings[s['id']]))}) -> the definitions'")
            continue
        shown = old[0] if len(set(old)) == 1 else f"{old[0]} (scorer_version {old[1]})"
        run.line(f"{'move' if run.apply else 'would move':<10} {s.get('name')}: version {shown} -> {new}")
    # A dry run does not create the new versions, so their ids are unknown.
    would_move = [s for s in now if s.get("id") in would_version]
    for s in would_move:
        run.line(f"{'would move':<10} {s.get('name')}: version {s.get('scorer_version_id') or '(none)'} "
                 f"-> (new version)")
    off_stream = [n for i, n in would_version.items() if i not in present] + would_create
    # Entries are matched by evaluator id. One that carries a definitions
    # name under another id (the evaluator was deleted and created again,
    # say) is not this run's to change: say so.
    our_id = {e["name"]: (have.get(e["name"]) or {}).get("id") for e in list(defs["llm"]) + decisions}
    strays = [s for s in now if s.get("name") in our_id and s.get("id") != our_id[s["name"]]]
    for s in strays:
        run.line(f"{'note':<10} {s.get('name')}: the stream holds an entry under another evaluator id "
                 f"({s.get('id')}); this run does not change it (--disable takes it off)")
    if not add and not moves and not would_version and not would_create:
        run.line("Nothing else to change." if strays else
                 f"Every evaluator is already enabled on {defs['agent_stream']!r}, at the wanted version.")
        return 0
    if not run.apply:
        if add or off_stream:
            run.line(f"Would enable on {defs['agent_stream']!r}: "
                     f"{', '.join([x['name'] for x in add] + off_stream)}.")
        run.line("Dry run: nothing changed.")
        return 0
    moved = {id(s): new for s, new in moves}
    body = {"scorers": [moved_entry(s, moved[id(s)], settings[s["id"]]) if id(s) in moved else s for s in now] + add,
            "segment_filters": current.get("segment_filters") or []}
    ao.patch_metric_settings(pid, sid, body, read=current)
    after = ao.metric_settings(pid, sid)
    scorers_after = [s for s in after.get("scorers") or [] if isinstance(s, dict)]
    names = [s.get("name") for s in scorers_after]
    lost = lost_entries(now, scorers_after)
    versions = {s.get("id"): pinned_versions(s) for s in scorers_after}
    missing = [x["name"] for x in add if x["name"] not in names]
    stale = [f"{s.get('name')} ({' / '.join(versions.get(s.get('id')) or ['(gone)'])})"
             for s, new in moves if set(versions.get(s.get("id")) or ["(gone)"]) != {new}]
    by_id = {s.get("id"): s for s in scorers_after}
    judged = [f"{s.get('name')} ({', '.join(judge_differs(by_id[s.get('id')], settings[s['id']]))})" for s, _ in moves
              if s.get("id") in by_id and judge_differs(by_id[s.get("id")], settings[s["id"]])]
    run.line(f"{defs['agent_stream']} now scores: {', '.join(n for n in names if n)}")
    if missing:
        run.fail(f"not enabled after the PATCH: {', '.join(missing)}")
    if lost:
        run.fail(f"on the stream before the PATCH and gone after it: {', '.join(lost)}")
    if stale:
        run.fail(f"still on another version after the PATCH: {', '.join(stale)}")
    if judged:
        run.fail(f"judge settings differ after the PATCH: {', '.join(judged)}")
    return 1 if missing or stale or judged or lost else 0


def lost_entries(before: List[Dict[str, Any]], after: List[Dict[str, Any]], dropped: Sequence[str] = ()) -> List[str]:
    """The names of the entries that were on the stream before a write, were
    not meant to go (``dropped``: the ids the write takes off) and are not
    there after it. Entries are matched by evaluator id."""
    there = {s.get("id") for s in after}
    return [str(s.get("name") or s.get("id")) for s in before
            if s.get("id") not in there and s.get("id") not in set(dropped)]


def disable(ao, run: Run, defs: Dict[str, Any], judges_only: bool = False) -> int:
    """Take our evaluators off the stream: all of them, or with
    ``judges_only`` the LLM judges alone (the presets and the decision
    evaluators stay, so the decision models score without a judge beside
    them)."""
    pid = ao.project_id(defs["project"])
    sid = ao.streams(pid).get(defs["agent_stream"])
    if not sid:
        run.line(f"Agent stream {defs['agent_stream']!r} does not exist; nothing to disable.")
        return 0
    ours = {e["name"] for e in defs["llm"]}
    if not judges_only:
        ours |= {p["name"] for p in defs["presets"]} | {e["name"] for e in defs.get("decision") or []}
    current = ao.metric_settings(pid, sid)
    now = [s for s in current.get("scorers") or [] if isinstance(s, dict)]
    drop = [s.get("name") for s in now if s.get("name") in ours]
    if not drop:
        run.line("None of the LLM judges is enabled on the stream." if judges_only else
                 "None of the Client Value evaluators is enabled on the stream.")
        return 0
    if not run.apply:
        run.line(f"Would take off {defs['agent_stream']!r}: {', '.join(drop)}. Dry run: nothing changed.")
        return 0
    ao.patch_metric_settings(pid, sid, {"scorers": [s for s in now if s.get("name") not in ours],
                                        "segment_filters": current.get("segment_filters") or []}, read=current)
    run.line(f"taken off {defs['agent_stream']!r}: {', '.join(drop)} (the evaluators themselves are kept)")
    after = [s for s in ao.metric_settings(pid, sid).get("scorers") or [] if isinstance(s, dict)]
    run.line(f"{defs['agent_stream']} now scores: {', '.join(str(s.get('name')) for s in after) or 'nothing'}")
    still = [str(s.get("name")) for s in after if s.get("name") in ours]
    lost = lost_entries(now, after, [s.get("id") for s in now if s.get("name") in ours])
    if still:
        run.fail(f"still enabled after the PATCH: {', '.join(still)}")
    if lost:
        run.fail(f"on the stream before the PATCH, not this run's to take off, and gone after it: {', '.join(lost)}")
    return 1 if still or lost else 0


def main(argv: Optional[Sequence[str]] = None, deps: Optional[Deps] = None) -> int:
    deps = deps or Deps()
    ap = argparse.ArgumentParser(prog="push_evaluators.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--apply", action="store_true", help="change things (default: dry run)")
    ap.add_argument("--include-categorical", action="store_true", help="also the categorical evaluators: client_topic and model_fit")
    ap.add_argument("--new-version", action="store_true", help="add a new prompt version to existing evaluators")
    ap.add_argument("--include-decision", action="store_true",
                    help="also the decision evaluators: " + ", ".join(e["name"] for e in definition("evaluators.json").get("decision") or []))
    off = ap.add_mutually_exclusive_group()
    off.add_argument("--disable", action="store_true", help="take the Client Value evaluators off the stream")
    off.add_argument("--disable-judges", action="store_true",
                     help="take only the LLM judges off the stream; presets and decision evaluators stay")
    args = ap.parse_args(argv)
    defs = definition("evaluators.json")
    redactor = Redactor()
    mode = "disable" if args.disable else "disable-judges" if args.disable_judges else "push"
    out = reporter(SCRIPT, deps, redactor, mode + ("" if args.apply else "-dry-run"))
    run = Run(out=out, apply=args.apply)
    try:
        ao, where = connect(deps, redactor, args.apply)
        run.line(f"push_evaluators {mode}{'' if args.apply else ' (dry run)'}: stream {defs['agent_stream']!r}")
        if ao is None:
            return offline_plan(run, defs, args.include_categorical, where, args.include_decision)
        run.line(f"token from {where}")
        if args.disable or args.disable_judges:
            rc = disable(ao, run, defs, judges_only=args.disable_judges)
        else:
            rc = push(ao, run, defs, args.include_categorical, args.new_version, args.include_decision)
        run.line(f"RESULT: {mode}: {run.failed} failed")
        return rc or (1 if run.failed else 0)
    except SetupError as exc:
        run.line(f"push_evaluators: {exc}")
        run.line(f"RESULT: {mode}: stopped")
        return 2
    finally:
        out.close()


if __name__ == "__main__":
    sys.exit(main())
