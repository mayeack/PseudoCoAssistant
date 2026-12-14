"""In-memory Splunk Agent Observability and chat app for tests/test_clientvalue_setup.py.

Not a suite (tests/run_all.sh does not run it). Nothing here opens a socket.

FakeAO answers the CRUD API and Agent Control calls the Client Value setup
scripts make, keeps projects, streams, metric_settings, views, scorers,
Controls and bindings, and evaluates a Control's condition tree the way the
probe of 2026-12-03 showed the server does: a missing fact fails open,
``contains`` is a case-insensitive word-boundary match, regex is searched,
only enabled bindings on the target count. ``sabotage`` names Controls whose
matches are dropped, so a probe fails; ``refuse_data`` names Controls whose
data update is answered 422. Every request is recorded.

A stream's settings behave as the live server's did on 2026-12-11: a client
that does not send ``X-Galileo-Scorer-Capabilities: decision`` is shown no
decision evaluator (not in metric_settings, not in the evaluator list); the
PATCH replaces the whole list, so an entry the body leaves out is gone,
visible to the client or not; a read carries ``settings_revision`` and a
PATCH that names another revision (``expected_settings_revision``) is
answered 409 and writes nothing.
"""
from __future__ import annotations

import copy
import hashlib
import itertools
import json as _json
import re
from typing import Any, Dict, List, Optional

TOKEN = "ao-api-token-SECRET-5f0c9a1e7b3d"
RUNTIME = "runtime-token-SECRET-91ab77cd02"
BASE = "https://app.us1.observability.splunkcloud.com"
CAPABILITIES_HEADER = "X-Galileo-Scorer-Capabilities"


class Resp:
    def __init__(self, status: int, body: Any = None) -> None:
        self.status, self.body = status, body


def _get(step: Dict[str, Any], path: str) -> Optional[str]:
    if path in ("input", "output"):
        return step.get(path)
    if path.startswith("context."):
        return (step.get("context") or {}).get(path[len("context."):])
    return None


def evaluate(cond: Dict[str, Any], step: Dict[str, Any]) -> bool:
    if "and" in cond:
        return all(evaluate(c, step) for c in cond["and"])
    if "or" in cond:
        return any(evaluate(c, step) for c in cond["or"])
    value = _get(step, cond["selector"]["path"])
    if value is None:
        return False
    ev = cond["evaluator"]
    cfg = ev["config"]
    if ev["name"] == "regex":
        flags = re.ASCII | (re.IGNORECASE if "IGNORECASE" in (cfg.get("flags") or []) else 0)
        return bool(re.search(cfg["pattern"], str(value), flags))
    assert ev["name"] == "list", ev
    vals = cfg["values"]
    if cfg.get("match_mode") == "contains":
        hit = any(re.search(rf"\b{re.escape(v)}\b", str(value), re.IGNORECASE) for v in vals)
    else:
        hit = any(str(value).lower() == v.lower() for v in vals)
    return hit if cfg.get("match_on", "match") == "match" else not hit


class FakeAO:
    def __init__(self, presets: List[Dict[str, Any]], with_stream: bool = False) -> None:
        self._ids = itertools.count(100)
        self.project = {"id": "proj-1", "name": "PseudoCo Assistant"}
        self.streams: Dict[str, Dict[str, Any]] = {}
        self.metric: Dict[str, Dict[str, Any]] = {}
        self.views: List[Dict[str, Any]] = []
        self.scorers: Dict[str, Dict[str, Any]] = {}
        self.controls: Dict[int, Dict[str, Any]] = {}
        self.bindings: Dict[int, Dict[str, Any]] = {}
        self.requests: List[tuple] = []
        self.sabotage: set = set()
        self.error_echo: Optional[str] = None   # a path prefix answered 400 with the token echoed
        self.refuse_data: set = set()            # Control names whose PUT .../data is answered 422
        self.refuse_bindings: set = set()        # stream ids whose GET control-bindings is answered 500
        self.views_unfiltered = False            # GET /views answers every view, whatever run_id asks
        # hydrate: like the live server (ao-probe metric_settings_medadvice.json), a
        # metric_settings entry is stored with a hydrated "scorer_version" object and
        # "chainpoll_template" for its scorer_version_id, unless the PATCH sent them
        # (then what was sent is kept). hydrate_stuck maps a scorer id to the version
        # its hydrated scorer_version keeps naming whatever is sent.
        self.hydrate = False
        self.hydrate_stuck: Dict[str, str] = {}
        # judge_stuck maps a scorer id to entry keys (model_name, num_judges,
        # cot_enabled) the stored entry keeps whatever a PATCH sends.
        self.judge_stuck: Dict[str, Dict[str, Any]] = {}
        # The decision models a stream's own evaluator jobs can ask (GET
        # /decision_models/projects/{pid}/runs/{sid}): the same for every stream here.
        self.decision_models: List[str] = ["jev-1.13.0"]
        # edit_after_read: stream ids whose settings someone else changes right
        # after the next GET of them (once): the PATCH that follows carries a
        # stale revision.
        self.edit_after_read: set = set()
        # lose_on_patch: scorer ids the stored settings lose whatever a PATCH
        # sends; keep_on_patch: scorer ids they keep whatever a PATCH leaves out.
        self.lose_on_patch: set = set()
        self.keep_on_patch: set = set()
        # "METHOD path" of every CRUD request that did not say the client
        # reads decision evaluators.
        self.blind: List[str] = []
        med = self.add_stream("MedAdvice")
        # MedAdvice runs the first three presets; the rest only exist as scorers.
        self.metric[med]["scorers"] = [
            {"id": p["id"], "scorer_type": "preset", "name": p["name"], "model_name": "luna", "num_judges": 1,
             "output_type": p["output_type"], "input_type": p["input_type"], "scorer_version_id": p["version_id"],
             "server_only": "x"} for p in presets[:3]]
        for p in presets:
            self.scorers[p["id"]] = {"id": p["id"], "name": p["name"], "scorer_type": "preset",
                                     "default_version_id": p["version_id"],
                                     "defaults": {"model_name": "luna", "num_judges": 1,
                                                  "output_type": p["output_type"], "input_type": p["input_type"]}}
        self.views.append({"id": "view-med", "name": "AI Trust Lab", "run_id": med, "is_default": True,
                           "view_data": {"columns": ["a", "b"]}, "filter_tree": None, "description": "lab view"})
        other = self.add_stream("Other")
        foreign = self._new_control("PseudoCoAssistant-someone-elses", {"x": 1})
        self.bindings[next(self._ids)] = {"control_id": foreign, "target_id": other, "enabled": True}
        if with_stream:
            self.add_stream("Client Value")

    # ------------------------------------------------------------------ helpers
    def add_stream(self, name: str) -> str:
        sid = f"stream-{next(self._ids)}"
        self.streams[sid] = {"id": sid, "name": name}
        self.metric[sid] = {"scorers": [], "segment_filters": None}
        return sid

    def sid(self, name: str) -> Optional[str]:
        return next((s for s, v in self.streams.items() if v["name"] == name), None)

    def _new_control(self, name: str, data: Dict[str, Any]) -> int:
        cid = next(self._ids)
        self.controls[cid] = {"id": cid, "name": name, "data": copy.deepcopy(data)}
        return cid

    def snapshot(self) -> Any:
        return copy.deepcopy([self.streams, self.metric, self.views, self.scorers, self.controls, self.bindings])

    def writes(self) -> List[tuple]:
        return [(m, p) for m, p, _ in self.requests if m != "GET" and not p.endswith("/scorers/list")]

    def binding_of(self, cid: int, target: str) -> Optional[Dict[str, Any]]:
        return next((b for b in self.bindings.values() if b["control_id"] == cid and b["target_id"] == target), None)

    def control_named(self, name: str) -> Optional[Dict[str, Any]]:
        return next((c for c in self.controls.values() if c["name"] == name), None)

    @staticmethod
    def reads_decision(headers: Dict[str, Any]) -> bool:
        """Did the client say it reads decision evaluators? Like the live
        server (measured 2026-12-11), a client that did not is shown no
        decision evaluator: not in a stream's settings, not in the list."""
        return "decision" in str((headers or {}).get(CAPABILITIES_HEADER) or "").split(",")

    def revision(self, sid: str) -> str:
        """The revision of one stream's stored settings (64 hex characters)."""
        return hashlib.sha256(_json.dumps(self.metric[sid], sort_keys=True, default=str).encode()).hexdigest()

    def _hydrate(self, e: Dict[str, Any]) -> None:
        vid = e.get("scorer_version_id")
        if not vid:
            return
        vid = self.hydrate_stuck.get(e.get("id"), vid)
        prompt = {"metric_system_prompt": f"prompt of {vid}"}
        if "scorer_version" not in e or e.get("id") in self.hydrate_stuck:
            e["scorer_version"] = {"id": vid, "version": 1, "scorer_id": e.get("id"), "code_sha256": None,
                                   "generated_scorer": {"id": "gen-" + str(vid), "chain_poll_template": prompt},
                                   "registered_scorer": None, "finetuned_scorer": None, "luna3_scorer": None,
                                   "decision_scorer": None, "model_name": e.get("model_name"),
                                   "num_judges": e.get("num_judges"), "cot_enabled": e.get("cot_enabled"),
                                   "runtime": None}
        if "chainpoll_template" not in e or e.get("id") in self.hydrate_stuck:
            e["chainpoll_template"] = prompt

    # ------------------------------------------------------------------ transport
    def __call__(self):
        return self

    def request(self, method, url, params=None, json=None, headers=None):  # noqa: A002
        assert url.startswith(BASE), url
        assert (headers or {}).get("X-SF-Token") == TOKEN, "every request carries the API token"
        path = url[len(BASE):]
        self.requests.append((method, path, copy.deepcopy(json)))
        if self.error_echo and path.startswith(self.error_echo):
            return Resp(400, {"detail": f"bad request with token {TOKEN} echoed"})
        if path.startswith("/ao/agent-control/api/v1"):
            return self._ac(method, path[len("/ao/agent-control/api/v1"):], params or {}, json, headers or {})
        assert path.startswith("/ao/api"), path
        if not self.reads_decision(headers or {}):
            self.blind.append(f"{method} {path}")
        return self._api(method, path[len("/ao/api"):], params or {}, json, headers or {})

    def _api(self, method, path, params, body, headers=None):
        decision = self.reads_decision(headers or {})
        parts = path.strip("/").split("/")
        if parts == ["projects"]:
            return Resp(200, [self.project] if params.get("project_name") == self.project["name"] else [])
        if parts[:2] == ["projects", self.project["id"]]:
            rest = parts[2:]
            if rest == ["log_streams", "paginated"]:
                return Resp(200, {"log_streams": list(self.streams.values()), "paginated": False})
            if rest == ["log_streams"] and method == "POST":
                return Resp(200, dict(self.streams[self.add_stream(body["name"])]))
            if rest[:1] == ["log_streams"] and len(rest) == 2 and method == "DELETE":
                self.streams.pop(rest[1]); self.metric.pop(rest[1], None)
                return Resp(204)
            if rest[:1] == ["log_streams"] and rest[2:] == ["metric_settings"]:
                if method == "GET":
                    out = copy.deepcopy(self.metric[rest[1]])
                    out["settings_revision"] = self.revision(rest[1])
                    if not decision:
                        out["scorers"] = [e for e in out.get("scorers") or [] if e.get("scorer_type") != "decision"]
                    if rest[1] in self.edit_after_read:
                        self.edit_after_read.discard(rest[1])
                        self.metric[rest[1]]["scorers"] = list(self.metric[rest[1]].get("scorers") or []) + [
                            {"id": "scorer-ui-edit", "scorer_type": "llm", "name": "added_in_the_ui"}]
                    return Resp(200, out)
                assert method == "PATCH"
                # The PATCH replaces the stored settings: what the body leaves
                # out is gone, whether or not the client could see it. A body
                # that names a revision other than the stored one is refused.
                body = copy.deepcopy(body)
                expected = body.pop("expected_settings_revision", None)
                if expected is not None and expected != self.revision(rest[1]):
                    return Resp(409, {"detail": "settings changed since they were read"})
                kept = [e for e in self.metric[rest[1]].get("scorers") or [] if e.get("id") in self.keep_on_patch
                        and e.get("id") not in {x.get("id") for x in body.get("scorers") or []}]
                body["scorers"] = [e for e in body.get("scorers") or [] if e.get("id") not in self.lose_on_patch] + kept
                self.metric[rest[1]] = body
                if self.hydrate:
                    for e in self.metric[rest[1]].get("scorers") or []:
                        self._hydrate(e)
                for e in self.metric[rest[1]].get("scorers") or []:
                    e.update(self.judge_stuck.get(e.get("id"), {}))
                return Resp(200, body)
            if rest == ["views"] and method == "GET":
                return Resp(200, [dict(v) for v in self.views
                                  if self.views_unfiltered or v["run_id"] == params.get("run_id")])
            if rest == ["views"] and method == "POST":
                v = dict(body, id=f"view-{next(self._ids)}", is_default=False)
                self.views.append(v)
                return Resp(200, v)
            if rest[:1] == ["views"] and rest[2:] == ["set-default"]:
                v = next(v for v in self.views if v["id"] == rest[1])
                for o in self.views:
                    if o["run_id"] == v["run_id"]:
                        o["is_default"] = o is v
                return Resp(200, {})
        if parts[:2] == ["decision_models", "projects"] and parts[2] == self.project["id"] and method == "GET":
            assert parts[3] == "runs" and parts[4] in self.streams, path
            return Resp(200, [{"name": m, "alias": m, "integration": "typesafe"} for m in self.decision_models])
        if parts == ["scorers", "list"]:
            want = next((f.get("value") for f in (body or {}).get("filters") or []
                         if f.get("name") == "scorer_type"), "llm")
            if want == "decision" and not decision:
                return Resp(200, {"scorers": []})
            return Resp(200, {"scorers": [dict(s) for s in self.scorers.values() if s.get("scorer_type") == want]})
        if parts == ["scorers"] and method == "POST":
            sid = f"scorer-{next(self._ids)}"
            self.scorers[sid] = dict(body, id=sid)
            return Resp(200, {"id": sid})
        if parts[:1] == ["scorers"] and parts[2:] in (["version", "llm"], ["version", "decision"]):
            # A version of one kind is refused for an evaluator of the other.
            assert self.scorers[parts[1]].get("scorer_type") == parts[3], (self.scorers[parts[1]], parts)
            vid = f"ver-{next(self._ids)}"
            self.scorers[parts[1]]["latest_version"] = {"id": vid}
            self.scorers[parts[1]].setdefault("versions", []).append(copy.deepcopy(body))
            return Resp(200, {"id": vid})
        if parts[:1] == ["scorers"] and len(parts) == 2 and method == "GET":
            return Resp(200, dict(self.scorers[parts[1]]))
        raise AssertionError(f"unexpected AO call {method} {path}")

    def _ac(self, method, path, params, body, headers):
        parts = path.strip("/").split("/")
        if parts == ["controls"] and method == "GET":
            found = [{"id": c["id"], "name": c["name"]} for c in self.controls.values()
                     if c["name"].startswith(params.get("name", ""))]
            return Resp(200, {"controls": found, "pagination": {}})
        if parts == ["controls"] and method == "PUT":
            assert not self.control_named(body["name"]), "a Control is created once"
            return Resp(200, {"control_id": self._new_control(body["name"], body["data"])})
        if parts[:1] == ["controls"] and parts[2:] == ["data"]:
            c = self.controls[int(parts[1])]
            if method == "GET":
                return Resp(200, {"data": dict(copy.deepcopy(c["data"]), server_default=True)})
            if c["name"] in self.refuse_data:
                return Resp(422, {"detail": "invalid"})
            c["data"] = copy.deepcopy(body["data"])
            return Resp(200, {})
        if parts[:1] == ["controls"] and len(parts) == 2 and method == "DELETE":
            self.controls.pop(int(parts[1]))
            return Resp(200, {})
        if parts == ["control-bindings"] and method == "GET":
            assert params.get("target_type") == "log_stream" and params.get("target_id"), "422 without both"
            if params["target_id"] in self.refuse_bindings:
                return Resp(500, {"detail": "unavailable"})
            return Resp(200, {"bindings": [dict(b, id=i) for i, b in self.bindings.items()
                                           if b["target_id"] == params["target_id"]]})
        if parts == ["control-bindings"] and method == "PUT":
            bid = next(self._ids)
            self.bindings[bid] = {"control_id": body["control_id"], "target_id": body["target_id"],
                                  "enabled": body["enabled"]}
            return Resp(200, {"binding_id": bid})
        if parts[:1] == ["control-bindings"] and len(parts) == 2:
            bid = int(parts[1])
            if method == "PATCH":
                self.bindings[bid]["enabled"] = body["enabled"]
            else:
                assert method == "DELETE"
                self.bindings.pop(bid)
            return Resp(200, {})
        if parts == ["auth", "runtime-token-exchange"]:
            return Resp(200, {"token": RUNTIME})
        if parts == ["evaluation"]:
            assert headers.get("X-Agent-Control-Runtime-Token") == RUNTIME
            return Resp(200, self._evaluate(body))
        raise AssertionError(f"unexpected Agent Control call {method} {path}")

    def _evaluate(self, body):
        assert re.fullmatch(r"[a-z0-9:_-]{10,}", body["agent_name"])
        step = body["step"]
        for k, v in (step.get("context") or {}).items():
            assert isinstance(v, str) and v, f"fact {k} must be a non-empty string"
        matches, non = [], []
        for b in self.bindings.values():
            if b["target_id"] != body["target_id"] or not b["enabled"]:
                continue
            c = self.controls.get(b["control_id"])
            if not c or "scope" not in c["data"] or body["stage"] not in c["data"]["scope"]["stages"]:
                continue
            hit = evaluate(c["data"]["condition"], step) and c["name"] not in self.sabotage
            entry = {"control_name": c["name"], "action": c["data"]["action"]["decision"],
                     "steering_context": c["data"]["action"].get("steering_context")}
            (matches if hit else non).append(entry)
        return {"is_safe": not matches, "matches": matches, "non_matches": non, "errors": []}
