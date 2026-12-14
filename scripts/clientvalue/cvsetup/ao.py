"""The Splunk Agent Observability calls the Client Value scripts make.

Shapes and verbs are the ones the organisation's Splunk Agent Observability
answered to on 2026-12-03 (read against its live API and its OpenAPI
descriptions) and the repo's existing scripts use:

- CRUD API ``/ao/api``: projects, log streams (paginated list, create),
  metric_settings (GET/PATCH), scorers (list, create, version, get),
  project views (list, create, set-default), and (read 2026-12-11) the
  decision models a stream can ask and a decision evaluator's version.
- Agent Control ``/ao/agent-control/api/v1``: controls (list by name, create
  with PUT, update data with PUT .../data, delete), control bindings (list by
  target, create with PUT, PATCH enabled, DELETE), the runtime-token exchange
  and the evaluation endpoint.

Every request carries the API token on ``X-SF-Token``; an evaluation also
carries the target-bound runtime token on ``X-Agent-Control-Runtime-Token``.
Neither header is ever printed.

Every CRUD request also says that this client reads decision evaluators
(``X-Galileo-Scorer-Capabilities: decision``, the header the splunk-ao SDK
sends). Without it the server leaves every decision evaluator out of a
stream's metric_settings and out of the evaluator list (measured 2026-12-11),
and the PATCH of metric_settings replaces the whole list: a script that read
the settings without the header and wrote them back took every decision
evaluator off the stream, also one a person had enabled in the UI. With it
they are read like any other entry and written back exactly as read. A write
names the revision that was read (``expected_settings_revision``), so a
change made in between is refused by the server (409), never overwritten.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .common import Redactor, SetupError, Transport, error_detail

SF_TOKEN_HEADER = "X-SF-Token"
RUNTIME_TOKEN_HEADER = "X-Agent-Control-Runtime-Token"
#: The scorer types this client reads. Sent on every CRUD request: without it
#: a read of a stream's settings hides its decision evaluators, and the write
#: that follows drops them.
SCORER_CAPABILITIES_HEADER = "X-Galileo-Scorer-Capabilities"
SCORER_CAPABILITIES = "decision"
CRUD_PREFIX = "/ao/api"
TARGET_TYPE = "log_stream"
STREAM_PAGE = 100
MAX_PAGES = 50


#: The keys of a metric_settings scorer entry the scripts CREATE on the Client
#: Value stream (a new LLM entry, or a preset entry copied from the reference
#: stream). An entry that is already on the Client Value stream is never put
#: through keep(): it is written back exactly as it was read, so a threshold or
#: span selection a human set in the UI survives every run.
ENTRY_KEYS = ("id", "scorer_type", "name", "model_name", "num_judges", "scoreable_node_types", "cot_enabled",
              "output_type", "input_type", "scorer_version_id", "roll_up_method", "filters")


def keep(entry: Dict[str, Any]) -> Dict[str, Any]:
    """A new metric_settings entry as the script sends it: the known keys, no nulls."""
    return {k: entry[k] for k in ENTRY_KEYS if entry.get(k) is not None}


class AO:
    def __init__(self, transport: Transport, base: str, token: str, redactor: Redactor) -> None:
        self.t = transport
        self.base = base.rstrip("/")
        self.redactor = redactor
        redactor.add(token)
        self._token = token
        self._project_id: Optional[str] = None
        self.calls: List[str] = []   # "METHOD path" of every request, for the summary
        self.last_status: Optional[int] = None   # HTTP status of the latest answer

    # ------------------------------------------------------------------ plumbing
    def _call(self, method: str, prefix: str, path: str, *, params=None, json=None,
              extra_headers: Optional[Dict[str, str]] = None, ok=(200, 201, 204)) -> Any:
        headers = {SF_TOKEN_HEADER: self._token, "accept": "application/json"}
        if prefix == CRUD_PREFIX:
            headers[SCORER_CAPABILITIES_HEADER] = SCORER_CAPABILITIES
        if json is not None:
            headers["Content-Type"] = "application/json"
        headers.update(extra_headers or {})
        url = f"{self.base}{prefix}{path}"
        self.calls.append(f"{method} {prefix}{path}")
        resp = self.t.request(method, url, params=params, json=json, headers=headers)
        self.last_status = resp.status
        if resp.status not in ok:
            raise SetupError(f"{method} {prefix}{path}: HTTP {resp.status} {error_detail(resp.body, self.redactor)}".rstrip())
        return resp.body

    def api(self, method: str, path: str, **kw) -> Any:
        return self._call(method, CRUD_PREFIX, path, **kw)

    def ac(self, method: str, path: str, **kw) -> Any:
        return self._call(method, "/ao/agent-control/api/v1", path, **kw)

    # ------------------------------------------------------------------ projects, streams
    def project_id(self, name: str) -> str:
        if self._project_id:
            return self._project_id
        body = self.api("GET", "/projects", params={"project_name": name, "type": "gen_ai"})
        items = body if isinstance(body, list) else (body or {}).get("projects") or []
        for p in items:
            if isinstance(p, dict) and p.get("name") == name and p.get("id"):
                self._project_id = str(p["id"])
                return self._project_id
        raise SetupError(f"Splunk Agent Observability project {name!r} not found")

    def streams(self, pid: str) -> Dict[str, str]:
        """name -> id of every Agent stream in the project."""
        out: Dict[str, str] = {}
        token = 0
        for _ in range(MAX_PAGES):
            page = self.api("GET", f"/projects/{pid}/log_streams/paginated",
                            params={"limit": STREAM_PAGE, "starting_token": token}) or {}
            for s in page.get("log_streams") or []:
                if isinstance(s, dict) and s.get("name") and s.get("id"):
                    out[str(s["name"])] = str(s["id"])
            nxt = page.get("next_starting_token")
            if nxt is None or not page.get("paginated", False) or nxt == token:
                break
            token = nxt
        return out

    def create_stream(self, pid: str, name: str) -> str:
        body = self.api("POST", f"/projects/{pid}/log_streams", json={"name": name}) or {}
        if body.get("name") != name or not body.get("id"):
            raise SetupError(f"creating Agent stream {name!r} returned no id for that name")
        return str(body["id"])

    def delete_stream(self, pid: str, sid: str) -> None:
        self.api("DELETE", f"/projects/{pid}/log_streams/{sid}")

    def metric_settings(self, pid: str, sid: str) -> Dict[str, Any]:
        """One stream's evaluator settings: every entry, the decision
        evaluators included (the capability header), and the revision read."""
        return self.api("GET", f"/projects/{pid}/log_streams/{sid}/metric_settings") or {}

    def patch_metric_settings(self, pid: str, sid: str, body: Dict[str, Any],
                              read: Optional[Dict[str, Any]] = None) -> Any:
        """Replace one stream's evaluator settings with ``body``. The server
        keeps nothing ``body`` leaves out, so ``body`` is built from a read
        made through ``metric_settings``; pass that read as ``read`` and the
        write names its revision: when the settings changed in between the
        server answers 409 and nothing is written."""
        revision = (read or {}).get("settings_revision")
        if revision:
            body = dict(body, expected_settings_revision=revision)
        path = f"/projects/{pid}/log_streams/{sid}/metric_settings"
        out = self.api("PATCH", path, json=body, ok=(200, 201, 204, 409))
        if self.last_status == 409:
            raise SetupError(f"PATCH {CRUD_PREFIX}{path}: HTTP 409: the stream's evaluator settings changed after "
                             "this run read them (someone is editing them, or another run is writing). Nothing "
                             "was written; run this again.")
        return out

    # ------------------------------------------------------------------ Signals configuration
    def signals_configuration(self, pid: str, sid: str) -> Optional[Dict[str, Any]]:
        """The stream's Signals configuration (the "data" object), or None when
        the stream has none yet (answered 404). Any other answer without that
        object stops the run: writing over a configuration that could not be
        read would lose its model and integration."""
        path = f"/v2/projects/{pid}/runs/{sid}/signals/configuration"
        body = self.api("GET", path, ok=(200, 404))
        if self.last_status == 404:
            return None
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise SetupError(f"GET /ao/api{path}: HTTP {self.last_status} without a configuration object")
        return data

    def put_signals_configuration(self, pid: str, sid: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Create or replace the stream's Signals configuration. Never starts a scan."""
        out = self.api("PUT", f"/v2/projects/{pid}/runs/{sid}/signals/configuration", json=body) or {}
        return (out.get("data") or {}) if isinstance(out, dict) else {}

    # ------------------------------------------------------------------ views
    def views(self, pid: str, stream_id: str) -> List[Dict[str, Any]]:
        """The project views of one stream. run_id is a filter the server is
        asked for; the answer is filtered again here, so a view of another
        stream is never taken for this one's."""
        body = self.api("GET", f"/projects/{pid}/views",
                        params={"component": "logstream_table", "run_id": stream_id, "visibility": "project"})
        return [v for v in (body or []) if isinstance(v, dict) and str(v.get("run_id")) == str(stream_id)]

    def create_view(self, pid: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return self.api("POST", f"/projects/{pid}/views", json=body) or {}

    def set_default_view(self, pid: str, view_id: str) -> Any:
        return self.api("POST", f"/projects/{pid}/views/{view_id}/set-default")

    # ------------------------------------------------------------------ scorers
    def scorers_of(self, scorer_type: str) -> Dict[str, Dict[str, Any]]:
        """name -> evaluator, for every evaluator of one type this token can
        list. Decision evaluators are listed only to a client that says it
        reads them (the capability header, on every request here)."""
        body = self.api("POST", "/scorers/list",
                        json={"filters": [{"name": "scorer_type", "value": scorer_type, "operator": "eq"}]})
        items = body.get("scorers", []) if isinstance(body, dict) else (body or [])
        return {s["name"]: s for s in items if isinstance(s, dict) and s.get("name")}

    def llm_scorers(self) -> Dict[str, Dict[str, Any]]:
        return self.scorers_of("llm")

    def decision_scorers(self) -> Dict[str, Dict[str, Any]]:
        return self.scorers_of("decision")

    def decision_models(self, pid: str, sid: str) -> List[str]:
        """The decision models one stream's evaluator jobs can ask. A stream's
        jobs use the integrations of the account that created the stream, so
        this is the list that counts, not the caller's own."""
        body = self.api("GET", f"/decision_models/projects/{pid}/runs/{sid}")
        return [str(m["name"]) for m in (body or []) if isinstance(m, dict) and m.get("name")]

    def scorer(self, scorer_id: str) -> Dict[str, Any]:
        return self.api("GET", f"/scorers/{scorer_id}") or {}

    def create_scorer(self, body: Dict[str, Any]) -> Dict[str, Any]:
        return self.api("POST", "/scorers", json=body) or {}

    def create_llm_version(self, scorer_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return self.api("POST", f"/scorers/{scorer_id}/version/llm", json=body) or {}

    def create_decision_version(self, scorer_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """A decision evaluator's version: its question, its answers and its model."""
        return self.api("POST", f"/scorers/{scorer_id}/version/decision", json=body) or {}

    # ------------------------------------------------------------------ controls
    def controls_named(self, prefix: str) -> Dict[str, Dict[str, Any]]:
        """Controls whose name starts with ``prefix``, by exact name."""
        out: Dict[str, Dict[str, Any]] = {}
        cursor = None
        for _ in range(MAX_PAGES):
            params: Dict[str, Any] = {"name": prefix, "limit": 100}
            if cursor:
                params["cursor"] = cursor
            body = self.ac("GET", "/controls", params=params) or {}
            for c in body.get("controls") or []:
                if isinstance(c, dict) and c.get("name"):
                    out[str(c["name"])] = c
            nxt = (body.get("pagination") or {}).get("next_cursor")
            if not nxt or nxt == cursor:
                break
            cursor = nxt
        return out

    def create_control(self, name: str, data: Dict[str, Any]) -> int:
        body = self.ac("PUT", "/controls", json={"name": name, "data": data}) or {}
        cid = body.get("control_id") or body.get("id")
        if not cid:
            raise SetupError(f"creating Control {name} returned no control_id")
        return int(cid)

    def control_data(self, cid: int) -> Dict[str, Any]:
        body = self.ac("GET", f"/controls/{cid}/data") or {}
        return body.get("data", body) if isinstance(body, dict) else {}

    def set_control_data(self, cid: int, data: Dict[str, Any]) -> Any:
        return self.ac("PUT", f"/controls/{cid}/data", json={"data": data})

    def delete_control(self, cid: int) -> Any:
        return self.ac("DELETE", f"/controls/{cid}", params={"force": "true"})

    def bindings(self, target_id: str) -> List[Dict[str, Any]]:
        body = self.ac("GET", "/control-bindings",
                       params={"target_type": TARGET_TYPE, "target_id": target_id, "limit": 100}) or {}
        return [b for b in body.get("bindings") or [] if isinstance(b, dict)]

    def bind(self, target_id: str, cid: int, enabled: bool) -> int:
        body = self.ac("PUT", "/control-bindings",
                       json={"target_type": TARGET_TYPE, "target_id": target_id, "control_id": cid,
                             "enabled": enabled}) or {}
        bid = body.get("binding_id") or body.get("id")
        if not bid:
            raise SetupError(f"binding Control #{cid} returned no binding_id")
        return int(bid)

    def set_binding_enabled(self, bid: int, enabled: bool) -> Any:
        return self.ac("PATCH", f"/control-bindings/{bid}", json={"enabled": enabled})

    def delete_binding(self, bid: int) -> Any:
        return self.ac("DELETE", f"/control-bindings/{bid}")

    # ------------------------------------------------------------------ evaluation
    def runtime_token(self, target_id: str) -> str:
        body = self.ac("POST", "/auth/runtime-token-exchange",
                       json={"target_type": TARGET_TYPE, "target_id": target_id}) or {}
        token = body.get("token") if isinstance(body, dict) else None
        if not token:
            raise SetupError("the runtime-token exchange returned no token")
        self.redactor.add(token)
        return str(token)

    def evaluate(self, runtime: str, body: Dict[str, Any]) -> Dict[str, Any]:
        return self.ac("POST", "/evaluation", json=body,
                       extra_headers={RUNTIME_TOKEN_HEADER: runtime}) or {}
