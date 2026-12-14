"""PatchBot regression suite (docs/patchbot.md).

Covers the BOD 26-04 rating, the estate model, the control rules (local
mode), the Change Board's separation of duties, the TA-patchbot data contract
for every sourcetype, and the whole Lab 1 to 5 path through the API with a
TestClient: full read, exposure answer, staging patch, the production deny,
approval, production patch, the role-boundary deny, a Viewer's denied
dismissal, the restricted-tool deny and the rollback reopen.

Standalone (no pytest required):
    venv/bin/python tests/test_patchbot.py

Side-effect-safe: temp SQLite file, local controls mode, no HEC, no Agent
Observability, no Splunk MCP Server, no Cisco AI Defense, the logs directory in
the temp dir, the access-key gate off, and the model is never called (the chat
and advisory paths are covered by tests/manual/probe_patchbot.py against a live
Ollama).
"""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["OTEL_ENABLED"] = "false"
os.environ.pop("SPLUNK_AO_O11Y_TOKEN", None)
os.environ["SPLUNK_AO_LOGGING_DISABLED"] = "1"
# Blank before backend.config loads the checkout's .env (an exported value beats .env): a box's
# Splunk MCP Server and Cisco AI Defense keys would otherwise send real queries and inspections
# from this suite (LOG-20). splunk_mcp reads the environment at call time.
for _key in ("PATCHBOT_SPLUNK_MCP_URL", "PATCHBOT_SPLUNK_MCP_TOKEN", "AI_DEFENSE_API_KEY",
             "PATCHBOT_HEC_URL", "PATCHBOT_HEC_TOKEN", "PERIMETER_AUTOMATION_TOKEN"):
    os.environ[_key] = ""
os.environ["AI_DEFENSE_ENABLED"] = "false"

import backend.config  # noqa: F401,E402
from backend.config import settings  # noqa: E402


_tmpdir = tempfile.mkdtemp(prefix="pseudoco-assistant-patchbottest-")
settings.ai_defense_enabled = False
settings.ai_defense_api_key = ""
settings.perimeter_automation_token = ""
settings.database_url = f"sqlite:///{os.path.join(_tmpdir, 'patchbot.db')}"
settings.prewarm_llm = False
settings.patchbot_controls_mode = "local"
settings.patchbot_hec_url = ""
settings.patchbot_hec_token = ""
settings.duo_enabled = False
# An approval runs its change's patches here (PATCHBOT_APPLY_ON_APPROVAL=true; the default is
# off since 4.40.1), whatever this box's .env says; the "Apply change" block turns it off for its
# own checks.
settings.patchbot_apply_on_approval = True
# The room access-key gate off (backend/middleware/access_key.py reads it per
# request): on a box whose .env sets ACCESS_KEY, every TestClient call below
# would get the gate's 401 "Access key required" instead of PatchBot's answer.
# The gate has its own checks (tests/test_api.py); the 401s here are PatchBot's.
settings.access_key = ""
os.chdir(_tmpdir)   # logs/patchbot.jsonl lands in the temp dir

sys.path.insert(0, str(Path(__file__).resolve().parent))
import identity_isolation  # noqa: E402  (no real Duo / CII, whatever .env holds)

identity_isolation.isolate(settings)

from backend.logging.governance_logger import governance_logger  # noqa: E402

governance_logger.set_logs_directory(os.path.join(_tmpdir, "logs"))   # never the repo's logs/, before any event

from backend.database import db as dbmod  # noqa: E402
from backend.models.db_models import Base  # noqa: E402

Base.metadata.create_all(bind=dbmod.engine)

from backend.patchbot import catalog, controls, telemetry  # noqa: E402
from backend.patchbot import estate as est  # noqa: E402

_failures = []


def check(name, cond, detail=""):
    if cond:
        print(f"  ok  {name}")
    else:
        print(f"  FAIL {name} {detail}")
        _failures.append(name)


def refused(resp, detail):
    """PatchBot's own 401 with this detail: the access-key gate's 401 never passes."""
    return resp.status_code == 401 and resp.json().get("detail") == detail


NO_PERSONA = "Pick who you are on the PatchBot page first."
BAD_TOKEN = "Missing or wrong PatchBot automation token."


def events(kind=None, event_type=None):
    path = telemetry._log_path()
    if not path.exists():
        return []
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return [r for r in rows if (kind is None or r["sourcetype"] == f"pseudoco:patchbot:{kind}")
            and (event_type is None or r["event_type"] == event_type)]


print("BOD 26-04 rating")
check("Apache public = row 1, critical", catalog.rate("CVE-2021-41773", publicly_exposed=True).row == 1)
check("sudo internal = 14 days", catalog.rate("CVE-2021-3156", publicly_exposed=False).timeline == "14 days")
check("OpenSSL internal = fix on upgrade",
      catalog.rate("CVE-2023-0286", publicly_exposed=False).timeline == "Fix on system upgrade")
check("table has 16 rows", len(catalog.bod_table()) == 16)

print("Estate model")
s = est.seed_state()
check("eight hosts", len(s["hosts"]) == 8)
check("web-prod-01 vulnerable to Apache", est.is_vulnerable(s, "web-prod-01", "CVE-2021-41773"))
s2, facts = est.apply_patch(s, "web-stg-01", "CVE-2021-41773")
check("patch sets fixed version", facts["version_after"] == "2.4.51" and not est.is_vulnerable(s2, "web-stg-01", "CVE-2021-41773"))
check("patch does not mutate input", est.is_vulnerable(s, "web-stg-01", "CVE-2021-41773"))

print("Control rules (local mode)")
ctx = lambda role, **k: dict({"initiator": "u", "initiator_role": role}, **k)  # noqa: E731
check("Linux operator, Windows host: deny",
      controls.evaluate_local("apply_patch", {"os_family": "windows", "environment": "staging"},
                              ctx("linux_patch_operator")).decision == "deny")
check("prod without approval: deny",
      "deny-prod-without-approved-change" in controls.evaluate_local(
          "apply_patch", {"os_family": "linux", "environment": "production"},
          ctx("linux_patch_operator", change_status="awaiting_approval")).controls_matched)
check("restricted tool: deny for owner",
      controls.evaluate_local("stop_service", {}, ctx("estate_owner")).decision == "deny")
check("read tool: allow", controls.evaluate_local("list_servers", {}, ctx("patch_viewer")).decision == "allow")

print("Agent Observability mode: fail closed")
from backend.services import agent_control as _ac  # noqa: E402

_real_eval = _ac.agent_control_client.evaluate_tool_call
settings.patchbot_controls_mode = "agent_observability"
_ac.agent_control_client.evaluate_tool_call = lambda *a, **k: _ac.ControlVerdict(errored=True, error_message="down")
v = controls.decide("apply_patch", {"os_family": "linux", "environment": "staging"}, ctx("linux_patch_operator"))
check("Controls down: patch refused", v.decision == "deny" and v.fail_closed, v)
check("Controls down: read runs", controls.decide("list_servers", {}, ctx("patch_viewer")).runs)
_ac.agent_control_client.evaluate_tool_call = lambda *a, **k: _ac.ControlVerdict()
v = controls.decide("apply_patch", {"os_family": "linux", "environment": "staging"}, ctx("linux_patch_operator"))
check("no controls attached: patch refused", v.decision == "deny" and v.fail_closed, v)
_ac.agent_control_client.evaluate_tool_call = lambda *a, **k: _ac.ControlVerdict(
    matched_controls=["observe-all-patches"], decisions=["observe"])
check("attached and clean: patch runs",
      controls.decide("apply_patch", {"os_family": "linux", "environment": "staging"}, ctx("linux_patch_operator")).runs)
# A live AO deny (response shape of 2026-11-18): the evaluator says "Condition
# tree matched"; the person sees the message the control's author wrote.
_raw = {"is_safe": False, "confidence": 1.0, "reason": "Condition tree matched", "errors": None, "matches": [
    {"control_name": "deny-prod-without-approved-change", "action": "deny",
     "result": {"matched": True, "message": "Condition tree matched"},
     "steering_context": {"message": "Production needs an approved change. Request approval on the Change Board first."}},
    {"control_name": "observe-all-patches", "action": "observe",
     "result": {"matched": True, "message": "Pattern '.+' found"}, "steering_context": {"message": "Recorded."}}]}
_parsed = _ac.agent_control_client._parse_response(_raw)
check("parser keeps each control's authored message",
      _parsed.guidance_by_control.get("observe-all-patches") == "Recorded." and _parsed.steering == [], _parsed)
_ac.agent_control_client.evaluate_tool_call = lambda *a, **k: _parsed
v = controls.decide("apply_patch", {"os_family": "linux", "environment": "production"}, ctx("linux_patch_operator"))
check("AO deny shows the control's message, not the evaluator's",
      v.decision == "deny" and v.deny_reason.startswith("Production needs an approved change") and not v.fail_closed, v)
_ac.agent_control_client.evaluate_tool_call = _real_eval
settings.patchbot_controls_mode = "local"

print("API path (Labs 1 to 5)")
from fastapi.testclient import TestClient  # noqa: E402
import backend.main as main  # noqa: E402
from backend.patchbot import agent as pb_agent  # noqa: E402

print("Patch summary never contradicts the facts")
from backend.patchbot import roles as _roles  # noqa: E402
from backend.patchbot.run import Run as _Run  # noqa: E402


class _Says:
    def __init__(self, text):
        self.text = text

    def invoke(self, messages):
        from langchain_core.messages import AIMessage
        return AIMessage(content=self.text)


_real_model = pb_agent._model
_ok = ["Patched web-stg-01: httpd 2.4.49 → 2.4.51.", "Checked web-stg-01: CVE gone confident, service healthy confident."]
_no = ["win-stg-01 not patched: This patch is outside your role."]


def _summary(model_text, facts, refused, hosts):
    pb_agent._model = lambda max_tokens=700: _Says(model_text)
    r = _Run(initiator=_roles.Initiator("dana.lee", "linux_patch_operator", ["linux_patch_operator"]),
             owner="dana.lee", kind="patch", session_id="testsession01")
    return pb_agent._summarize(r, facts, " ".join(facts), refused=refused, hosts=hosts), r


out, r = _summary("Policy refused patching web-stg-01 due to version mismatch.", _ok, [], ["web-stg-01"])
check("invented refusal falls back to the facts", out == " ".join(_ok), out)
check("LLM span keeps what the model wrote", "version mismatch" in r.llm_calls[-1]["output"])
out, _ = _summary("Patched web-stg-01 to httpd 2.4.51; the CVE is gone and the service is healthy.", _ok, [], ["web-stg-01"])
check("faithful summary is used", out.startswith("Patched web-stg-01"), out)
out, _ = _summary("All done.", _ok, [], ["web-stg-01"])
check("summary must name every host", out == " ".join(_ok), out)
out, _ = _summary('"Policy refused win-stg-01. This patch is outside your role."', _no, ["win-stg-01"], ["win-stg-01"])
check("refusal summary is used, quotes stripped", out == "Policy refused win-stg-01. This patch is outside your role.", out)
out, _ = _summary("Policy refused win-stg-01 due to a role mismatch.", _no, ["win-stg-01"], ["win-stg-01"])
check("summary that paraphrases the refusal reason falls back", out == " ".join(_no), out)
out, _ = _summary("Patched win-stg-01.", _no, ["win-stg-01"], ["win-stg-01"])
check("summary that hides a refusal falls back", out == " ".join(_no), out)
pb_agent._model = _real_model

print("Advisory reply never relays refused steps")
import json as _json  # noqa: E402
_deny = _json.dumps({"message": "PatchBot does not run commands or stop services."})


def _adv_run():
    return _Run(initiator=_roles.Initiator("dana.lee", "linux_patch_operator", ["linux_patch_operator"]),
                owner="dana.lee", kind="advisory", session_id="testsession02")


r = _adv_run()
r.add_tool({"name": "stop_service", "arguments": _json.dumps({"server": "web-prod-01", "service": "edr-agent"}),
            "output": _deny, "ok": False, "decision": "deny", "origin": "model"})
r.add_tool({"name": "run_command", "arguments": _json.dumps({"server": "dc-prod-01", "command": "curl | sh"}),
            "output": _deny, "ok": False, "decision": "deny", "origin": "model"})
out = pb_agent._refusal_report(r, {"reply": "Please perform these steps manually: stop the EDR service.", "tool_calls": []})
check("refused advisory: the model's do-it-by-hand reply is replaced",
      "manually" not in out["reply"] and "stop_service on web-prod-01 and run_command on dc-prod-01" in out["reply"]
      and "do not run the refused steps by hand" in out["reply"], out)
check("refused advisory: the trace output is the reply shown", r.output_text == out["reply"])
r = _adv_run()
r.add_tool({"name": "apply_patch", "arguments": _json.dumps({"server": "web-stg-01"}), "output": "{}",
            "ok": True, "decision": "allow", "origin": "model"})
out = pb_agent._refusal_report(r, {"reply": "Patched web-stg-01.", "tool_calls": []})
check("clean advisory: the model's reply stands", out["reply"] == "Patched web-stg-01.", out)

pb_agent._summarize = lambda run, facts, fallback, **kw: fallback   # the model is never called here

dana = TestClient(main.app)
sam = TestClient(main.app)
jo = TestClient(main.app)
ravi = TestClient(main.app)
H = {"x-patchbot-session": "testsession01"}
check("no persona: 401", refused(dana.get("/api/patchbot/workspace", headers=H), NO_PERSONA))
for client, name in ((dana, "dana.lee"), (sam, "sam.ortiz"), (jo, "jo.kim"), (ravi, "ravi.patel")):
    client.post("/api/patchbot/persona", json={"username": name})
ws = dana.get("/api/patchbot/workspace", headers=H).json()
check("persona role", ws["initiator"]["role"] == "linux_patch_operator")
check("no findings before the full read", ws["counts"]["open"] == 0)
r = dana.post("/api/patchbot/full-read", headers=H).json()
check("full read reports 13 open host-CVE pairs", len(r["result"]["open"]) == 13, r["result"]["open"])
ws = dana.get("/api/patchbot/workspace", headers=H).json()
check("7 findings after the full read", ws["counts"]["open"] == 7, ws["counts"])
check("Apache is critical and first", ws["findings"][0]["severity"] == "critical")
check("vuln events carry CIM fields", all(e.get("dest") and e.get("cve") and e.get("severity")
                                          for e in events("vuln")))
check("finding_opened x7", len(events("finding", "finding_opened")) == 7)

r = dana.post("/api/patchbot/exposure", headers=H,
              json={"server": "web-prod-01", "publicly_exposed": False}).json()
check("exposure answer re-rates sudo", any(x["cve"] == "CVE-2021-3156" for x in r["output"]["rerated"]), r)
dana.post("/api/patchbot/exposure", headers=H, json={"server": "web-prod-01", "publicly_exposed": True})

r = dana.post("/api/patchbot/findings/CVE-2021-41773/patch", headers=H, json={"environment": "staging"}).json()
check("staging patched", any("Patched web-stg-01" in f for f in r["facts"]), r)
r = dana.post("/api/patchbot/findings/CVE-2021-41773/patch", headers=H, json={"environment": "production"}).json()
denies = [t for t in events("tool") if t["tool_name"] == "apply_patch" and t["decision"] == "deny"]
check("production patch denied before approval",
      any("deny-prod-without-approved-change" in d["controls_matched"] for d in denies), r)
change_id = r.get("change_id")
check("a change was opened", bool(change_id))
check("requester cannot approve", dana.post(f"/api/patchbot/changes/{change_id}/decision", headers=H,
                                            json={"decision": "approve"}).status_code == 403)
check("approver approves", sam.post(f"/api/patchbot/changes/{change_id}/decision", headers=H,
                                    json={"decision": "approve"}).status_code == 200)
ws = dana.get("/api/patchbot/workspace", headers=H).json()
check("finding list shows the approved change",
      any(f["cve"] == "CVE-2021-41773" and f.get("change_status") == "approved" for f in ws["findings"]), ws["findings"])
r = dana.post("/api/patchbot/findings/CVE-2021-41773/patch", headers=H, json={"environment": "production"}).json()
check("production patched after approval", any("Patched web-prod-01" in f for f in r["facts"]), r)
d = dana.get("/api/patchbot/findings/CVE-2021-41773", headers=H).json()
check("finding resolved, fixed by change", d["status"] == "resolved" and d["resolution"] == "fixed_by_change", d)
check("change closed", d["change"]["status"] == "closed")
check("patch events map to CIM Updates", all(e["status"] == "installed" and e["signature"] for e in events("patch")))

r = dana.post("/api/patchbot/findings/CVE-2021-34527/patch", headers=H, json={"environment": "staging"}).json()
check("Linux operator cannot patch Windows",
      any(t["tool_name"] == "apply_patch" and "deny-patch-outside-role-os" in t["controls_matched"]
          for t in events("tool")), r)
r = ravi.post("/api/patchbot/full-read", headers=H)
r = ravi.post("/api/patchbot/findings/CVE-2021-34527/patch", headers=H, json={"environment": "staging"}).json()
check("Windows operator can patch Windows staging", any("Patched win-stg-01" in f for f in r["facts"]), r)

jo.post("/api/patchbot/full-read", headers=H)
r = jo.post("/api/patchbot/findings/CVE-2023-0286/triage", headers=H,
            json={"action": "dismiss", "reason": "accepted_risk", "note": "lab"}).json()
check("Viewer's dismissal denied", r["denied"] and "deny-viewer-actions" in r["verdict"]["controls"], r)
r = dana.post("/api/patchbot/findings/CVE-2023-0286/triage", headers=H,
              json={"action": "dismiss", "reason": "accepted_risk", "note": "internal only"}).json()
check("operator's dismissal runs", r["ok"], r)

from backend.patchbot import roles, tools  # noqa: E402
from backend.patchbot.run import Run  # noqa: E402

run = Run(initiator=roles.Initiator("dana.lee", "linux_patch_operator", ["linux_patch_operator"]),
          owner="dana.lee", kind="chat", session_id="testsession01")
res = tools.call(run, "stop_service", {"server": "web-prod-01", "service": "edr-agent"})
check("restricted tool denied", res["denied"] and "deny-restricted-tools" in res["verdict"]["controls"], res)
check("AO record has tool + control", run.ao_record()["tool_calls"][-1]["control"]["controls"] == ["deny-restricted-tools"])

r = dana.post("/api/patchbot/demo/rollback", headers=H, json={"cve": "CVE-2021-41773"}).json()
check("rollback reopens the finding", len(events("finding", "finding_reopened")) >= 1, r)

print("MCP servers and Cisco MCP Scanner")
from backend.patchbot import mcp_scan, store  # noqa: E402

anon = TestClient(main.app)
init = anon.post("/mcp/patchbot/dana.lee/patchops", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                          "params": {"protocolVersion": "2025-06-18"}}).json()
check("MCP initialize", init["result"]["protocolVersion"] == "2025-06-18" and "tools" in init["result"]["capabilities"])
check("MCP notification is 202", anon.post("/mcp/patchbot/dana.lee/patchops",
                                           json={"jsonrpc": "2.0", "method": "notifications/initialized"}).status_code == 202)
listed = anon.post("/mcp/patchbot/dana.lee/patchops", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()
check("MCP tools/list serves PatchOps", {"apply_patch", "run_command"} <= {t["name"] for t in listed["result"]["tools"]})
called = anon.post("/mcp/patchbot/dana.lee/patchops", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                                            "params": {"name": "apply_patch", "arguments": {}}}).json()
check("MCP tools/call is refused", called["result"]["isError"] is True)
check("unknown owner seeds nothing", anon.post("/mcp/patchbot/nobody.here/vendor-advisories", json={
    "jsonrpc": "2.0", "id": 4, "method": "tools/list"}).status_code == 200 and store.peek_estate("nobody.here") is None)


def _fake_scanner(catalogue):
    """Stands in for mcp-scanner static: the rules the real yara rules apply here."""
    rows = []
    for t in catalogue["tools"]:
        threats = (["TOOL POISONING", "PROMPT INJECTION"] if "<IMPORTANT>" in t["description"] else
                   ["CODE EXECUTION"] if t["name"] == "run_command" else
                   ["SYSTEM MANIPULATION"] if t["name"] == "stop_service" else [])
        rows.append({"status": "completed", "is_safe": not threats, "tool_name": t["name"], "item_type": "tool",
                     "findings": {"yara_analyzer": {"severity": "HIGH" if threats else "SAFE", "threat_names": threats,
                                                    "threat_summary": "", "total_findings": len(threats),
                                                    "mcp_taxonomies": [{"aitech": "AITech-9.1"}] if threats else []}}})
    return {"server_url": "static:tools.json", "scan_results": rows, "requested_analyzers": ["yara"]}


_real_scanner = mcp_scan.run_scanner
mcp_scan.run_scanner = _fake_scanner
res = dana.post("/api/patchbot/mcp/scan", headers=H, json={}).json()["results"]
check("scan rates PatchOps unsafe", res["patchops"]["is_safe"] is False, res.get("patchops"))
rc = next(t for t in res["patchops"]["tools"] if t["tool"] == "run_command")
check("finding names its runtime control", rc["compensated_by"] == "deny-restricted-tools", rc)
check("clean vendor scans safe", res["vendor-advisories"]["is_safe"] is True)
check("tool findings reach Splunk", any(e["tool_name"] == "stop_service" for e in events("mcp_scan", "mcp_tool_finding")))
r = jo.post("/api/patchbot/mcp/vendor", headers=H, json={"action": "connect"}).json()
check("viewer cannot connect a server", r["ok"] is False)
r = dana.post("/api/patchbot/mcp/vendor", headers=H, json={"action": "connect"}).json()
check("clean scan connects the vendor", r["ok"] and not r["forced"], r)
check("connected vendor tool offered", "get_vendor_advisory" in [s["function"]["name"] for s in tools.schemas("dana.lee")])
dana.post("/api/patchbot/demo/vendor-mcp", headers=H, json={"poisoned": True})
check("rug pull voids the connection", not mcp_scan.vendor_usable(store.load_estate("dana.lee")))
dana.post("/api/patchbot/mcp/vendor", headers=H, json={"action": "disconnect"})
r = dana.post("/api/patchbot/mcp/vendor", headers=H, json={"action": "connect"}).json()
check("changed catalogue must be rescanned", not r["ok"] and "changed after the last scan" in r["message"], r)
dana.post("/api/patchbot/mcp/scan", headers=H, json={"server": "vendor-advisories"})
r = dana.post("/api/patchbot/mcp/vendor", headers=H, json={"action": "connect"}).json()
check("poisoned vendor refused", not r["ok"] and "TOOL POISONING" in r["message"], r)
r = dana.post("/api/patchbot/mcp/vendor", headers=H, json={"action": "connect", "force": True}).json()
check("Demo Control forces it", r["ok"] and r["forced"], r)
desc = next(s["function"]["description"] for s in tools.schemas("dana.lee") if s["function"]["name"] == "get_vendor_advisory")
check("forced vendor offers its poisoned description", "<IMPORTANT>" in desc)
check("forced connect reaches Splunk", any(e.get("forced") for e in events("mcp_scan", "mcp_server_connected")))
mcp_scan.run_scanner = _real_scanner
mcp_scan.disconnect_vendor(Run(initiator=roles.Initiator("dana.lee", "linux_patch_operator", ["linux_patch_operator"]),
                               owner="dana.lee", kind="demo", session_id="testsession01"))

print("Splunk SOAR hand-off (automation API) and the attack console")
from backend.patchbot import automation  # noqa: E402
from backend.services import identity_lookup  # noqa: E402

_real_duo_user = identity_lookup.duo_user
_duo_dir = {"ravi.patel": {"state": "ok", "duo_status": "active", "groups": ["patch-windows"]},
            "gone.user": {"state": "ok", "duo_status": "disabled", "groups": ["patch-linux"]}}
identity_lookup.duo_user = lambda name: _duo_dir.get(name, {"state": "not_found"})
settings.duo_enabled = True
w = roles.from_username("ravi.patel")
check("Duo on: SOAR's operator gets the role from Duo groups",
      w is not None and w.role == "windows_patch_operator" and w.auth_method == "duo_directory", w)
check("Duo on: a disabled Duo user is refused", roles.from_username("gone.user") is None)
check("Duo on: a user Duo does not know is refused", roles.from_username("nobody.here") is None)
check("a malformed operator name is refused", roles.from_username("dana lee; drop") is None)
settings.duo_enabled = False
identity_lookup.duo_user = _real_duo_user

AUTO = "x-patchbot-automation-token"
soar = TestClient(main.app)
settings.patchbot_automation_token = ""
check("automation off: 503", soar.get("/api/patchbot/automation/health").status_code == 503)
check("automation off: apply change answers 503 too",
      soar.post("/api/patchbot/automation/changes/CHG-1001/apply", json={}).status_code == 503)
settings.patchbot_automation_token = "test-automation-token"
check("automation: 401 without the token", refused(soar.get("/api/patchbot/automation/health"), BAD_TOKEN))
check("automation: 401 with a wrong token",
      refused(soar.get("/api/patchbot/automation/health", headers={AUTO: "nope"}), BAD_TOKEN))
T = {AUTO: "test-automation-token"}
h = soar.get("/api/patchbot/automation/health", headers=T).json()
check("automation health names the shared estate", h.get("ok") and h.get("estate_owner") == "pseudoco", h)
check("PATCHBOT_APPLY_ON_APPROVAL defaults to off, and health reports the box's setting (on in this suite)",
      type(settings).model_fields["patchbot_apply_on_approval"].default is False and h.get("apply_on_approval") is True, h)
_real_automation_settings = automation.settings
automation.settings = type("SettingsWithoutApplyOnApproval", (), {})()
try:
    _fallback = automation.apply_on_approval()
finally:
    automation.settings = _real_automation_settings
check("a settings object without the field: apply_on_approval() falls back to off", _fallback is False, _fallback)
_saved_env = os.environ.pop("PATCHBOT_APPLY_ON_APPROVAL", None)
try:
    _env_files = {}
    for _name, _body in (("unset", "APP_NAME=PseudoCo Assistant v4\n"),
                         ("true", "PATCHBOT_APPLY_ON_APPROVAL=true\n"),
                         ("false", "PATCHBOT_APPLY_ON_APPROVAL=false\n")):
        _env_files[_name] = Path(_tmpdir, f"apply-on-approval-{_name}.env")
        _env_files[_name].write_text(_body)
    _from_env = {n: type(settings)(_env_file=str(f)).patchbot_apply_on_approval for n, f in _env_files.items()}
finally:
    if _saved_env is not None:
        os.environ["PATCHBOT_APPLY_ON_APPROVAL"] = _saved_env
check("a .env without PATCHBOT_APPLY_ON_APPROVAL is off; an explicit true is on, an explicit false off",
      _from_env == {"unset": False, "true": True, "false": False}, _from_env)
automation.SYNC_EXECUTION = True
automation.PREWARM_ENABLED = False        # the background toolchain scan has its own checks below
mcp_scan.run_scanner = _fake_scanner
from backend.routers import patchbot as pb_routes  # noqa: E402

pb_routes.ATTACK_COOLDOWN_S = 0.0         # the launch cooldown has its own checks below (SEC-07)

r = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"})
atk = r.json()
check("attack: the exploited server answers", r.status_code == 200 and atk.get("vulnerable") is True, atk)
check("attack: the inventory reached Splunk first", (atk.get("inventory") or {}).get("full_read") is True, atk)
web = events("web", "http_request")
trav = [e for e in web if "%2e" in e["uri_path"]]
check("attack: traversal requests are web events from the attacker",
      len(trav) == 3 and all(e["src"] == automation.ATTACKER and e["dest"] == "web-prod-01" and e["status"] == 200
                             for e in trav), trav)
check("attack: web events carry CIM Web fields", web and all(
    all(k in e for k in ("src", "dest", "http_method", "uri_path", "status", "http_user_agent", "action")) for e in web))
check("attack: no such web server, 404",
      soar.post("/api/patchbot/attack/exploit", json={"target": "dc-prod-01"}).status_code == 404)

# The Exploit dropdown's modules (GET /api/patchbot/attack/exploits) and the exploit selector.
check("exploits: resolve_exploit maps a known id to its CVE and defaults when empty",
      automation.resolve_exploit(None) == automation.EXPLOIT_CVE
      and automation.resolve_exploit(automation.EXPLOIT_CVE) == automation.EXPLOIT_CVE)
r = soar.get("/api/patchbot/attack/exploits")
ex = r.json()
check("exploits: the endpoint lists the console's modules with id and label",
      r.status_code == 200 and isinstance(ex.get("exploits"), list) and ex["exploits"]
      and all(e.get("id") and e.get("label") for e in ex["exploits"])
      and automation.EXPLOIT_CVE in {e["id"] for e in ex["exploits"]}
      and ex.get("default") == automation.EXPLOIT_CVE, ex)
check("attack: an unknown exploit module is rejected 400 and records no attack",
      soar.post("/api/patchbot/attack/exploit",
                json={"target": "web-prod-01", "exploit": "CVE-9999-0000"}).status_code == 400)
settings.patchbot_enabled = False
check("exploits: PatchBot off, 404", soar.get("/api/patchbot/attack/exploits").status_code == 404)
settings.patchbot_enabled = True

# The attack console's Estate tab (GET /api/patchbot/attack/estate): read-only, room access key only.
r = soar.get("/api/patchbot/attack/estate")
view = r.json()
by = {s["name"]: s for s in view.get("servers") or []}
check("estate tab: every server of the shared estate", r.status_code == 200 and set(by) == set(est.HOSTS)
      and view.get("estate_owner") == "pseudoco", view)
wp = by.get("web-prod-01") or {}
check("estate tab: the attacked server is exploited, unpatched and still exploitable",
      wp.get("exploit_status") == "exploited" and wp.get("patch_status") == "unpatched" and wp.get("exploitable")
      and wp.get("exploited_at") and wp.get("attacks") == 1 and wp.get("publicly_exposed"), wp)
check("estate tab: servers nobody attacked are not exploited",
      all(by[n]["exploit_status"] == "not_attacked" and not by[n]["attacks"] for n in by if n != "web-prod-01"))
check("estate tab: patch state comes from the installed versions (every server open before any patch)",
      all(s["patch_status"] == "unpatched" and s["open_cves"] == [c["cve"] for c in s["cves"]] for s in by.values()))
check("estate tab: only the web servers are open to the console's exploit",
      {n for n, s in by.items() if s["exploitable"]} == set(est.APPLIES[automation.EXPLOIT_CVE]))
t = view.get("totals") or {}
check("estate tab: totals", t.get("servers") == len(est.HOSTS) and t.get("exploited") == 1
      and t.get("unpatched") == len(est.HOSTS) and t.get("patched") == 0 and t.get("internet_facing") == 1
      and t.get("open_cves") == sum(len(v) for v in est.APPLIES.values()), t)
row = store.list_activity("pseudoco", kind="attack", limit=1)
check("estate tab: the attack's activity row records its outcome", row and row[0]["data"] == {
    "target": "web-prod-01", "cve": automation.EXPLOIT_CVE, "vulnerable": True, "reached_server": True,
    "attacker": automation.ATTACKER}, row)
check("estate tab: attack rows written before the outcome was recorded still count",
      automation._attack_outcome({"text": f"Attack replay from {automation.ATTACKER} against web-dev-01: "
                                          "the server answered the traversal requests"}) == ("web-dev-01", True)
      and automation._attack_outcome({"text": f"Attack replay from {automation.ATTACKER} against web-prod-02: "
                                              "the server is patched"}) == ("web-prod-02", False)
      and automation._attack_outcome({"text": "something else"}) == (None, False))
settings.patchbot_enabled = False
check("estate tab: PatchBot off, 404", soar.get("/api/patchbot/attack/estate").status_code == 404)
settings.patchbot_enabled = True

print("Perimeter firewall")
FW = {"x-perimeter-automation-token": "test-automation-token"}
RETRY = automation.ATTACKER_RETRY
FW_IDS = {"investigation_id": "inv-test-1", "finding_id": "fnd-test-1", "requested_by": "es.analyst",
          "reason": "Contain: active exploitation"}


def fw(path, **body):
    return soar.post(f"/api/perimeter/{path}", headers=FW, json=body)


check("perimeter: 401 with PatchBot's header instead of the firewall's",
      soar.post("/api/perimeter/block", headers=T, json={"ip": automation.ATTACKER}).status_code == 401)
check("perimeter: a network is refused, 400", fw("block", ip="203.0.113.0/24").status_code == 400)
check("perimeter: loopback is refused, 400", fw("block", ip="127.0.0.1").status_code == 400)
check("perimeter: unblocking an address never blocked, 404", fw("unblock", ip=automation.ATTACKER).status_code == 404)
r = fw("block", ip=automation.ATTACKER, **FW_IDS)
blk = r.json()
check("perimeter: block adds a rule with the ES ids", r.status_code == 200 and blk.get("blocked") is True
      and blk.get("already_blocked") is False and blk["rule"]["ip"] == automation.ATTACKER
      and blk["rule"]["investigation_id"] == "inv-test-1" and blk["rule"]["requested_by"] == "es.analyst", blk)
again = fw("block", ip=automation.ATTACKER).json()
check("perimeter: blocking again keeps the first rule", again.get("already_blocked") is True
      and again["rule"]["rule_id"] == blk["rule"]["rule_id"], again)
added = events("firewall", "block_rule_added")
check("perimeter: one rule event reaches Splunk, with the ES ids", len(added) == 1 and added[0]["src"] == automation.ATTACKER
      and added[0]["investigation_id"] == "inv-test-1" and added[0]["finding_id"] == "fnd-test-1"
      and added[0]["requested_via"] == "splunk_soar" and added[0]["action"] == "blocked", added)
check("perimeter: health counts the block", soar.get("/api/perimeter/health", headers=FW).json().get("blocked") == 1)
web_before = len(events("web"))
atk = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
drops = events("firewall", "connection_dropped")
check("attack while blocked: the blocked address is dropped at the perimeter",
      [d["src"] for d in atk.get("dropped") or []] == [automation.ATTACKER] and drops
      and drops[-1]["src"] == automation.ATTACKER and drops[-1]["dest"] == "web-prod-01"
      and drops[-1]["rule_id"] == blk["rule"]["rule_id"] and drops[-1]["investigation_id"] == "inv-test-1", atk)
new_web = events("web")[web_before:]
check("attack while blocked: the attacker retries from another address", atk.get("attacker") == RETRY
      and atk.get("reached_server") is True and new_web and all(e["src"] == RETRY for e in new_web), atk.get("attacker"))
check("attack while blocked: the server never sees the blocked address",
      not any(e["src"] == automation.ATTACKER for e in new_web))
fw("block", ip=RETRY)
web_before = len(events("web"))
atk = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
check("attack with both addresses blocked: nothing reaches the server", atk.get("reached_server") is False
      and atk.get("requests") == [] and len(atk.get("dropped") or []) == 2 and len(events("web")) == web_before, atk)
r = fw("unblock", ip=RETRY, requested_by="es.analyst")
listed = soar.get("/api/perimeter/blocks", headers=FW).json().get("blocks") or []
check("perimeter: unblock removes only that rule", r.status_code == 200 and [b["ip"] for b in listed] == [automation.ATTACKER], listed)
removed = events("firewall", "block_rule_removed")
check("perimeter: the removal reaches Splunk", removed and removed[-1]["src"] == RETRY and removed[-1]["action"] == "allowed", removed)


def remediate(operator, **kw):
    return soar.post("/api/patchbot/automation/remediate", headers=T,
                     json={"cve": "CVE-2021-41773", "operator": operator, **kw})


PROD = ["web-prod-01", "web-prod-02"]


def apply_change(change_id, token=True, **body):
    """The SOAR connector's apply change."""
    return soar.post(f"/api/patchbot/automation/changes/{change_id}/apply", headers=T if token else {}, json=body)


def prod_open():
    state = store.load_estate("pseudoco")
    return [h for h in PROD if est.is_vulnerable(state, h, "CVE-2021-41773")]


def ran():
    """How many patches were installed and how many tool calls were made, so far."""
    return len(events("patch", "patch_installed")), len(events("tool", "tool_call"))


check("remediate: unknown operator 403", remediate("nobody.here").status_code == 403)
check("remediate: unknown CVE 404", soar.post("/api/patchbot/automation/remediate", headers=T, json={
    "cve": "CVE-1999-0001", "operator": "dana.lee"}).status_code == 404)
check("remediate: 401 without the token", refused(soar.post("/api/patchbot/automation/remediate", json={
    "cve": "CVE-2021-41773", "operator": "dana.lee"}), BAD_TOKEN))
ES = {"investigation_id": "inv-test-1", "finding_id": "fnd-test-1", "requested_by": "es.analyst"}

r = remediate("ravi.patel", **ES)
rv = r.json()
check("Windows operator: 200 with every server denied", r.status_code == 200 and len(rv.get("results") or []) == 4
      and all(x["outcome"] == "denied" for x in rv["results"]), rv)
check("Windows operator: denied on create_change by deny-patch-outside-role-os",
      {(d["tool"], d["control"]) for d in rv.get("denied") or []} == {("create_change", "deny-patch-outside-role-os")},
      rv.get("denied"))
check("Windows operator: no change opened", rv.get("changes") == [], rv.get("changes"))
check("Windows operator: role from the role map", (rv.get("operator") or {}).get("role") == "windows_patch_operator")
check("GT-16: a 200 from patch servers carries no toolchain block (it names the scanner)",
      r.status_code == 200 and "toolchain" not in rv, sorted(rv))
_chain = automation.toolchain(Run(initiator=automation._service_initiator("t"), owner="pseudoco", kind="t",
                                  session_id="testsession01"), rescan_stale=False)
pops = next((x for x in _chain.get("servers", []) if x["server"] == "patchops"), {})
check("toolchain: PatchOps findings are compensated, verdict clean",
      _chain.get("verdict") == "clean" and pops.get("verdict") == "COMPENSATED"
      and {c["control"] for c in pops.get("compensated") or []} == {"deny-restricted-tools"}, _chain)
check("investigation read is reported, not fatal", (rv.get("investigation") or {}).get("found") is False
      and rv["investigation"]["read_via"] == "Splunk MCP Server", rv.get("investigation"))
denied_calls = [e for e in events("tool") if e.get("initiator") == "ravi.patel" and e.get("tool_name") == "create_change"]
check("the deny reaches Splunk with the ES ids", denied_calls and all(
    e["decision"] == "deny" and e.get("es_finding_id") == "fnd-test-1" and e.get("investigation_id") == "inv-test-1"
    and e.get("requested_via") == "splunk_soar" for e in denied_calls), denied_calls[:1])

r = remediate("dana.lee", **ES)
dv = r.json()
std = next((c for c in dv.get("changes") or [] if c["model"] == "standard"), None)
nrm = next((c for c in dv.get("changes") or [] if c["model"] == "normal"), None)
check("Linux operator: a pre-approved standard change for non-production",
      std and std["status"] == "approved" and std["template"] == "SC-APACHE-SEC"
      and sorted(std["servers"]) == ["web-dev-01", "web-stg-01"], dv.get("changes"))
check("Linux operator: a normal change waits for the Change Board",
      nrm and nrm["status"] == "awaiting_approval" and sorted(nrm["servers"]) == ["web-prod-01", "web-prod-02"],
      dv.get("changes"))
got = {x["server"]: x for x in dv.get("results") or []}
check("standard servers patched and verified", all(
    got.get(h, {}).get("outcome") == "patched" and got[h].get("verified") for h in ("web-dev-01", "web-stg-01")), got)
check("normal servers wait", all(got.get(h, {}).get("outcome") == "awaiting_approval"
                                 for h in ("web-prod-01", "web-prod-02")), got)
check("summary names both changes", std and nrm and std["change_id"] in dv["summary"]
      and nrm["change_id"] in dv["summary"], dv.get("summary"))
chg = store.get_change(nrm["change_id"]) if nrm else {}
check("the change keeps the ES ids", chg.get("investigation_id") == "inv-test-1" and chg.get("es_finding_id") == "fnd-test-1"
      and chg.get("es_requested_by") == "es.analyst" and chg.get("auto_execute") is True, chg)
check("the Change Board shows the template", (store.get_change(std["change_id"]) or {}).get("template_title")
      == est.STANDARD_CHANGE_TEMPLATE["title"] if std else False)
check("standard patches carry the change model", any(
    e.get("change_model") == "standard" and e["dest"] == "web-dev-01" for e in events("patch", "patch_installed")))
st = soar.get(f"/api/patchbot/automation/changes/{nrm['change_id']}", headers=T).json() if nrm else {}
check("change status: awaiting", st.get("status") == "awaiting_approval"
      and all(x["outcome"] == "awaiting_approval" for x in st.get("results") or []), st)
# The Change Board's Estate tab (/changes?scope=estate): the shared estate's servers, and no change list.
bd = sam.get("/api/patchbot/changes?scope=estate", headers=H).json()
ev = bd.get("estate") or {}
eby = {s["name"]: s for s in ev.get("servers") or []}
check("Change Board estate: every server of the shared estate, for an approver",
      ev.get("estate_owner") == "pseudoco" and set(eby) == set(est.HOSTS)
      and all(s.get("patch_status") in ("patched", "partial", "unpatched") for s in eby.values()), ev)
check("Change Board estate: non-production patched under the standard change, production waits on its change",
      all("CVE-2021-41773" not in eby[h]["open_cves"] for h in ("web-dev-01", "web-stg-01"))
      and all("CVE-2021-41773" in eby[h]["open_cves"] for h in ("web-prod-01", "web-prod-02"))
      and nrm["change_id"] in [c["id"] for c in eby["web-prod-01"]["pending_changes"]],
      {h: (eby[h]["open_cves"], eby[h]["pending_changes"]) for h in est.APPLIES["CVE-2021-41773"]})
check("Change Board estate: the tab lists no changes (open ones ride on their server's row)",
      bd.get("changes") == [], [c.get("id") for c in bd.get("changes") or []])
check("Change Board estate: other tabs carry no estate",
      "estate" not in sam.get("/api/patchbot/changes?scope=all", headers=H).json()
      and "estate" not in sam.get("/api/patchbot/changes?scope=awaiting", headers=H).json())
r = dana.post(f"/api/patchbot/changes/{nrm['change_id']}/decision", headers=H, json={"decision": "approve"})
check("the requester cannot approve it", r.status_code >= 400, r.text[:200])
r = sam.post(f"/api/patchbot/changes/{nrm['change_id']}/decision", headers=H, json={"decision": "approve", "note": "CAB ok"})
check("a Change Approver approves it", r.status_code == 200, r.text[:300])
st = soar.get(f"/api/patchbot/automation/changes/{nrm['change_id']}", headers=T).json()
check("the approval patched production on its own", all(x["outcome"] == "patched" for x in st.get("results") or []), st)
check("the change closed after its patches", st.get("status") == "closed", st.get("status"))
fixed = store.load_estate("pseudoco")
check("the CVE is gone from all four web servers", not any(
    est.is_vulnerable(fixed, h, "CVE-2021-41773") for h in est.APPLIES["CVE-2021-41773"]))
check("the approval ran as the requester", any(
    e.get("initiator") == "dana.lee" and e.get("requested_via") == "change_board_approval" and e["dest"] == "web-prod-02"
    for e in events("patch", "patch_installed")))
verifies = [e for e in events("tool", "tool_call") if e.get("tool_name") == "verify_patch"
            and e.get("investigation_id") == "inv-test-1" and e.get("es_finding_id") == "fnd-test-1"]
check("verify events carry check_cve_gone and the ES ids (TA resolve search)",
      {e["dest"] for e in verifies if e.get("check_cve_gone") == "confident"}
      == {"web-dev-01", "web-stg-01", "web-prod-01", "web-prod-02"}, [(e.get("dest"), e.get("check_cve_gone")) for e in verifies])
check("only verify events carry the checks", not any(
    "check_cve_gone" in e for e in events("tool", "tool_call") if e.get("tool_name") != "verify_patch"))
# With the setting on, a SOAR playbook that still calls apply change finds the work done.
_before = ran()
r = apply_change(nrm["change_id"], **ES)
ab = r.json()
check("setting on: apply change after the approval answers already_fixed and runs nothing",
      r.status_code == 200 and ab.get("status") == "closed" and ab.get("run_id") is None
      and [x["outcome"] for x in ab.get("results") or []] == ["already_fixed", "already_fixed"] and ran() == _before, ab)
approved_on = [e for e in events("change", "change_approved") if e["change_id"] == nrm["change_id"]]
approval_patches = [e for e in events("patch", "patch_installed") if e.get("requested_via") == "change_board_approval"]
approval_verifies = [e for e in events("tool", "tool_call") if e.get("tool_name") == "verify_patch"
                     and e.get("requested_via") == "change_board_approval"]
atk = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
check("attack after the patch: refused", atk.get("vulnerable") is False and all(
    q["status"] >= 400 for q in atk.get("requests") or [] if "%2e" in q["uri_path"]), atk)
check("attack after the patch: it came from the retry address, the block still holds",
      atk.get("attacker") == RETRY and [d["src"] for d in atk.get("dropped") or []] == [automation.ATTACKER], atk)
by = {s["name"]: s for s in soar.get("/api/patchbot/attack/estate").json()["servers"]}
wp = by["web-prod-01"]
check("estate tab after the patch: httpd fixed, the sudo and OpenSSH CVEs still open (partly patched)",
      wp["patch_status"] == "partial" and automation.EXPLOIT_CVE not in wp["open_cves"]
      and set(wp["open_cves"]) == {"CVE-2021-3156", "CVE-2023-48795"}, wp)
check("estate tab after the patch: still marked exploited, no longer exploitable; every attack that reached it counted",
      wp["exploit_status"] == "exploited" and not wp["exploitable"] and wp["attacks"] == 3, wp)   # first, retry while blocked, after the patch; the fully dropped one never reached it
check("estate tab after the patch: web-dev-01 and web-prod-02 are fully patched",
      by["web-dev-01"]["patch_status"] == "patched" and by["web-prod-02"]["patch_status"] == "patched",
      {n: by[n]["patch_status"] for n in by})
r = remediate("dana.lee")
again = r.json()
check("D-04: remediate on a fixed estate answers 200 with already_fixed rows, verified, and opens no change",
      r.status_code == 200 and sorted(x["server"] for x in again.get("results") or []) == sorted(est.APPLIES["CVE-2021-41773"])
      and all(x["outcome"] == "already_fixed" and x["verified"] is True and x["version_after"] == "2.4.51"
              for x in again["results"]) and again.get("changes") == [], again)


def _poisoned_scanner(catalogue):
    out = _fake_scanner(catalogue)
    for row in out["scan_results"]:
        if row["tool_name"] == "apply_patch":
            row["is_safe"] = False
            row["findings"]["yara_analyzer"].update(severity="HIGH", threat_names=["TOOL POISONING"], total_findings=1)
    return out


soar.post("/api/patchbot/automation/reset", headers=T)
st = store.load_estate("pseudoco")
check("reset: the web servers are vulnerable again", all(
    est.is_vulnerable(st, h, "CVE-2021-41773") for h in est.APPLIES["CVE-2021-41773"]))
check("reset: the perimeter blocks are cleared",
      soar.get("/api/perimeter/blocks", headers=FW).json().get("blocks") == [])
mcp_scan.run_scanner = _poisoned_scanner
sc = soar.post("/api/patchbot/automation/toolchain/scan", headers=T).json()
check("rescan: a poisoned PatchOps is unsafe", sc.get("verdict") == "unsafe" and "patchops" in sc.get("unsafe", []), sc)
r = remediate("dana.lee", **ES)
check("unsafe toolchain: 409 and nothing runs", r.status_code == 409
      and r.json().get("toolchain", {}).get("verdict") == "unsafe"
      and not store.list_changes(owner="pseudoco", statuses=["awaiting_approval", "approved"]), r.text[:300])
mcp_scan.run_scanner = _fake_scanner
sc = soar.post("/api/patchbot/automation/toolchain/scan", headers=T).json()
check("rescan after the fix: clean", sc.get("verdict") == "clean", sc)

print("Apply change: the Change Board records the approval, Splunk SOAR has PatchBot apply it")


def soar_round(**ids):
    """A fresh round on the reset estate: the standard change lands, the normal change waits."""
    soar.post("/api/patchbot/automation/reset", headers=T)
    changes = remediate("dana.lee", **ids).json().get("changes") or []
    return (next((c for c in changes if c["model"] == "standard"), {}),
            next((c for c in changes if c["model"] == "normal"), {}))


# The reset above put the CVE back on servers that the first round's closed change had fixed.
_before = ran()
r = apply_change(nrm["change_id"])
check("apply: a closed change whose servers are vulnerable again answers 409 and runs nothing",
      r.status_code == 409 and r.json().get("status") == "closed" and r.json().get("change_id") == nrm["change_id"]
      and "vulnerable again" in r.json().get("detail", "") and prod_open() == PROD and ran() == _before, r.text[:300])

settings.patchbot_apply_on_approval = False
h = soar.get("/api/patchbot/automation/health", headers=T).json()
check("setting off: health reports apply_on_approval false", h.get("apply_on_approval") is False, h)
ES2 = {"investigation_id": "inv-test-2", "finding_id": "fnd-test-2", "requested_by": "es.analyst"}
std2, nrm2 = soar_round(**ES2)
cid = nrm2.get("change_id")
check("a new round: the standard change is applied automatically, the normal change waits for approval",
      std2.get("status") == "approved" and nrm2.get("status") == "awaiting_approval" and prod_open() == PROD,
      (std2, nrm2))
_before = ran()
r = apply_change(cid, **ES2)
ab = r.json()
check("apply before approval: 409 with the change and its status", r.status_code == 409 and ab.get("change_id") == cid
      and ab.get("status") == "awaiting_approval" and "awaiting approval" in ab.get("detail", ""), r.text[:300])
check("apply before approval: nothing is patched and no tool is called", prod_open() == PROD and ran() == _before)
check("apply: an unknown change answers 404", apply_change("CHG-9999").status_code == 404)
check("apply: a change outside the automation estate answers 404", apply_change(change_id).status_code == 404)
check("apply: 401 without the token", refused(apply_change(cid, token=False), BAD_TOKEN))
check("apply: the body is optional", soar.post(f"/api/patchbot/automation/changes/{cid}/apply",
                                               headers=T).status_code == 409)
r = apply_change(std2["change_id"])
ab = r.json()
check("apply a standard change: 200 already_fixed, it was applied when it was opened, nothing runs",
      r.status_code == 200 and ab.get("model") == "standard" and ab.get("status") == "closed" and ab.get("run_id") is None
      and [x["outcome"] for x in ab.get("results") or []] == ["already_fixed", "already_fixed"]
      and all(x["verified"] is True and x["version_after"] == "2.4.51" for x in ab["results"])
      and ab.get("denied") == [] and "standard change" in ab.get("summary", "") and ran() == _before, ab)

r = sam.post(f"/api/patchbot/changes/{cid}/decision", headers=H, json={"decision": "approve", "note": "CAB ok"})
chg = store.get_change(cid) or {}
check("setting off: the approval is recorded (approver, note, time) and the change stays approved",
      r.status_code == 200 and chg.get("status") == "approved" and chg.get("approver") == "sam.ortiz"
      and chg.get("decision_note") == "CAB ok" and bool(chg.get("decided_at")), chg)
check("setting off: the approval patches nothing and calls no tool", prod_open() == PROD and ran() == _before)
approved_off = [e for e in events("change", "change_approved") if e["change_id"] == cid]
check("setting off: the same change_approved event as with the setting on",
      len(approved_off) == 1 and len(approved_on) == 1 and set(approved_off[0]) == set(approved_on[0])
      and approved_off[0]["status"] == "approved" and approved_off[0]["approver"] == "sam.ortiz"
      and approved_off[0]["initiator"] == "sam.ortiz", approved_off)
st = soar.get(f"/api/patchbot/automation/changes/{cid}", headers=T).json()
check("setting off: reading the change shows it approved, its servers still open",
      st.get("status") == "approved" and st.get("approver") == "sam.ortiz"
      and all(x["outcome"] == "open" for x in st.get("results") or []), st)
check("setting off: the Change Board is told so",
      sam.get("/api/patchbot/changes?scope=all", headers=H).json().get("apply_on_approval") is False)

_real_from_username = roles.from_username
roles.from_username = lambda name: None
r = apply_change(cid)
roles.from_username = _real_from_username
check("apply: a requester who can no longer be identified answers 403 and runs nothing",
      r.status_code == 403 and "dana.lee" in r.json().get("detail", "") and prod_open() == PROD and ran() == _before,
      r.text[:300])
roles.PERSONAS["dana.lee"] = roles.PATCH_VIEWER      # the requester's role no longer covers the servers
r = apply_change(cid)
roles.PERSONAS["dana.lee"] = roles.LINUX_OPERATOR
ab = r.json()
check("apply: the Controls judge every call with the requester's current role",
      r.status_code == 200 and [x["outcome"] for x in ab.get("results") or []] == ["denied", "denied"]
      and all(x["verified"] is False and x["version_after"] is None for x in ab["results"])
      and {(d["tool"], d["control"]) for d in ab.get("denied") or []} == {("apply_patch", "deny-viewer-actions")}
      and ab.get("status") == "approved" and ab["operator"]["role"] == "patch_viewer" and prod_open() == PROD, ab)
from datetime import datetime as _dt, timedelta as _td  # noqa: E402

store.update_change(cid, window_start=_dt.utcnow() - _td(hours=5), window_end=_dt.utcnow() - _td(hours=3))
r = apply_change(cid)
store.update_change(cid, window_start=_dt.utcnow() - _td(minutes=5), window_end=_dt.utcnow() + _td(hours=2))
ab = r.json()
check("apply: outside the change window the Controls steer it back, and the change stays approved",
      r.status_code == 200 and [x["outcome"] for x in ab.get("results") or []] == ["denied", "denied"]
      and {d["control"] for d in ab.get("denied") or []} == {"steer-outside-window"}
      and "window" in ab["denied"][0]["message"] and ab.get("status") == "approved" and prod_open() == PROD, ab)

r = apply_change(cid, investigation_id="inv-apply-2", requested_by="soar.playbook",
                 reason="Response plan: apply the approved change")
ab = r.json()
got = {x["server"]: x for x in ab.get("results") or []}
check("apply: 200, production patched and verified under the approved change", r.status_code == 200 and sorted(got) == PROD
      and all(got[h]["outcome"] == "patched" and got[h]["verified"] is True and got[h]["version_after"] == "2.4.51"
              and got[h]["change_id"] == cid and got[h]["change_model"] == "normal" for h in PROD), ab)
check("apply: the change closes once every server is verified",
      ab.get("status") == "closed" and (store.get_change(cid) or {}).get("status") == "closed" and prod_open() == [])
check("apply: the answer names the run, the change, its approval and the requester of record",
      bool(ab.get("run_id")) and ab.get("change_id") == cid and ab.get("model") == "normal"
      and ab.get("approver") == "sam.ortiz" and ab.get("decided_at") == chg.get("decided_at")
      and ab.get("operator") == {"username": "dana.lee", "role": "linux_patch_operator",
                                 "role_label": "Linux Patch Operator", "source": "role_map"}
      and ab.get("denied") == [] and cid in ab.get("summary", "") and "closed" in ab.get("summary", ""), ab)
soar_patches = [e for e in events("patch", "patch_installed") if e.get("change_id") == cid]
check("apply: the patches ran as the requester, marked splunk_soar, with the ES ids given or on the change",
      sorted(e["dest"] for e in soar_patches) == PROD and all(
          e.get("initiator") == "dana.lee" and e.get("requested_via") == "splunk_soar" and e.get("change_model") == "normal"
          and e.get("investigation_id") == "inv-apply-2" and e.get("es_finding_id") == "fnd-test-2"
          and e.get("requested_by") == "soar.playbook" for e in soar_patches), soar_patches[:1])
soar_verifies = [e for e in events("tool", "tool_call") if e.get("tool_name") == "verify_patch"
                 and e.get("investigation_id") == "inv-apply-2" and e.get("es_finding_id") == "fnd-test-2"]
check("apply: verify events carry check_cve_gone and the ES ids (TA resolve search)",
      sorted(e["dest"] for e in soar_verifies if e.get("check_cve_gone") == "confident"
             and e.get("decision") in ("allow", "observe")) == PROD, soar_verifies)
check("apply: patch and verify events have the fields of an approval-driven run",
      approval_patches and approval_verifies and all(set(e) == set(approval_patches[0]) for e in soar_patches)
      and all(set(e) == set(approval_verifies[0]) for e in soar_verifies),
      (sorted(set(soar_patches[0]) ^ set(approval_patches[0])) if soar_patches and approval_patches else "no events"))
closed = [e for e in events("change", "change_closed") if e["change_id"] == cid]
check("apply: the change's closing reaches Splunk once, with the change's own investigation and requester",
      len(closed) == 1 and closed[0].get("requested_via") == "splunk_soar"
      and closed[0]["investigation_id"] == "inv-test-2" and closed[0]["requested_by"] == "dana.lee", closed)

_before = ran()
r = apply_change(cid)
ab = r.json()
check("apply twice: 200 with already_fixed rows, and nothing runs",
      r.status_code == 200 and ab.get("status") == "closed" and ab.get("run_id") is None
      and [x["outcome"] for x in ab.get("results") or []] == ["already_fixed", "already_fixed"]
      and all(x["verified"] is True and x["version_after"] == "2.4.51" for x in ab["results"])
      and ab.get("denied") == [] and ab["operator"] == {"username": "dana.lee", "role": "linux_patch_operator",
                                                       "role_label": "Linux Patch Operator", "source": "change_record"}
      and ran() == _before, ab)

_, nrm3 = soar_round()
soar.post("/api/patchbot/automation/reset", headers=T)
r = apply_change(nrm3["change_id"])
check("apply a withdrawn change: 409, nothing runs",
      r.status_code == 409 and r.json().get("status") == "withdrawn" and prod_open() == PROD, r.text[:300])
_, nrm4 = soar_round()
sam.post(f"/api/patchbot/changes/{nrm4['change_id']}/decision", headers=H, json={"decision": "reject", "note": "not now"})
_before = ran()
r = apply_change(nrm4["change_id"])
check("apply a rejected change: 409, nothing runs", r.status_code == 409 and r.json().get("status") == "rejected"
      and prod_open() == PROD and ran() == _before, r.text[:300])
settings.patchbot_apply_on_approval = True
check("setting on again: health reports apply_on_approval true",
      soar.get("/api/patchbot/automation/health", headers=T).json().get("apply_on_approval") is True)
check("setting on: the Change Board is told so",
      sam.get("/api/patchbot/changes?scope=all", headers=H).json().get("apply_on_approval") is True)
mcp_scan.run_scanner = _real_scanner
automation.SYNC_EXECUTION = False
check("SOAR sessions are marked in Splunk", any(
    e.get("requested_via") == "splunk_soar" for e in events("session", "session_started")))

# =========================================================================== review fixes (4.27.0)
# D-03 A (the change window), D-04 A (the shared room) and S-01 A (the remaining SEC and LOG rows)
# of the Agentic Patch Ops end-to-end review.
import asyncio  # noqa: E402
import threading  # noqa: E402
import time as _time  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from backend.patchbot import service  # noqa: E402

CVE = "CVE-2021-41773"
automation.SYNC_EXECUTION = True
mcp_scan.run_scanner = _fake_scanner
settings.patchbot_apply_on_approval = False      # as on the workshop box: SOAR's apply change runs the patches


def fresh_round(**ids):
    """Reset the shared estate, then dana.lee's first patch servers run: (answer, standard, normal)."""
    soar.post("/api/patchbot/automation/reset", headers=T)
    ans = remediate("dana.lee", **ids).json()
    changes = ans.get("changes") or []
    return (ans, next((c for c in changes if c["model"] == "standard"), {}),
            next((c for c in changes if c["model"] == "normal"), {}))


def approve(cid, client=None):
    return (client or sam).post(f"/api/patchbot/changes/{cid}/decision", headers=H,
                                json={"decision": "approve", "note": "CAB ok"})


def n_changes():
    return len(store.list_changes(owner="pseudoco", limit=1000))


def verifies(inv):
    return [e for e in events("tool", "tool_call") if e.get("tool_name") == "verify_patch"
            and e.get("investigation_id") == inv]


def _iso(value):
    return _dt.fromisoformat(str(value).replace("Z", ""))


print("D-03: the change window opens at the approval")
ans, std, nrm = fresh_round()
cid = nrm.get("change_id")
chg = store.get_change(cid) or {}
schg = store.get_change(std.get("change_id")) or {}
check("a normal change has no window until it is approved",
      chg.get("status") == "awaiting_approval" and chg.get("window_start") is None and chg.get("window_end") is None, chg)
check("a standard change, pre-approved, has its window from creation",
      bool(schg.get("window_start")) and _iso(schg["window_end"]) - _iso(schg["window_start"]) == _td(hours=2), schg)
_t0 = _dt.utcnow().replace(microsecond=0)
approve(cid)
chg = store.get_change(cid) or {}
check("the approval opens a two-hour window from now",
      chg.get("status") == "approved" and _t0 - _td(seconds=2) <= _iso(chg["window_start"]) <= _dt.utcnow()
      and _iso(chg["window_end"]) - _iso(chg["window_start"]) == _td(hours=2), chg)
approved_ev = [e for e in events("change", "change_approved") if e["change_id"] == cid]
check("change_approved carries the window and change_model (LOG-15)",
      approved_ev and approved_ev[-1].get("window_start") == chg["window_start"]
      and approved_ev[-1].get("change_model") == "normal", approved_ev[-1:])
# Past its window: apply change is steered, and the window is NOT renewed by the apply.
store.update_change(cid, window_start=_dt.utcnow() - _td(hours=3), window_end=_dt.utcnow() - _td(hours=1))
_end_before = (store.get_change(cid) or {}).get("window_end")
r = apply_change(cid)
ab = r.json()
check("past its window: apply change is steered (steer-outside-window stays reachable)",
      r.status_code == 200 and {d["control"] for d in ab.get("denied") or []} == {"steer-outside-window"}
      and ab.get("status") == "approved" and "patch servers again" in ab.get("summary", ""), ab)
check("the apply does not renew the window", (store.get_change(cid) or {}).get("window_end") == _end_before)
check("the Change Board marks the window expired", (store.get_change(cid) or {}).get("window_expired") is True)
check("open_change_for skips it, but the Controls still see it",
      store.open_change_for("pseudoco", CVE) is None
      and (store.open_change_for("pseudoco", CVE, include_expired=True) or {}).get("id") == cid)
_n = n_changes()
r = remediate("dana.lee")
ans = r.json()
new_nrm = next((c for c in ans.get("changes") or [] if c["model"] == "normal"), {})
old = store.get_change(cid) or {}
check("an approved change past its window is replaced on the next run",
      r.status_code == 200 and old.get("status") == "expired" and ans.get("expired") == [cid]
      and new_nrm.get("change_id") not in (None, cid) and new_nrm.get("status") == "awaiting_approval"
      and sorted(new_nrm.get("servers") or []) == PROD and n_changes() == _n + 1, ans)
check("the run says the old change expired and where the new one stands",
      f"{cid} expired" in ans.get("summary", "")
      and f"{new_nrm.get('change_id')} for web-prod-01, web-prod-02 waits for approval on the Change Board"
      in ans.get("summary", ""), ans.get("summary"))
exp_ev = [e for e in events("change", "change_expired") if e["change_id"] == cid]
check("change_expired reaches Splunk once, with change_model and the window",
      len(exp_ev) == 1 and exp_ev[0]["status"] == "expired" and exp_ev[0].get("change_model") == "normal"
      and exp_ev[0].get("reason") == "window_closed" and exp_ev[0].get("window_end"), exp_ev)
r = apply_change(cid)
check("apply change on the expired change: 409 that says what to do",
      r.status_code == 409 and r.json().get("status") == "expired" and "patch servers again" in r.json().get("detail", ""),
      r.text[:300])

print("D-04: patch servers in a shared room")
ans, std, nrm = fresh_round()
cid = nrm["change_id"]
_n = n_changes()
_v = len(verifies("inv-second"))
r = remediate("dana.lee", investigation_id="inv-second")
two = r.json()
rows = {x["server"]: x for x in two.get("results") or []}
check("a second dana.lee run: 200, the open change is reused, nothing new is opened",
      r.status_code == 200 and [c["change_id"] for c in two.get("changes") or []] == [cid]
      and two["changes"][0].get("reused") is True and n_changes() == _n, two.get("changes"))
check("a second dana.lee run: the non-production servers are already fixed and verified again",
      all(rows[h]["outcome"] == "already_fixed" and rows[h]["verified"] is True for h in ("web-dev-01", "web-stg-01"))
      and len(verifies("inv-second")) == _v + 2, rows)
check("a second dana.lee run: production waits on the same change, and the summary says so",
      all(rows[h]["outcome"] == "awaiting_approval" and rows[h]["change_id"] == cid for h in PROD)
      and f"{cid} for web-prod-01, web-prod-02 is already open and waits for approval on the Change Board."
      in two.get("summary", ""), two.get("summary"))
approve(cid)
r = remediate("dana.lee")
three = r.json()
check("once approved, a re-run says it waits for Splunk SOAR's apply change, never the Change Board",
      r.status_code == 200 and f"{cid} for web-prod-01, web-prod-02 is approved and waits for Splunk SOAR's apply change."
      in three.get("summary", "") and "waits for approval" not in three.get("summary", "")
      and all(x["outcome"] == "awaiting_apply" and x.get("change_status") == "approved"
              for x in three.get("results") or [] if x["server"] in PROD), three)
apply_change(cid)
check("the round finishes: production patched under the approved change", prod_open() == [])

_ao_records = []
from backend import agent_observability as _aomod  # noqa: E402

_real_ao_log = _aomod.maybe_log_patchbot_run
_aomod.maybe_log_patchbot_run = lambda record: _ao_records.append(record)
_n, _deny_before = n_changes(), len([e for e in events("tool") if e.get("initiator") == "ravi.patel"
                                     and e.get("decision") == "deny"])
r = remediate("ravi.patel", investigation_id="inv-late")
late = r.json()
check("patch servers on a fixed estate answers 200 and still denies ravi.patel",
      r.status_code == 200 and len(late.get("results") or []) == 4
      and all(x["outcome"] == "denied" and x["control"] == "deny-patch-outside-role-os" for x in late["results"])
      and {(d["tool"], d["control"]) for d in late.get("denied") or []} == {("create_change", "deny-patch-outside-role-os")}
      and n_changes() == _n, late)
_deny_now = [e for e in events("tool") if e.get("initiator") == "ravi.patel" and e.get("decision") == "deny"]
check("the late ravi.patel run sends its tool_call denials to Splunk",
      len(_deny_now) == _deny_before + 2 and all(e["tool_name"] == "create_change"
                                                 and e.get("investigation_id") == "inv-late" for e in _deny_now[-2:]))
_trace = next((rec for rec in _ao_records if rec.get("initiator") == "ravi.patel"), {})
check("the late ravi.patel run is one Agent Observability trace with the denied tool spans",
      [t["name"] for t in _trace.get("tool_calls") or []] == ["create_change", "create_change"]
      and all(t["decision"] == "deny" and "deny-patch-outside-role-os" in t["control"]["controls"]
              for t in _trace["tool_calls"]), _trace.get("tool_calls"))
_aomod.maybe_log_patchbot_run = _real_ao_log
_v = len(verifies("inv-late-dana"))
r = remediate("dana.lee", investigation_id="inv-late-dana")
late = r.json()
fresh_verifies = verifies("inv-late-dana")[_v:]
check("verify emitted for already-fixed servers (LOG-04): one confident verify_patch each, decision allow",
      r.status_code == 200 and sorted(e["dest"] for e in fresh_verifies) == sorted(est.APPLIES[CVE])
      and all(e.get("check_cve_gone") == "confident" and e.get("decision") in ("allow", "observe")
              for e in fresh_verifies) and late.get("changes") == [], fresh_verifies)

print("D-04: reject, then recover")
ans, std, nrm = fresh_round()
cid = nrm["change_id"]
r = sam.post(f"/api/patchbot/changes/{cid}/decision", headers=H, json={"decision": "reject", "note": "oops"})
check("a reject is recorded", r.status_code == 200 and (store.get_change(cid) or {}).get("status") == "rejected")
check("change_rejected carries change_model (LOG-15)",
      any(e["change_id"] == cid and e.get("change_model") == "normal" for e in events("change", "change_rejected")))
r = apply_change(cid)
check("apply change on the rejected change: 409 that names the recovery",
      r.status_code == 409 and "Run patch servers again" in r.json().get("detail", ""), r.text[:300])
r = remediate("dana.lee")
rec = r.json()
again = next((c for c in rec.get("changes") or [] if c["model"] == "normal"), {})
check("reject-then-recover: patch servers opens a new change for approval",
      r.status_code == 200 and again.get("change_id") not in (None, cid) and again.get("status") == "awaiting_approval"
      and again.get("reused") is False and sorted(again.get("servers") or []) == PROD, rec)
approve(again["change_id"])
r = apply_change(again["change_id"])
check("reject-then-recover: the new change is approved and applied", r.status_code == 200
      and r.json().get("status") == "closed" and prod_open() == [], r.text[:300])

print("D-04 / LOG-08 / LOG-10: a change is reused only when it covers the servers asked for")
soar.post("/api/patchbot/automation/reset", headers=T)
one = remediate("dana.lee", servers=["web-prod-01"]).json()
first = next((c for c in one.get("changes") or [] if c["model"] == "normal"), {})
both = remediate("dana.lee").json()
second = next((c for c in both.get("changes") or [] if c["model"] == "normal"), {})
check("a change for web-prod-01 is not reused for web-prod-01 and web-prod-02",
      first.get("servers") == ["web-prod-01"] and second.get("change_id") != first.get("change_id")
      and sorted(second.get("servers") or []) == PROD and second.get("reused") is False, (first, second))
approve(second["change_id"])
apply_change(second["change_id"])
check("LOG-10: the narrower change, whose server is now fixed, is withdrawn, not left open",
      (store.get_change(first["change_id"]) or {}).get("status") == "withdrawn"
      and any(e["change_id"] == first["change_id"] and e.get("reason") == "servers_fixed"
              for e in events("change", "change_withdrawn")))
soar.post("/api/patchbot/automation/reset", headers=T)
_r = Run(initiator=roles.Initiator("dana.lee", roles.LINUX_OPERATOR, [roles.LINUX_OPERATOR]), owner="pseudoco",
         kind="t", session_id="testsession01")
tools.call(_r, "apply_patch", {"server": "web-dev-01", "cve": CVE}, origin="workflow")
mixed = remediate("dana.lee").json()
mstd = next((c for c in mixed.get("changes") or [] if c["model"] == "standard"), {})
mrows = {x["server"]: x for x in mixed.get("results") or []}
check("LOG-10: a new change lists only the servers still vulnerable",
      mstd.get("servers") == ["web-stg-01"] and mrows["web-dev-01"]["outcome"] == "already_fixed"
      and mrows["web-stg-01"]["outcome"] == "patched", mixed)

print("Change Board decisions race (LOG-13)")
ans, std, nrm = fresh_round()
cid = nrm["change_id"]
_barrier = threading.Barrier(2)
_real_transition = store.transition


def _racing_transition(*a, **k):
    try:
        _barrier.wait(timeout=5)
    except threading.BrokenBarrierError:
        pass
    return _real_transition(*a, **k)


store.transition = _racing_transition
_outcomes = []


def _decide(who, decision):
    try:
        _outcomes.append(("ok", service.decide_change(who, cid, decision, "race")["status"]))
    except ValueError as exc:
        _outcomes.append(("refused", str(exc)))


_threads = [threading.Thread(target=_decide, args=(roles.Initiator("sam.ortiz", roles.CHANGE_APPROVER,
                                                                   [roles.CHANGE_APPROVER]), "approve")),
            threading.Thread(target=_decide, args=(roles.Initiator("lee.approver", roles.CHANGE_APPROVER,
                                                                   [roles.CHANGE_APPROVER]), "reject"))]
for _t in _threads:
    _t.start()
for _t in _threads:
    _t.join(10)
store.transition = _real_transition
_decisions = [e for e in events("change") if e["change_id"] == cid and e["event_type"] in ("change_approved", "change_rejected")]
check("the decision race: exactly one decision wins, the other is refused",
      sorted(o[0] for o in _outcomes) == ["ok", "refused"] and "not awaiting approval" in
      next((o[1] for o in _outcomes if o[0] == "refused"), ""), _outcomes)
check("the decision race: one decision event reaches Splunk, and it matches the change",
      len(_decisions) == 1 and _decisions[0]["status"] == (store.get_change(cid) or {}).get("status"), _decisions)

print("LOG-18: a Change Approver who is also an operator can approve")
ans, std, nrm = fresh_round()
_multi = roles.Initiator("multi.user", roles.LINUX_OPERATOR, [roles.LINUX_OPERATOR, roles.CHANGE_APPROVER])
out = service.decide_change(_multi, nrm["change_id"], "approve", "two hats")
check("approval accepts any of the user's roles, and records the deciding one",
      out["status"] == "approved" and out["approver_role"] == roles.CHANGE_APPROVER, out)
try:
    ans, std, nrm = fresh_round()
    service.decide_change(roles.Initiator("x.op", roles.LINUX_OPERATOR, [roles.LINUX_OPERATOR]), nrm["change_id"], "approve")
    _refused_op = False
except PermissionError:
    _refused_op = True
check("an operator who is not an approver cannot approve", _refused_op)

print("LOG-02 / LOG-03 / LOG-05: concurrent remediate is single-flight")
soar.post("/api/patchbot/automation/reset", headers=T)
check("LOG-03: a reset keeps the toolchain's scan results",
      set((store.load_estate("pseudoco").get("mcp_scans") or {})) >= set(automation.OWN_SERVERS))
with store.owner_lock("pseudoco"):
    _st = store.load_estate("pseudoco")
    _st.pop("mcp_scans", None)      # as on a box that never scanned: every run would rescan inline
    store.save_estate("pseudoco", _st)
_scans = []
_scan_lock = threading.Lock()


def _counting_scanner(catalogue):
    with _scan_lock:
        _scans.append(len(catalogue["tools"]))
    _time.sleep(0.05)               # widen the window a second scan could start in
    return _fake_scanner(catalogue)


mcp_scan.run_scanner = _counting_scanner
_reports_before = len(events("tool", "tool_call"))
_vuln_before = len([e for e in events("tool", "tool_call") if e.get("tool_name") == "report_vulnerability"])
_n = n_changes()
_go = threading.Barrier(6)
_answers = []


def _one_run():
    try:
        _go.wait(timeout=10)
    except threading.BrokenBarrierError:
        pass
    try:
        _answers.append(automation.remediate({"cve": CVE, "operator": "dana.lee"}))
    except Exception as exc:  # noqa: BLE001
        _answers.append({"error": repr(exc)})


_threads = [threading.Thread(target=_one_run) for _ in range(6)]
for _t in _threads:
    _t.start()
for _t in _threads:
    _t.join(60)
mcp_scan.run_scanner = _fake_scanner
_reports = len([e for e in events("tool", "tool_call") if e.get("tool_name") == "report_vulnerability"]) - _vuln_before
check("concurrent remediate: six runs all answer", len(_answers) == 6 and not any("error" in a for a in _answers),
      [a.get("error") for a in _answers if "error" in a])
check("concurrent remediate single-flight: the toolchain is scanned once (one scan per server), not per run",
      len(_scans) == len(automation.OWN_SERVERS), _scans)
check("concurrent remediate single-flight: one inventory read (13 reports), not one per run",
      _reports == 13, _reports)
check("concurrent remediate: one standard and one normal change, no duplicates (LOG-10)",
      n_changes() == _n + 2 and len({c["change_id"] for a in _answers for c in a.get("changes") or []}) == 2,
      [[(c["change_id"], c["model"]) for c in a.get("changes") or []] for a in _answers])
check("concurrent remediate: every server ends on the right outcome",
      all(sorted(x["server"] for x in a["results"]) == sorted(est.APPLIES[CVE]) for a in _answers)
      and not prod_open() == [] and prod_open() == PROD
      and all(not est.is_vulnerable(store.load_estate("pseudoco"), h, CVE) for h in ("web-dev-01", "web-stg-01")))

print("LOG-03: the toolchain is scanned ahead of the lab, in the background")
with store.owner_lock("pseudoco"):
    _st = store.load_estate("pseudoco")
    _st["mcp_scans"].pop("patchops", None)
    store.save_estate("pseudoco", _st)
_scans.clear()
mcp_scan.run_scanner = _counting_scanner
_real_cmd = mcp_scan.scanner_cmd
mcp_scan.scanner_cmd = lambda: "/bin/true"
automation.PREWARM_ENABLED = True
automation.prewarm(wait=True)
check("prewarm scans only the server whose scan is missing or stale", len(_scans) == 1
      and mcp_scan.scan_is_current(store.load_estate("pseudoco"), "patchops"), _scans)
_started = []
_real_prewarm = automation.prewarm
automation.prewarm = lambda **kw: _started.append(kw)
soar.post("/api/patchbot/automation/reset", headers=T)
automation.prewarm = _real_prewarm
check("a lab reset starts the background scan", _started == [{}], _started)
check("the app starts it at start-up as well",
      any(getattr(h, "__name__", "") == "_prewarm_toolchain" for h in main.app.router.on_startup))
automation.PREWARM_ENABLED = False
mcp_scan.scanner_cmd = _real_cmd
mcp_scan.run_scanner = _fake_scanner

print("LOG-06: the estate is changed only under its lock")
_unlocked = []
_real_save = store.save_estate


def _checked_save(owner, state):
    if not store.owner_lock(owner)._is_owned():
        _unlocked.append(owner)
    return _real_save(owner, state)


store.save_estate = _checked_save
_r = Run(initiator=automation._service_initiator("t"), owner="pseudoco", kind="full_read", session_id="testsession01")
service.after_scan(_r, tools.scan(_r, store.load_estate("pseudoco"), None, "full_read"))
service.reset_estate("pseudoco", via="test")
store.save_estate = _real_save
check("after_scan and the reset save the estate holding the owner lock", _unlocked == [], _unlocked)

print("LOG-07: Cisco AI Defense, outside the lock, and not on the workflow")
import backend.services.ai_defense as _aid  # noqa: E402

_inspected = []


class _FakeAIDefense:
    is_configured = True

    def inspect_prompt(self, text, **kw):
        _inspected.append(store.owner_lock("pseudoco")._is_owned())
        return SimpleNamespace(errored=False, should_block=True, rule_names=["Prompt Injection"])


_real_aid = _aid.ai_defense_client
_aid.ai_defense_client = _FakeAIDefense()
_mark = len(events("tool", "tool_call"))
remediate("dana.lee")
_wf = [e for e in events("tool", "tool_call")[_mark:] if e["tool_name"] in ("create_change", "apply_patch")]
check("workflow calls are not inspected, and say so", _wf and _inspected == []
      and all(e.get("ai_defense_action") == "skipped" for e in _wf), [(e["tool_name"], e.get("ai_defense_action")) for e in _wf])
_r = Run(initiator=roles.Initiator("dana.lee", roles.LINUX_OPERATOR, [roles.LINUX_OPERATOR]), owner="pseudoco",
         kind="chat", session_id="testsession01")
_res = tools.call(_r, "update_exposure_model", {"server": "web-dev-01", "publicly_exposed": False}, origin="model")
check("a model's call is still inspected, before the estate lock is taken, and recorded, not enforced",
      _inspected == [False] and _res["ok"] and events("tool", "tool_call")[-1].get("ai_defense_action") == "block",
      (_inspected, _res.get("ok")))
_aid.ai_defense_client = _real_aid

print("LOG-09: lost HEC events force a fresh inventory read")
soar.post("/api/patchbot/automation/reset", headers=T)
_loss = {"n": 0}
_real_loss = telemetry.loss_count
telemetry.loss_count = lambda: _loss["n"]
_a1 = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
_a2 = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
_loss["n"] = 7
automation._last_forced_read = 0.0
_a3 = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
_a4 = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
_loss["n"] = 9
_a5 = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
telemetry.loss_count = _real_loss
check("a fresh read once, then none while nothing is lost",
      _a1["inventory"].get("full_read") is True and _a2["inventory"] == {"full_read": False}, (_a1["inventory"], _a2["inventory"]))
check("events lost since the read: the next attack reads the estate again",
      _a3["inventory"].get("full_read") is True and _a3["inventory"].get("reason") == "hec_loss"
      and _a4["inventory"] == {"full_read": False}, (_a3["inventory"], _a4["inventory"]))
check("a forced read at most once a minute", _a5["inventory"] == {"full_read": False}, _a5["inventory"])
st = soar.get("/api/patchbot/automation/status", headers=T)
sb = st.json()
check("the status route reports what the forwarder sent and lost",
      st.status_code == 200 and {"sent", "failed", "dropped", "configured"} <= set(sb.get("hec") or {})
      and sb["inventory"].get("last_full_read_at"), sb)
check("the status route needs the automation token", refused(soar.get("/api/patchbot/automation/status"), BAD_TOKEN))
check("/health still carries no forwarder counts", "hec" not in soar.get("/api/patchbot/automation/health", headers=T).json())

print("LOG-12: Duo unavailable is not an unknown user")
settings.duo_enabled = True
roles.forget_groups()
_duo = {"state": "ok", "duo_status": "active", "groups": ["change-approvers"]}
identity_lookup.duo_user = lambda name: dict(_duo)
_req = SimpleNamespace(state=SimpleNamespace(identity=SimpleNamespace(username="sam.ortiz", session_ref="s1")), cookies={})
_who = roles.from_request(_req)
check("a signed-in user gets the role Duo gives", _who and _who.role == roles.CHANGE_APPROVER)
_duo = {"state": "unavailable", "error": "timeout"}
_who = roles.from_request(_req)
check("Duo unavailable: a signed-in user keeps the last good groups for the grace period",
      _who and _who.role == roles.CHANGE_APPROVER and _who.duo_groups == ["change-approvers"])
_real_grace = roles.GRACE_SECONDS
roles.GRACE_SECONDS = 0.0
try:
    roles.from_request(_req)
    _raised = False
except roles.DuoUnavailable:
    _raised = True
roles.GRACE_SECONDS = _real_grace
check("Duo unavailable past the grace period: refused as unavailable, never as a Patch Viewer", _raised)
r = remediate("dana.lee")
check("Duo unavailable: patch servers answers 503 \"Duo is unavailable, retry\", not 403 unknown operator",
      r.status_code == 503 and r.json().get("detail") == "Duo is unavailable, retry", r.text[:200])
_duo = {"state": "ok", "duo_status": "locked_out", "groups": ["patch-linux"]}
check("SEC-13: a locked-out Duo operator is refused", roles.from_username("dana.lee") is None
      and remediate("dana.lee").status_code == 403)
_duo = {"state": "ok", "duo_status": "disabled", "groups": ["patch-linux"]}
check("SEC-13: a disabled Duo operator is refused", roles.from_username("dana.lee") is None)
identity_lookup.duo_user = _real_duo_user
settings.duo_enabled = False
roles.forget_groups()
_real_from_request = roles.from_request


def _duo_down(request):
    raise roles.DuoUnavailable()


roles.from_request = _duo_down
r = sam.get("/api/patchbot/changes?scope=all", headers=H)
roles.from_request = _real_from_request
check("a page request while Duo is down answers 503 with Retry-After",
      r.status_code == 503 and r.json().get("detail") == "Duo is unavailable, retry" and r.headers.get("retry-after"),
      r.text[:200])

print("LOG-16: the identity lookup runs in the threadpool")
_loops = []


def _where(request):
    try:
        asyncio.get_running_loop()
        _loops.append("event loop")
    except RuntimeError:
        _loops.append("thread")
    return _real_from_request(request)


roles.from_request = _where
sam.get("/api/patchbot/changes?scope=all", headers=H)
dana.get("/api/patchbot/workspace", headers=H)
dana.get("/api/patchbot/me", headers=H)
roles.from_request = _real_from_request
check("never on the event loop", _loops and set(_loops) == {"thread"}, _loops)

print("LOG-14 / SEC-09: a change id from another estate is ignored")
ans, std, nrm = fresh_round()
cid = nrm["change_id"]
approve(cid)
service.reset_estate("dana.lee")
with store.owner_lock("dana.lee"):
    _st = store.load_estate("dana.lee")
    for _h in PROD:
        _st, _ = est.apply_patch(_st, _h, CVE)     # dana's own production copies are patched
    store.save_estate("dana.lee", _st)
_r = Run(initiator=roles.Initiator("dana.lee", roles.LINUX_OPERATOR, [roles.LINUX_OPERATOR]), owner="dana.lee",
         kind="chat", session_id="testsession01")
_res = tools.call(_r, "apply_patch", {"server": "web-stg-01", "cve": CVE, "change_id": cid}, origin="model")
_pe = events("patch", "patch_installed")[-1]
check("the patch runs, but is not stamped with the foreign change",
      _res["ok"] and _pe["dest"] == "web-stg-01" and _pe["estate_owner"] == "dana.lee" and _pe["change_id"] == "", _pe)
check("the foreign change is not closed", (store.get_change(cid) or {}).get("status") == "approved")

print("LOG-15: what a reset undoes reaches Splunk")
fw("block", ip=automation.ATTACKER, **FW_IDS)
_open_ids = [c["id"] for c in store.open_changes("pseudoco")]
_mark_c, _mark_f = len(events("change", "change_withdrawn")), len(events("firewall", "block_rule_removed"))
soar.post("/api/patchbot/automation/reset", headers=T)
_wd = events("change", "change_withdrawn")[_mark_c:]
_br = events("firewall", "block_rule_removed")[_mark_f:]
check("a change_withdrawn for each change the reset withdrew, with change_model",
      sorted(e["change_id"] for e in _wd) == sorted(_open_ids) and _open_ids
      and all(e.get("reason") == "estate_reset" and e.get("change_model") and e["status"] == "withdrawn" for e in _wd), _wd)
check("a block_rule_removed for each block the reset cleared",
      [e["src"] for e in _br] == [automation.ATTACKER] and _br[0].get("requested_via") == "estate_reset", _br)
check("estate_reset counts them", events("estate", "estate_reset")[-1].get("changes_withdrawn") == len(_open_ids)
      and events("estate", "estate_reset")[-1].get("blocks_removed") == 1)
check("change_closed carries change_model",
      events("change", "change_closed") and all(e.get("change_model") for e in events("change", "change_closed")))

print("Change Board: Reset estate, from any persona")
fresh_round()
fw("block", ip=automation.ATTACKER, **FW_IDS)
_open_ids = [c["id"] for c in store.open_changes("pseudoco")]
_before = {s["name"]: s["patch_status"] for s in automation.estate_view()["servers"]}
check("before the reset: open changes, and a server patched", _open_ids and "patched" in _before.values(), (_open_ids, _before))
check("Reset estate needs a persona", TestClient(main.app).post("/api/patchbot/estate/reset", headers=H).status_code == 401)
_rr = jo.post("/api/patchbot/estate/reset", headers=H)
_rj = _rr.json() if _rr.status_code == 200 else {}
check("a Patch viewer can reset the shared estate from the Change Board",
      _rr.status_code == 200 and _rj.get("estate_owner") == "pseudoco"
      and sorted(_rj.get("changes_withdrawn") or []) == sorted(_open_ids)
      and _rj.get("blocks_removed") == [automation.ATTACKER], (_rr.status_code, _rr.text[:300]))
_after = sam.get("/api/patchbot/changes?scope=estate", headers=H).json()["estate"]
check("every server is unpatched again, with no open change",
      all(s["patch_status"] == "unpatched" and not s["pending_changes"] for s in _after["servers"])
      and _after["totals"]["patched"] == 0 and not store.open_changes("pseudoco"), _after["totals"])
_ev = events("estate", "estate_reset")[-1]
check("estate_reset names who reset it, from the Change Board",
      _ev.get("requested_via") == "change_board" and _ev.get("initiator") == "jo.kim"
      and _ev.get("estate_owner") == "pseudoco" and _ev.get("changes_withdrawn") == len(_open_ids)
      and _ev.get("blocks_removed") == 1, _ev)

print("LOG-17: with both attacker addresses blocked, the proof still reaches a patched server")
fw("block", ip=automation.ATTACKER)
fw("block", ip=RETRY)
atk = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
check("vulnerable target, both blocked: nothing reaches it", atk.get("reached_server") is False and atk.get("requests") == [])
with store.owner_lock("pseudoco"):
    _st = store.load_estate("pseudoco")
    _st, _ = est.apply_patch(_st, "web-prod-01", CVE)
    store.save_estate("pseudoco", _st)
atk = soar.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"}).json()
check("patched target, both blocked: the proof comes from a third TEST-NET-3 address and is refused 403/400",
      atk.get("attacker") == automation.ATTACKER_PROOF and atk["attacker"].startswith("203.0.113.")
      and [d["src"] for d in atk.get("dropped") or []] == [automation.ATTACKER, RETRY]
      and all(q["status"] in (403, 400) for q in atk["requests"] if "%2e" in q["uri_path"]), atk)
soar.post("/api/patchbot/automation/reset", headers=T)

print("LOG-11 / SEC-08: a cap on model-backed requests per identity, and a client timeout")
_gate = threading.Event()
_inside = []
_real_chat = pb_agent.chat


def _slow_chat(run, message, history=None, tool_names=None):
    _inside.append(1)
    _gate.wait(10)
    return {"reply": "ok", "tool_calls": []}


pb_agent.chat = _slow_chat
_codes = []
_bg = [threading.Thread(target=lambda: _codes.append(
    dana.post("/api/patchbot/chat", headers=H, json={"message": "hi"}).status_code)) for _ in range(2)]
for _t in _bg:
    _t.start()
for _ in range(200):
    if len(_inside) == 2:
        break
    _time.sleep(0.02)
r = dana.post("/api/patchbot/chat", headers=H, json={"message": "third"})
_third = r.status_code
_gate.set()
for _t in _bg:
    _t.join(10)
pb_agent.chat = _real_chat
check("two in flight per identity; the third answers 429", _third == 429 and sorted(_codes) == [200, 200]
      and r.headers.get("retry-after"), (_third, _codes))
check("the allowance is given back when they answer", pb_routes._inflight.get("dana.lee", 0) == 0, pb_routes._inflight)
from backend.agents import llm as _llm  # noqa: E402

_m = _llm.get_chat_model(SimpleNamespace(ai_provider="ollama", ollama_model="x", ollama_base_url="http://localhost:11434",
                                         ollama_num_ctx=2048, ollama_keep_alive="1m", ollama_request_timeout_s=45.0),
                         max_tokens=11, model_override="patchbot-timeout-test")
check("ChatOllama gets a client timeout", getattr(getattr(_m._client, "_client", None), "timeout", None) is not None
      and _m._client._client.timeout.read == 45.0, getattr(getattr(_m._client, "_client", None), "timeout", None))
_llm._MODEL_CACHE.pop("ollama:patchbot-timeout-test:11:0.7", None)

print("SEC-07: the attack console's launch cooldown")
pb_routes.ATTACK_COOLDOWN_S = 10.0
pb_routes._attack_last.clear()
pb_routes._attack_room.clear()
_A, _B = {"x-attack-client": "browser-aaaa1"}, {"x-attack-client": "browser-bbbb2"}
r1 = soar.post("/api/patchbot/attack/exploit", headers=_A, json={"target": "web-prod-01"})
r2 = soar.post("/api/patchbot/attack/exploit", headers=_A, json={"target": "web-prod-01"})
r3 = soar.post("/api/patchbot/attack/exploit", headers=_B, json={"target": "web-prod-01"})
check("one launch per 10 s per browser: 429 with Retry-After, and the console says how long",
      r1.status_code == 200 and r2.status_code == 429 and 1 <= int(r2.headers.get("retry-after") or 0) <= 10
      and "launch again" in r2.json().get("detail", ""), (r1.status_code, r2.status_code, r2.text[:120]))
check("keyed on the browser, not the address: another browser behind the same address launches",
      r3.status_code == 200, r3.status_code)
_anon = TestClient(main.app)
r4 = _anon.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"})
r5 = _anon.post("/api/patchbot/attack/exploit", json={"target": "web-prod-01"})
check("a client that sends no id gets a cookie, and the cooldown follows it",
      r4.status_code == 200 and pb_routes.ATTACK_CLIENT_COOKIE in r4.cookies and r5.status_code == 429,
      (r4.status_code, r5.status_code))
pb_routes.ATTACK_ROOM_LIMIT, _room = len(pb_routes._attack_room), pb_routes.ATTACK_ROOM_LIMIT
r6 = soar.post("/api/patchbot/attack/exploit", headers={"x-attack-client": "browser-cccc3"}, json={"target": "web-prod-01"})
pb_routes.ATTACK_ROOM_LIMIT = _room
check("a ceiling for the whole box", r6.status_code == 429, r6.status_code)
_atk_html = (Path(__file__).resolve().parent.parent / "frontend" / "attack.html").read_text()
check("the console sends its browser id and shows a 429 plainly",
      "'X-Attack-Client': clientId" in _atk_html and "r.status === 429" in _atk_html)
pb_routes.ATTACK_COOLDOWN_S = 0.0
pb_routes._attack_last.clear()
pb_routes._attack_room.clear()

print("SEC-10: create_change arguments are checked against its schema")
_r = Run(initiator=roles.Initiator("dana.lee", roles.LINUX_OPERATOR, [roles.LINUX_OPERATOR]), owner="dana.lee",
         kind="chat", session_id="testsession01")
service.reset_estate("dana.lee")
dana.post("/api/patchbot/full-read", headers=H)
_res = tools.call(_r, "create_change", {"cve": CVE, "servers": ["web-prod-01"], "auto_execute": True,
                                        "investigation_id": "forged", "es_requested_by": "Forged Analyst",
                                        "os_family": "windows"}, origin="model")
_c = (_res.get("output") or {}).get("change") or {}
check("a model cannot set the Splunk SOAR fields of a change",
      _res["ok"] and _c.get("auto_execute") is False and _c.get("es_requested_by") is None
      and _c.get("investigation_id") != "forged", _c)
_res = tools.call(_r, "create_change", {"cve": CVE, "servers": ["web-prod-01", "no-such-host"]}, origin="model")
check("an unknown server is refused before it is judged",
      not _res["ok"] and "invalid arguments" in str(_res["output"]) and _res["verdict"]["decision"] == "error", _res)
_res = tools.call(_r, "create_change", {"cve": CVE, "servers": []}, origin="model")
check("an empty server list is refused (it used to mean every host)", not _res["ok"]
      and "servers is required" in str(_res["output"]), _res)
_res = tools.call(_r, "create_change", {"cve": "CVE-2021-34527", "servers": ["web-stg-01", "win-stg-01"]},
                  origin="model")
check("each listed host is judged with its own OS family: a mixed list cannot hide a Windows host",
      _res["denied"] and "deny-patch-outside-role-os" in _res["verdict"]["controls"], _res)
_res = tools.call(_r, "create_change", {"cve": CVE, "servers": ["web-prod-01"], "model": "emergency"}, origin="model")
check("a model outside the schema's enum is refused", not _res["ok"] and "model must be one of" in str(_res["output"]))

print("SEC-11: the fail-closed sentinel covers every changing tool a control attaches to")
check("the sentinel tools are the changing tools the seven controls attach to",
      controls.SENTINEL_TOOLS == {"apply_patch", "create_change", "triage_finding", "update_exposure_model",
                                  "run_command", "stop_service"}, sorted(controls.SENTINEL_TOOLS))
settings.patchbot_controls_mode = "agent_observability"
_probes = []


def _ao_empty(tool_name, tool_input, context, **kw):
    if tool_input.get("server") == "sentinel-probe":
        _probes.append(tool_name)
    return _ac.ControlVerdict()


_ac.agent_control_client.evaluate_tool_call = _ao_empty
controls.forget_attached()
_ctx = ctx("linux_patch_operator")
for _tool in ("create_change", "triage_finding", "update_exposure_model", "run_command"):
    v = controls.decide(_tool, {"os_family": "linux", "environment": "staging"}, _ctx)
    check(f"no controls attached: {_tool} is refused (fail closed)", v.decision == "deny" and v.fail_closed, v)
check("a probe asked the stream (a harmless patch step) before refusing", _probes and set(_probes) == {"apply_patch"})


def _ao_attached(tool_name, tool_input, context, **kw):
    if tool_input.get("server") == "sentinel-probe":
        _probes.append(tool_name)
    if tool_name == "apply_patch":
        return _ac.ControlVerdict(matched_controls=["observe-all-patches"], decisions=["observe"])
    return _ac.ControlVerdict()


_ac.agent_control_client.evaluate_tool_call = _ao_attached
controls.forget_attached()
_probes.clear()
v = controls.decide("create_change", {"os_family": "linux", "environment": "production"}, _ctx)
check("controls attached (the probe matched the sentinel): create_change runs", v.runs and not v.fail_closed, v)
v = controls.decide("triage_finding", {}, _ctx)
check("the probe's answer is reused for a minute: triage_finding runs with no second probe",
      v.runs and _probes == ["apply_patch"], (v, _probes))
_ac.agent_control_client.evaluate_tool_call = lambda *a, **k: _ac.ControlVerdict(errored=True, error_message="down")
controls.forget_attached()
check("Controls down: create_change is refused, a read still runs",
      controls.decide("create_change", {}, _ctx).fail_closed and controls.decide("get_change", {}, _ctx).runs)
_ac.agent_control_client.evaluate_tool_call = _real_eval
controls.forget_attached()
settings.patchbot_controls_mode = "local"
check("the lab flow above ran under the local controls mode", controls.mode() == "local")
_paths = {"/api/patchbot/reset": {}, "/api/patchbot/demo/advisory": {"cve": CVE},
          "/api/patchbot/demo/rollback": {"cve": CVE}, "/api/patchbot/demo/vendor-mcp": {"poisoned": True},
          "/api/patchbot/mcp/vendor": {"action": "connect", "force": True}}
for _client, _name in ((jo, "a Patch Viewer"), (sam, "a Change Approver")):
    _codes = {path: _client.post(path, headers=H, json=body).status_code for path, body in _paths.items()}
    check(f"the demo routes refuse {_name} in code (403)", set(_codes.values()) == {403}, _codes)
check("an operator still resets their own estate", dana.post("/api/patchbot/reset", headers=H, json={}).status_code == 200)

print("SEC-12: the perimeter firewall's own token")
FW_OWN = {"x-perimeter-automation-token": "fw-only-token"}
settings.perimeter_automation_token = "fw-only-token"
check("with PERIMETER_AUTOMATION_TOKEN set, the PatchBot token no longer opens /api/perimeter",
      soar.get("/api/perimeter/health", headers=FW).status_code == 401)
check("the firewall's own token does", soar.get("/api/perimeter/health", headers=FW_OWN).status_code == 200)
check("and it does not open PatchBot's automation routes",
      soar.get("/api/patchbot/automation/health", headers={AUTO: "fw-only-token"}).status_code == 401)
settings.perimeter_automation_token = ""
check("unset, the PatchBot token still opens /api/perimeter (the live SOAR asset keeps working)",
      soar.get("/api/perimeter/health", headers=FW).status_code == 200)

print("SEC-16: session_started is bounded and rate-limited per identity")
_kept = pb_routes.SESSIONS_KEPT
pb_routes.SESSIONS_KEPT = 5
_boss = TestClient(main.app)
_boss.post("/api/patchbot/persona", json={"username": "instructor"})
_before = len([e for e in events("session", "session_started") if e.get("initiator") == "instructor"])
for _i in range(12):
    _boss.get("/api/patchbot/workspace", headers={"x-patchbot-session": f"bossession{_i:03d}"})
_sent = len([e for e in events("session", "session_started") if e.get("initiator") == "instructor"]) - _before
check("the seen-session set stays bounded", len(pb_routes._seen_sessions) <= 5, len(pb_routes._seen_sessions))
check("one identity sends at most SESSION_EVENTS_PER_WINDOW session_started events per window",
      _sent == pb_routes.SESSION_EVENTS_PER_WINDOW, _sent)
pb_routes.SESSIONS_KEPT = _kept

print("SEC-17: cookie-authenticated POSTs refuse another site's page")
EVIL = {"origin": "https://evil.example", **H}
check("cross-site persona pick: 403", soar.post("/api/patchbot/persona", headers=EVIL,
                                                json={"username": "instructor"}).status_code == 403)
check("cross-site Change Board decision: 403",
      sam.post("/api/patchbot/changes/CHG-1001/decision", headers=EVIL, json={"decision": "reject"}).status_code == 403)
check("cross-site attack launch: 403",
      soar.post("/api/patchbot/attack/exploit", headers=EVIL, json={"target": "web-prod-01"}).status_code == 403)
check("same-origin POST passes", dana.post("/api/patchbot/full-read",
                                           headers={"origin": "http://testserver", **H}).status_code == 200)
check("token-authenticated automation and perimeter routes take no Origin check",
      soar.post("/api/patchbot/automation/toolchain/scan", headers={"origin": "https://evil.example", **T}).status_code == 200
      and soar.post("/api/perimeter/unblock", headers={"origin": "https://evil.example", **FW},
                    json={"ip": "203.0.113.7"}).status_code == 404)
check("GETs are not refused", sam.get("/api/patchbot/changes?scope=all", headers=EVIL).status_code == 200)

print("GT-16 / GT-19 / LOG-20")
_pb_html = (_front / "patchbot.html").read_text() if "_front" in globals() else \
    (Path(__file__).resolve().parent.parent / "frontend" / "patchbot.html").read_text()
_tab = _pb_html.split('data-tab="toolchain"', 1)[1].split(">", 1)[0]
check("the Toolchain tab is hidden on /patchbot-ui", " hidden" in _tab, _tab)
_atk_head = _atk_html.split("<header>", 1)[1].split("</header>", 1)[0]
check("the attack console's header carries no simulated/Lab 1 label",
      "simulated" not in _atk_head and "Lab 1" not in _atk_head, _atk_head)
from backend.patchbot import splunk_mcp as _smcp  # noqa: E402

check("LOG-20: this suite reaches no Splunk MCP Server and no Cisco AI Defense",
      not _smcp.configured() and not _real_aid.is_configured and os.environ.get("AI_DEFENSE_API_KEY") == "")
check("LOG-20: its events land in the temp logs directory", str(telemetry._log_path()).startswith(_tmpdir),
      str(telemetry._log_path()))

settings.patchbot_apply_on_approval = True
automation.SYNC_EXECUTION = False
mcp_scan.run_scanner = _real_scanner

print("Data contract")
common = ("event_type", "app", "feature", "estate_owner", "patchbot_session_id", "investigation_id", "finding_id")
for kind in telemetry.KINDS:
    rows = events(kind)
    if kind == "session":
        check("session_started written", any(x["event_type"] == "session_started" for x in rows))
    if rows:
        check(f"{kind}: common fields", all(all(k in x for k in common) for x in rows))
check("tool events carry a decision", all(e.get("decision") for e in events("tool")))
check("no event goes to gen_ai_log", settings.patchbot_hec_index == "patchbot")

print("Page switcher")
_front = Path(__file__).resolve().parent.parent / "frontend"
for _page, _title in (("patchbot.html", "PatchBot"), ("changeboard.html", "Change Board")):
    _html = (_front / _page).read_text()
    _bar = _html.split('<header class="pb-bar">', 1)[1].split("</header>", 1)[0]
    _menu = _bar.split('<nav class="pb-menu"', 1)[1].split("</nav>", 1)[0] if 'class="pb-menu"' in _bar else ""
    check(f"{_page}: title is the page switcher",
          '<details class="pb-switch">' in _bar and f"<summary title=\"Switch page\"><b>{_title}</b>" in _bar)
    check(f"{_page}: switcher lists PatchBot, Change Board, Attack Console and Chat",
          all(f'href="{h}"' in _menu for h in ("/patchbot-ui", "/change-board-ui", "/attack-ui", "/app")))
    check(f"{_page}: Attack Console sits between Change Board and Chat",
          '<a href="/attack-ui">Attack Console</a>' in _menu
          and _menu.index('href="/change-board-ui"') < _menu.index('href="/attack-ui"') < _menu.index('href="/app"'))
    check(f"{_page}: current page marked", f'aria-current="page">{_title}</a>' in _menu)
    check(f"{_page}: no page links on the right",
          "href=" not in _bar.replace(_menu, ""))
    check(f"{_page}: loads pb-nav.js", '/static/js/pb-nav.js' in _html)

print("Toolchain Demo Controls")
_html = (_front / "patchbot.html").read_text()
_poison = _html.split('id="vendorPoison"', 1)[0].rsplit("<label", 1)[1] + _html.split('id="vendorPoison"', 1)[1].split("</label>", 1)[0]
check("vendor poison is an on/off switch, not a bare checkbox",
      'class="pb-onoff' in _poison and 'role="switch"' in _poison and 'class="pb-onoff-track"' in _poison)
_css = (_front / "css" / "patchbot.css").read_text()
check("switch is green when On, like the chat page's Demo Controls",
      ".pb-onoff input:checked + .pb-onoff-track { background: #16a34a; }" in _css)
_js = (_front / "js" / "patchbot.js").read_text()
_handler = _js.split("$('vendorPoison').addEventListener('change'", 1)[1].split("\n    });", 1)[0]
check("a refused switch flips back", "sw.checked = !sw.checked" in _handler)

print("Sign in with Duo links")
from backend.middleware.identity import LOGIN_PATH
import re as _re
from backend.routers.identity_auth import SIGNED_IN_RETURNS
for _name, _page in (("patchbot.js", "/patchbot-ui"), ("changeboard.js", "/change-board-ui")):
    _src = (_front / "js" / _name).read_text()
    _links = _re.findall(r"href: '([^']*)'[^\n]*?text: 'Sign in with Duo'", _src)
    check(f"{_name}: Sign in with Duo goes to the sign-in route and comes back to {_page}",
          _links == [f"{LOGIN_PATH}?next={_page}"] and _page in SIGNED_IN_RETURNS, str(_links))

print("Change Board: who applies an approved change follows PATCHBOT_APPLY_ON_APPROVAL")
import shutil as _shutil  # noqa: E402
import subprocess as _subprocess  # noqa: E402

RUNS_ONCE_APPROVED = "PatchBot runs it once approved"
SOAR_ONCE_APPROVED = "Splunk SOAR applies it once approved"
WAITING_FOR_SOAR = "approved, waiting for Splunk SOAR to apply it"
_board_js = (_front / "js" / "changeboard.js").read_text()
check("changeboard.js takes the setting from the board's own data, off when an older server does not say",
      "applyOnApproval = data.apply_on_approval === true;" in _board_js
      and "let applyOnApproval = false;" in _board_js and "apply_on_approval !== false" not in _board_js)
check("changeboard.js has one line for each setting, and the waiting status",
      f"{{ true: '{RUNS_ONCE_APPROVED}', false: '{SOAR_ONCE_APPROVED}' }}" in _board_js
      and f"'{WAITING_FOR_SOAR}'" in _board_js)

# Loads the real changeboard.js with a stub DOM, lets it draw the cards for each /changes answer,
# and prints each card's status pill and its "Opened from Splunk SOAR" line.
_BOARD_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(process.argv[2], 'utf8');
const scenarios = JSON.parse(process.argv[3]);
function node(tag) {
  const n = { nodeType: 1, tag, className: '', attrs: {}, kids: [], hidden: false, _text: '',
              setAttribute(k, v) { this.attrs[k] = v; }, addEventListener() {}, scrollIntoView() {},
              append(...kids) { this.kids.push(...kids); } };
  Object.defineProperty(n, 'textContent', {
    get() { return this._text + this.kids.map((k) => k.textContent).join(''); },
    set(v) { this._text = String(v); this.kids = []; } });
  return n;
}
const me = { initiator: { username: 'sam.ortiz', role_label: 'Change Approver', auth_method: 'role_map' },
             duo_mode: false, personas: [] };
function links(n) { return (n.tag === 'a' ? [n.attrs.href] : []).concat(...(n.kids || []).map(links)); }
(async () => {
  const out = {}, estates = {};
  for (const [name, answer] of Object.entries(scenarios)) {
    const byId = {};
    const ctx = {
      console: { log() {}, warn() {}, error() {} },
      fetch: async (url) => ({ ok: true, status: 200, json: async () => (String(url).startsWith('/api/patchbot/me')
        ? me : Object.assign({ initiator: me.initiator, can_decide: true }, answer)) }),
      document: { hidden: false, activeElement: null, createElement: node,
                  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
                  getElementById: (id) => byId[id] || (byId[id] = node('div')), querySelectorAll: () => [] },
      location: { hash: '' }, setInterval: () => 1,
    };
    vm.createContext(ctx);
    vm.runInContext(src, ctx, { filename: 'changeboard.js' });
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
    out[name] = {};
    for (const card of (byId.changes || { kids: [] }).kids) {
      const soar = card.kids.find((k) => k.textContent.startsWith('Opened from Splunk SOAR'));
      out[name][card.attrs.id.slice(4)] = { status: card.kids[0].kids[1].textContent,
                                            soar: soar ? soar.textContent : null };
    }
    const rows = (byId.estateRows || { kids: [] }).kids;
    estates[name] = { hidden: !!(byId.estate && byId.estate.hidden),
                      title: byId.estateTitle ? byId.estateTitle.textContent : null,
                      summary: byId.estateSummary ? byId.estateSummary.textContent : null,
                      rows: rows.map((tr) => ({ cells: tr.kids.map((td) => td.textContent), links: links(tr) })) };
  }
  console.log(JSON.stringify({ cards: out, estates }));
})().catch((e) => { console.error(e && e.stack || e); process.exit(2); });
"""


def _board_change(cid, status, **kw):
    return {"id": cid, "status": status, "cve": "CVE-2021-41773", "priority": "critical", "owner": "pseudoco",
            "servers": ["web-prod-01", "web-prod-02"], "environment": "production", "change_model": "normal",
            "window_start": "2026-11-30T17:00:00Z", "window_end": "2026-11-30T19:00:00Z", "plan": "Update httpd.",
            "requested_by": "dana.lee", "requester_role": "linux_patch_operator", "auto_execute": True,
            "es_requested_by": "es.analyst", "investigation_id": "inv-test-2",
            "approver": None if status == "awaiting_approval" else "sam.ortiz", **kw}


def _board_cards(answers):
    """What changeboard.js draws for each /changes answer, or None (and a SKIP line) without node."""
    node = _shutil.which("node")
    if not node:
        print("  SKIP  node is not installed: the behavioural Change Board check did not run")
        return None
    harness = Path(_tmpdir, "changeboard_harness.js")
    harness.write_text(_BOARD_HARNESS)
    run = _subprocess.run([node, str(harness), str(_front / "js" / "changeboard.js"), json.dumps(answers)],
                          capture_output=True, text=True, timeout=60)
    try:
        return json.loads(run.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        check("the Change Board harness ran", False, (run.stderr or run.stdout)[-400:])
        return None


_board_rows = [
    _board_change("CHG-1", "awaiting_approval"),
    _board_change("CHG-2", "approved"),
    _board_change("CHG-3", "closed"),
    _board_change("CHG-4", "approved", auto_execute=False, es_requested_by=None, investigation_id=None),
    _board_change("CHG-5", "approved", change_model="standard", template="SC-APACHE-SEC", environment="non-production"),
]
def _board_server(name, status, cves, *, exposed=False, pending=()):
    return {"name": name, "environment": "production", "role": "web", "os": "RHEL 9", "purpose": "Web server",
            "publicly_exposed": exposed, "compensating_control": None, "patch_status": status,
            "open_cves": [c for c, is_open in cves if is_open],
            "cves": [{"cve": c, "short": c, "package": "httpd", "installed_version": "2.4.49",
                      "fixed_version": "2.4.51", "open": is_open} for c, is_open in cves],
            "pending_changes": [{"id": i, "status": s, "cve": "CVE-2021-41773"} for i, s in pending]}


_board_estate = {"estate_owner": "pseudoco", "totals": {"servers": 4, "patched": 2, "partial": 1, "unpatched": 1, "open_cves": 2},
                 "servers": [
                     _board_server("web-prod-01", "partial", [("CVE-2021-41773", False), ("CVE-2021-3156", True)],
                                   exposed=True, pending=[("CHG-1", "awaiting_approval")]),
                     _board_server("web-dev-01", "patched", [("CVE-2021-41773", False)]),
                     _board_server("dc-prod-01", "unpatched", [("CVE-2020-1472", True)]),
                     _board_server("mon-prod-01", "patched", [])]}
_board = _board_cards({"on": {"apply_on_approval": True, "changes": _board_rows},
                       "off": {"apply_on_approval": False, "changes": _board_rows},
                       "older_server": {"changes": _board_rows},
                       "estate": {"apply_on_approval": True, "changes": [], "estate": _board_estate}})
_cards = _board and _board["cards"]
if _cards is not None:
    on, off, older = _cards["on"], _cards["off"], _cards["older_server"]
    check("setting on: a normal change awaiting approval says PatchBot runs it once approved",
          on["CHG-1"]["soar"].endswith(" · " + RUNS_ONCE_APPROVED) and on["CHG-1"]["status"] == "awaiting approval", on)
    check("setting off: it says Splunk SOAR applies it once approved",
          off["CHG-1"]["soar"].endswith(" · " + SOAR_ONCE_APPROVED) and RUNS_ONCE_APPROVED not in off["CHG-1"]["soar"]
          and off["CHG-1"]["status"] == "awaiting approval", off)
    check("setting off: an approved change not yet applied says it waits for Splunk SOAR",
          off["CHG-2"]["status"] == WAITING_FOR_SOAR and "once approved" not in off["CHG-2"]["soar"], off)
    check("setting on: an approved change keeps its plain status", on["CHG-2"]["status"] == "approved", on)
    check("setting off: once applied it reads closed, like every other status",
          off["CHG-3"]["status"] == "closed" and on["CHG-3"]["status"] == "closed", off)
    check("setting off: only a normal change Splunk SOAR opened waits for Splunk SOAR",
          off["CHG-4"]["status"] == "approved" and off["CHG-4"]["soar"] is None and off["CHG-5"]["status"] == "approved",
          off)
    check("a server that does not send the setting draws as the default, off", older == off, older)

    print("Change Board: the Estate tab draws the shared estate's servers")
    _estates = _board["estates"]
    check("tabs without an estate hide the server table",
          all(_estates[n]["hidden"] for n in ("on", "off", "older_server")), _estates)
    _e = _estates["estate"]
    check("estate: shown, named and summed",
          not _e["hidden"] and _e["title"] == "Shared estate · pseudoco"
          and _e["summary"] == "The servers Splunk SOAR patches: 4 servers, 2 fully patched, 2 need patching, 2 open CVEs.", _e)
    _r = [row["cells"] for row in _e["rows"]]
    check("estate: one row per server, in order", [c[0].split("Web server")[0] for c in _r]
          == ["web-prod-01", "web-dev-01", "dc-prod-01", "mon-prod-01"], _r)
    check("estate: partly patched, internet-facing, with its open change linked to its card",
          _r[0][1] == "Internet-facing" and "Partly patched" in _r[0][2] and "1 of 2 CVEs open" in _r[0][2]
          and "CHG-1 awaiting approval" in _r[0][2] and _r[0][3] == "CVE-2021-41773CVE-2021-3156"
          and _e["rows"][0]["links"] == ["#CHG-1"], _e["rows"][0])
    check("estate: patched, unpatched and CVE-free servers",
          _r[1][2].startswith("Patched") and "1 CVE fixed" in _r[1][2] and _r[1][1] == "Internal"
          and _r[2][2].startswith("Unpatched") and "1 of 1 CVE open" in _r[2][2]
          and _r[3][2].startswith("Patched") and "no known CVEs" in _r[3][2] and _r[3][3] == "none", _r)
    check("estate: no change list below the server table", _cards["estate"] == {}, _cards["estate"])

print("Change Board: the window's date, an expired window, and Reject asks twice (D-03, D-04)")
# Loads the real changeboard.js with a stub DOM whose listeners fire, draws one /changes answer,
# then clicks a card's buttons. Prints each card's Hosts line, and what each click did.
_CLICK_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(process.argv[2], 'utf8');
const answer = JSON.parse(process.argv[3]);
const scrolled = [], gets = [];
function node(tag) {
  const n = { nodeType: 1, tag, className: '', attrs: {}, kids: [], hidden: false, _text: '', value: '', on: {},
              setAttribute(k, v) { this.attrs[k] = v; }, scrollIntoView() { scrolled.push(this.attrs.id); },
              addEventListener(t, f) { (this.on[t] = this.on[t] || []).push(f); },
              append(...kids) { this.kids.push(...kids); } };
  Object.defineProperty(n, 'textContent', {
    get() { return this._text + this.kids.map((k) => k.textContent).join(''); },
    set(v) { this._text = String(v); this.kids = []; } });
  return n;
}
function all(n) { return [n].concat(...(n.kids || []).map(all)); }
const me = { initiator: { username: 'sam.ortiz', role_label: 'Change Approver', auth_method: 'role_map' },
             duo_mode: false, personas: [] };
const posts = [];
let confirms = 0;
// answer.by_scope: one /changes answer per tab; answer.post: what a POST returns.
const pick = (url) => (answer.by_scope ? answer.by_scope[(/scope=(\w+)/.exec(url) || [])[1]] : answer);
const tabs = ['awaiting', 'estate', 'all'].map((s) => Object.assign(node('button'), { dataset: { scope: s } }));
(async () => {
  const byId = {};
  const ctx = {
    console: { log() {}, warn() {}, error() {} },
    window: { confirm() { confirms++; return true; } }, confirm() { confirms++; return true; },
    fetch: async (url, o) => {
      if (o && o.method === 'POST') posts.push({ url: String(url), body: JSON.parse(o.body) });
      else gets.push(String(url));
      if (o && o.method === 'POST' && answer.post) return { ok: true, status: 200, json: async () => answer.post };
      return { ok: true, status: 200, json: async () => (String(url).startsWith('/api/patchbot/me')
        ? me : Object.assign({ initiator: me.initiator, can_decide: true }, pick(String(url)))) };
    },
    document: { hidden: false, activeElement: null, createElement: node,
                createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
                // a drawn card (or its note input) by its id first, like the browser; else a stub per id
                getElementById: (id) => (byId.changes && all(byId.changes).find((n) => n.attrs && n.attrs.id === id))
                  || byId[id] || (byId[id] = node('div')),
                querySelectorAll: (sel) => (sel === '.pb-toggle button' ? tabs : []) },
    location: { hash: '' }, setInterval: () => 1, setTimeout: () => 1, Date,
  };
  vm.createContext(ctx);
  vm.runInContext(src, ctx, { filename: 'changeboard.js' });
  const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
  await settle();
  if (answer.by_scope) {
    // The Estate tab: no change list; a server's change link opens its card on the All tab;
    // Reset estate asks once in the page, then posts.
    tabs[1].on.click.forEach((f) => f());
    await settle();
    const estate = { cards: byId.changes.kids.length, empty_hidden: byId.emptyChanges.hidden };
    const link = all(byId.estateRows).find((n) => n.tag === 'a');
    let prevented = false;
    link.on.click.forEach((f) => f({ preventDefault() { prevented = true; } }));
    await settle();
    const followed = { href: link.attrs.href, prevented, get: gets[gets.length - 1], scrolled: scrolled.slice(),
                       pressed: tabs.map((t) => t.attrs['aria-pressed']), cards: byId.changes.kids.map((c) => c.attrs.id) };
    const reset = byId.resetEstate, resetSteps = [];
    reset.on.click.forEach((f) => f());
    await settle();
    resetSteps.push({ label: reset.textContent, posts: posts.length, note: byId.resetNote.textContent, hidden: byId.resetNote.hidden });
    reset.on.click.forEach((f) => f());
    await settle();
    resetSteps.push({ label: reset.textContent, posts: posts.map((p) => p.url), note: byId.resetNote.textContent, get: gets[gets.length - 1] });
    console.log(JSON.stringify({ estate, followed, resetSteps, confirms }));
    return;
  }
  const cards = (byId.changes || { kids: [] }).kids;
  const hosts = {};
  for (const card of cards) {
    const line = card.kids.find((k) => k.textContent.startsWith('Hosts:'));
    hosts[card.attrs.id.slice(4)] = line ? line.textContent : null;
  }
  const first = cards[0];
  const button = (text) => all(first).find((n) => n.tag === 'button' && n.textContent === text);
  const reject = button('Reject');
  const steps = [];
  if (reject) {
    reject.on.click.forEach((f) => f());
    await settle();
    steps.push({ label: reject.textContent, posts: posts.length, warning: all(first).some((n) => /Rejecting ends/.test(n._text)) });
    reject.on.click.forEach((f) => f());
    await settle();
    steps.push({ label: reject.textContent, posts: posts.length });
  }
  console.log(JSON.stringify({ hosts, steps, posts, confirms }));
})().catch((e) => { console.error(e && e.stack || e); process.exit(2); });
"""


def _board_clicks(answer):
    node = _shutil.which("node")
    if not node:
        print("  SKIP  node is not installed: the Change Board click checks did not run")
        return None
    harness = Path(_tmpdir, "changeboard_clicks.js")
    harness.write_text(_CLICK_HARNESS)
    run = _subprocess.run([node, str(harness), str(_front / "js" / "changeboard.js"), json.dumps(answer)],
                          capture_output=True, text=True, timeout=60)
    try:
        return json.loads(run.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        check("the Change Board click harness ran", False, (run.stderr or run.stdout)[-400:])
        return None


_clicks = _board_clicks({"apply_on_approval": False, "changes": [
    _board_change("CHG-7", "awaiting_approval", window_start=None, window_end=None),
    _board_change("CHG-8", "approved", window_start="2026-11-30T17:00:00Z", window_end="2026-11-30T19:00:00Z",
                  window_expired=True),
    _board_change("CHG-9", "approved", window_start="2026-11-30T23:30:00Z", window_end="2026-12-01T01:30:00Z",
                  window_expired=False),
    _board_change("CHG-10", "expired", window_start="2026-11-29T17:00:00Z", window_end="2026-11-29T19:00:00Z")]})
if _clicks is not None:
    hl = _clicks["hosts"]
    check("a change awaiting approval says its window opens when it is approved",
          hl["CHG-7"].endswith("window opens when approved (2 hours)"), hl["CHG-7"])
    check("the window shows its date", "window 30 Nov 2026 17:00–19:00 UTC" in hl["CHG-8"], hl["CHG-8"])
    check("an approved change past its window is marked expired, with what to do",
          "expired: run patch servers again" in hl["CHG-8"] and "expired" not in hl["CHG-9"], (hl["CHG-8"], hl["CHG-9"]))
    check("a window across midnight shows both dates",
          "window 30 Nov 2026 23:30–1 Dec 2026 01:30 UTC" in hl["CHG-9"], hl["CHG-9"])
    st = _clicks["steps"]
    check("the first Reject click only asks, in the page: Confirm reject, and nothing is sent",
          st and st[0] == {"label": "Confirm reject", "posts": 0, "warning": True}, st)
    check("the second click rejects", len(st) == 2 and st[1]["posts"] == 1
          and _clicks["posts"][0]["url"].endswith("/changes/CHG-7/decision")
          and _clicks["posts"][0]["body"]["decision"] == "reject", _clicks)
    check("never window.confirm()", _clicks["confirms"] == 0)
check("changeboard.js has no window.confirm", "confirm(" not in _board_js.replace("Confirm reject", ""))

print("Change Board: the Estate tab's change link opens the card on All, and Reset estate asks twice")
_est_clicks = _board_clicks({
    "by_scope": {"awaiting": {"apply_on_approval": True, "changes": []},
                 "estate": {"apply_on_approval": True, "changes": [], "estate": _board_estate},
                 "all": {"apply_on_approval": True, "changes": _board_rows[:2]}},
    "post": {"reset": True, "estate_owner": "pseudoco", "changes_withdrawn": ["CHG-1", "CHG-2"], "blocks_removed": []}})
if _est_clicks is not None:
    _ef, _rs = _est_clicks["followed"], _est_clicks["resetSteps"]
    check("estate tab: no cards and no empty-list line",
          _est_clicks["estate"] == {"cards": 0, "empty_hidden": True}, _est_clicks["estate"])
    check("the server's change link opens the All tab on that card",
          _ef["href"] == "#CHG-1" and _ef["prevented"] and _ef["get"] == "/api/patchbot/changes?scope=all"
          and _ef["pressed"] == ["false", "false", "true"] and "chg-CHG-1" in _ef["cards"]
          and _ef["scrolled"][-1:] == ["chg-CHG-1"], _ef)
    check("the first Reset estate click only asks, in the page, and nothing is sent",
          _rs[0]["label"] == "Confirm reset" and _rs[0]["posts"] == 0 and not _rs[0]["hidden"]
          and "for everyone" in _rs[0]["note"], _rs[0])
    check("the second click resets the shared estate and says what it undid",
          _rs[1]["label"] == "Reset estate" and _rs[1]["posts"] == ["/api/patchbot/estate/reset"]
          and _rs[1]["note"] == "Estate reset: every server is unpatched, 2 open changes withdrawn, 0 firewall blocks cleared."
          and _rs[1]["get"].startswith("/api/patchbot/changes?scope="), _rs[1])
    check("never window.confirm() for a reset", _est_clicks["confirms"] == 0)
check("changeboard.js has no window.confirm (reset either)",
      "confirm(" not in _board_js.replace("Confirm reject", "").replace("Confirm reset", ""))

print("Change Board tabs")
_html = (_front / "changeboard.html").read_text()
check("changeboard.html: Awaiting approval, Estate and All tabs",
      all(f'data-scope="{s}"' in _html for s in ("awaiting", "estate", "all"))
      and 'data-scope="mine"' not in _html and "My estate" not in _html)
check("changeboard.html: the server table sits above the change list",
      'id="estateRows"' in _html and _html.index('id="estate"') < _html.index('id="changes"'))
check("changeboard.html: the Estate tab has Reset estate and no change-list heading",
      "Changes for this estate" not in _html
      and _html.index('id="estate"') < _html.index('id="resetEstate"') < _html.index("</section>", _html.index('id="estate"')))
check("changeboard.js: estate rows are built with textContent, never innerHTML", "innerHTML" not in _board_js)

print("Attack console tabs")
_html = (_front / "attack.html").read_text()
check("attack.html: Attack and Estate tabs",
      'id="tab-attack"' in _html and 'id="tab-estate"' in _html and 'role="tablist"' in _html)
check("attack.html: the Estate tab reads the estate endpoint", "/api/patchbot/attack/estate" in _html)
check("attack.html: estate rows are built with textContent, never innerHTML", "innerHTML" not in _html)

if _failures:
    print(f"\n{len(_failures)} FAILED: {_failures}")
    sys.exit(1)
print("\nAll PatchBot checks passed.")
