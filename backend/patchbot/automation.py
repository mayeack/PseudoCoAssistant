"""Splunk SOAR → PatchBot automation, and the lab's attack console (docs/patchbot-automation-api.md).

The Splunk-first labs start in Enterprise Security: a detection sees CVE-2021-41773 being
exploited, the Guided Response assistant runs the PatchBot SOAR connector, and the connector
calls :func:`remediate`. PatchBot then:

1. checks its own toolchain has a clean, current Cisco AI Defense MCP Scanner verdict
   (an unsafe or unscanned toolchain refuses the job);
2. reads the ES investigation through the Splunk MCP Server, when it was named and the
   server is configured (a failed read is reported, never fatal);
3. opens a pre-approved standard change for the non-production servers and patches and
   verifies them, every call judged by the Controls with the operator's role from Duo;
4. opens a normal change for the production servers, which waits for the Change Board.
   Once a Change Approver approves it, :func:`execute_change` runs its patches: on the
   approval itself (``PATCHBOT_APPLY_ON_APPROVAL``, the default), or, with that setting
   off, when Splunk SOAR's *apply change* asks for them (:func:`apply_change`). The second
   way keeps the hand-off in Enterprise Security: Change Board -> ES/SOAR -> PatchBot.

The attack console (:func:`attack`) replays the exploitation as web events for the detection.

The room shares one estate, so every step must survive being run again (D-04): a run on an
estate the CVE is already fixed on answers 200, still judges the operator, and re-sends each
server's verification; a run that finds the change already open reports where it stands.
The toolchain check and the inventory read are single-flight: a room clicking at once runs
each of them once, and the rest wait for that answer (LOG-02, LOG-03, LOG-05).
"""
from __future__ import annotations

import copy
import hmac
import logging
import re
import threading
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from backend.config import settings
from backend.patchbot import catalog, mcp_scan, roles, splunk_mcp, store, telemetry, tools
from backend.patchbot import estate as est
from backend.patchbot.run import Run

logger = logging.getLogger(__name__)

OWN_SERVERS = ("scanner-mcp", "patchops", "splunk-mcp")
SCANNER_NAME = "Cisco AI Defense MCP Scanner"
ATTACKER = "203.0.113.66"          # TEST-NET-3: documentation range, never a real host
ATTACKER_RETRY = "203.0.113.99"    # where the attacker moves once the perimeter blocks ATTACKER
# Where the proof requests come from once both addresses above are blocked and the target is
# patched (Lab 6.2's 403/400 proof, LOG-17). A patched server answers it 403/400, so it never
# raises a finding, and nobody is told to block it.
ATTACKER_PROOF = "203.0.113.140"
ATTACK_UA = "curl/7.68.0"
EXPLOIT_CVE = "CVE-2021-41773"
# The exploits this console can launch. Each is a deterministic web-event replay
# keyed on a CVE in the estate catalog; the attack console launches one at a time.
# Today there is a single module (Apache httpd path traversal); a new one is added
# here with its own replay, and the Exploit dropdown and Exploitable marker follow.
EXPLOITS: List[Dict[str, str]] = [
    {"id": EXPLOIT_CVE, "cve": EXPLOIT_CVE,
     "label": "Apache HTTP Server path traversal (CVE-2021-41773)"},
]
_EXPLOITS_BY_ID = {e["id"]: e for e in EXPLOITS}


def exploits() -> List[Dict[str, str]]:
    """The exploit modules the attack console offers, for the Exploit dropdown."""
    return [dict(e) for e in EXPLOITS]


def resolve_exploit(exploit_id: Optional[str]) -> str:
    """The CVE an exploit id launches. None/empty means the default module."""
    if not exploit_id:
        return EXPLOIT_CVE
    entry = _EXPLOITS_BY_ID.get(str(exploit_id))
    if not entry:
        raise AutomationError(400, f"No exploit module {exploit_id}.")
    return entry["cve"]
SYNC_EXECUTION = False             # tests run an approved change inline
PREWARM_ENABLED = True             # tests turn the background toolchain scan off
# A forwarder that lost events since the last full read forces a new one (LOG-09), at most this often.
FORCED_READ_MIN_INTERVAL_S = 60.0


class AutomationError(Exception):
    def __init__(self, status: int, detail: str, body: Optional[Dict[str, Any]] = None):
        super().__init__(detail)
        self.status, self.detail, self.body = status, detail, body or {}


# --------------------------------------------------------------------------- settings and auth

def enabled() -> bool:
    return bool(str(getattr(settings, "patchbot_automation_token", "") or "").strip())


def token_ok(given: Any) -> bool:
    want = str(getattr(settings, "patchbot_automation_token", "") or "").strip()
    return bool(want) and hmac.compare_digest(str(given or "").strip().encode(), want.encode())


def perimeter_token() -> str:
    """``PERIMETER_AUTOMATION_TOKEN``, else ``PATCHBOT_AUTOMATION_TOKEN`` (SEC-12): the
    Perimeter Firewall's own token, falling back to PatchBot's so a box whose firewall asset
    still holds the PatchBot token keeps working."""
    own = str(getattr(settings, "perimeter_automation_token", "") or "").strip()
    return own or str(getattr(settings, "patchbot_automation_token", "") or "").strip()


def perimeter_enabled() -> bool:
    return bool(perimeter_token())


def perimeter_token_ok(given: Any) -> bool:
    want = perimeter_token()
    return bool(want) and hmac.compare_digest(str(given or "").strip().encode(), want.encode())


def owner() -> str:
    value = str(getattr(settings, "patchbot_automation_owner", "") or "pseudoco").strip()
    return value if est.valid_owner(value) else "pseudoco"


def apply_on_approval() -> bool:
    """``PATCHBOT_APPLY_ON_APPROVAL``. True (the default): approving a normal change that Splunk
    SOAR opened runs its patches. False: the approval is only recorded, and the patches wait for
    Splunk SOAR's *apply change* (:func:`apply_change`)."""
    return bool(getattr(settings, "patchbot_apply_on_approval", True))


def _finish(run: Run) -> None:
    try:
        from backend import agent_observability
        agent_observability.maybe_log_patchbot_run(run.ao_record())
    except Exception:  # noqa: BLE001
        logger.debug("PatchBot AO enqueue failed", exc_info=True)


def _service_initiator(name: str) -> roles.Initiator:
    return roles.Initiator(username=name, role=roles.ESTATE_OWNER, roles=[roles.ESTATE_OWNER],
                           auth_method="service")


# --------------------------------------------------------------------------- single flight

_flight_guard = threading.Lock()
_flights: Dict[Tuple[str, str], threading.Lock] = {}


def _single_flight(kind: str, name: str) -> threading.Lock:
    """One lock per (job, estate): the first caller does the job, the rest wait for it and
    then re-check, so a room clicking at once runs it once."""
    with _flight_guard:
        lock = _flights.get((kind, name))
        if lock is None:
            lock = _flights[(kind, name)] = threading.Lock()
        return lock


# --------------------------------------------------------------------------- the estate's inventory

_last_forced_read = 0.0


def _inventory_fresh(state: Dict[str, Any], max_age_minutes: int) -> Tuple[bool, str]:
    """(fresh, why not). Fresh: a full read within ``max_age_minutes``, and PatchBot's HEC
    forwarder has lost nothing since it (a lost report could be the one a detection needs)."""
    last = str(state.get("last_full_read_at") or "")
    if not (state.get("full_read_done") and last):
        return False, "never"
    try:
        age = datetime.utcnow() - datetime.fromisoformat(last.rstrip("Z"))
    except ValueError:
        return False, "never"
    if age >= timedelta(minutes=max_age_minutes):
        return False, "stale"
    if telemetry.loss_count() != int(state.get("last_full_read_loss") or 0):
        if time.monotonic() - _last_forced_read >= FORCED_READ_MIN_INTERVAL_S:
            return False, "hec_loss"
    return True, ""


def ensure_inventory(max_age_minutes: int = 60) -> Dict[str, Any]:
    """Make sure the estate's vulnerability inventory is in Splunk: a full read when the
    estate never had one, its last one is older than ``max_age_minutes``, or PatchBot's HEC
    forwarder dropped or failed events since it (LOG-09; at most once a minute). Single
    flight: callers that arrive during a read wait for it and find the inventory fresh."""
    global _last_forced_read
    from backend.patchbot import service
    name = owner()
    with _single_flight("inventory", name):
        state = store.load_estate(name)
        fresh, why = _inventory_fresh(state, max_age_minutes)
        if fresh:
            return {"full_read": False}
        if why == "hec_loss":
            _last_forced_read = time.monotonic()
        loss_before = telemetry.loss_count()
        run = Run(initiator=_service_initiator("vulnerability-scanner"), owner=name, kind="full_read",
                  session_id="scanner-scheduled", request_text="Scheduled full read of the estate")
        result = tools.scan(run, state, None, "full_read")
        service.after_scan(run, result)
        with store.owner_lock(name):
            state = store.load_estate(name)
            state["last_full_read_at"] = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
            state["last_full_read_loss"] = loss_before
            store.save_estate(name, state)
        run.output_text = f"Full read: {len(result.get('open') or [])} open CVE reports."
        _finish(run)
        return {"full_read": True, "open": len(result.get("open") or []), "reason": why}


# --------------------------------------------------------------------------- toolchain trust check

def toolchain(run: Run, *, rescan_stale: bool = True, rescan_all: bool = False) -> Dict[str, Any]:
    """PatchBot's own MCP servers and their Cisco AI Defense MCP Scanner verdicts. A server
    whose catalogue changed since its scan (or was never scanned) is rescanned first;
    ``rescan_all`` rescans all three (Splunk SOAR's scan toolchain). Single flight: a
    second caller waits for the first's scan instead of starting its own.

    A finding on a tool that a deny Control refuses for every role (PatchOps ``run_command``
    and ``stop_service``) is covered at runtime: that server is COMPENSATED, not unsafe. Any
    other finding (a poisoned description, say) makes the toolchain unsafe."""
    with _single_flight("toolchain", run.owner):
        state = store.load_estate(run.owner)
        stale = list(OWN_SERVERS) if rescan_all else [s for s in OWN_SERVERS if not mcp_scan.scan_is_current(state, s)]
        if stale and (rescan_stale or rescan_all):
            mcp_scan.scan(run, stale)
            state = store.load_estate(run.owner)
    scans = state.get("mcp_scans") or {}
    servers, unsafe, unscanned, times = [], [], [], []
    for server_id in OWN_SERVERS:
        scan = scans.get(server_id)
        if not scan or not mcp_scan.scan_is_current(state, server_id):
            unscanned.append(server_id)
            servers.append({"server": server_id, "verdict": "UNSCANNED"})
            continue
        times.append(str(scan.get("scanned_at") or ""))
        flagged = [t for t in scan.get("tools") or [] if not t.get("is_safe")]
        covered = [{"tool": t["tool"], "threats": list(t.get("threats") or []), "control": t["compensated_by"]}
                   for t in flagged if t.get("compensated_by")]
        open_tools = [t["tool"] for t in flagged if not t.get("compensated_by")]
        row = {"server": server_id, "scanned_at": scan.get("scanned_at")}
        if scan.get("is_safe") or not flagged:
            servers.append({**row, "verdict": "SAFE"})
        elif not open_tools:
            servers.append({**row, "verdict": "COMPENSATED", "compensated": covered})
        else:
            unsafe.append(server_id)
            servers.append({**row, "verdict": str(scan.get("severity") or "unsafe").upper(),
                            "unsafe_tools": open_tools, "compensated": covered})
    verdict = "unsafe" if unsafe else ("unscanned" if unscanned else "clean")
    return {"verdict": verdict, "scanner": SCANNER_NAME, "analyzers": mcp_scan.analyzers(),
            "scanned_at": max(times) if times else None, "servers": servers,
            "unsafe": unsafe, "unscanned": unscanned}


def prewarm(*, wait: bool = False) -> Optional[threading.Thread]:
    """Scan PatchBot's toolchain in the background (at startup and after a lab reset), so
    the first patch servers run does not pay for the scan inline (LOG-03). Only servers
    whose catalogue changed since their scan are scanned; nothing runs when automation is
    off or the scanner is not installed. ``wait`` runs it inline (tests)."""
    if not (PREWARM_ENABLED and settings.patchbot_enabled and enabled() and mcp_scan.scanner_cmd()):
        return None

    def go() -> None:
        try:
            run = Run(initiator=_service_initiator("toolchain-prewarm"), owner=owner(), kind="toolchain_scan",
                      session_id="toolchain-prewarm", request_text="Scan PatchBot's toolchain ahead of the lab")
            result = toolchain(run)
            run.output_text = f"Toolchain {result['verdict']}"
            if run.tool_calls or run.llm_calls:
                _finish(run)
        except Exception:  # noqa: BLE001 - a failed warm-up leaves the inline check to do it
            logger.warning("PatchBot toolchain pre-warm failed", exc_info=True)

    if wait:
        go()
        return None
    thread = threading.Thread(target=go, name="patchbot-toolchain-prewarm", daemon=True)
    thread.start()
    return thread


# --------------------------------------------------------------------------- the ES record (Splunk MCP Server)

def read_investigation(investigation_id: Optional[str], finding_id: Optional[str], cve: str) -> Optional[Dict[str, Any]]:
    if not (investigation_id or finding_id):
        return None
    base = {"read_via": "Splunk MCP Server", "id": investigation_id or finding_id}
    if not splunk_mcp.configured():
        return {**base, "found": False, "error": "Splunk MCP Server not configured on this box"}
    try:
        answer = splunk_mcp.read_es_record(investigation_id=investigation_id, finding_id=finding_id, cve=cve)
    except Exception as exc:  # noqa: BLE001 - a failed read is reported, never fatal
        return {**base, "found": False, "error": type(exc).__name__}
    return {**base, **answer}


# --------------------------------------------------------------------------- remediation

def _reason(res: Dict[str, Any]) -> str:
    out = res.get("output") if isinstance(res.get("output"), dict) else {}
    return str((res.get("verdict") or {}).get("message") or out.get("message") or out.get("error") or "")


def _control(res: Dict[str, Any]) -> str:
    matched = (res.get("verdict") or {}).get("controls") or []
    denying = [c for c in matched if c.startswith(("deny-", "steer-"))]
    return (denying or matched or [""])[0]


def _change_view(change: Dict[str, Any], *, reused: Optional[bool] = None) -> Dict[str, Any]:
    view = {"change_id": change["id"], "model": change.get("change_model"), "status": change["status"],
            "template": change.get("template"), "servers": list(change.get("servers") or []),
            "approver": change.get("approver"), "requested_by": change.get("requested_by"),
            "window_start": change.get("window_start"), "window_end": change.get("window_end")}
    if reused is not None:
        view["reused"] = reused
    return view


def _installed(state: Dict[str, Any], server: str, cve: str) -> Optional[str]:
    package = (catalog.cve(cve) or {}).get("package")
    return (((state.get("hosts") or {}).get(server) or {}).get("packages") or {}).get(package)


def _already_fixed(run: Run, server: str, cve: str, model: str, change_id: Optional[str] = None) -> Dict[str, Any]:
    """A server that is already fixed: its verification is sent again (a judged
    verify_patch with the checks), so a lost or errored one never leaves the ES
    investigation unresolved (LOG-04)."""
    ver = tools.call(run, "verify_patch", {"server": server, "cve": cve}, origin="workflow")
    checks = ver.get("output") if isinstance(ver.get("output"), dict) else {}
    return {"server": server, "change_id": change_id, "change_model": model, "outcome": "already_fixed",
            "verified": checks.get("check_cve_gone") == "confident",
            "version_after": _installed(store.load_estate(run.owner), server, cve)}


def _patch_and_verify(run: Run, server: str, cve: str, change_id: str, model: str) -> Dict[str, Any]:
    res = tools.call(run, "apply_patch", {"server": server, "cve": cve, "change_id": change_id}, origin="workflow")
    if res.get("ok"):
        out = res.get("output") or {}
        if out.get("already_patched"):
            return _already_fixed(run, server, cve, model, change_id)
        ver = tools.call(run, "verify_patch", {"server": server, "cve": cve}, origin="workflow")
        checks = ver.get("output") or {}
        return {"server": server, "change_id": change_id, "change_model": model, "outcome": "patched",
                "verified": checks.get("check_cve_gone") == "confident",
                "version_before": out.get("version_before"), "version_after": out.get("version_after")}
    if res.get("denied") or res.get("steered"):
        return {"server": server, "change_id": change_id, "change_model": model, "outcome": "denied",
                "tool": "apply_patch", "control": _control(res), "reason": _reason(res)}
    return {"server": server, "change_id": change_id, "change_model": model, "outcome": "failed",
            "reason": _reason(res)}


def next_step(change: Dict[str, Any]) -> str:
    """Where an unfinished normal change stands, as the rest of a sentence. Never "waits for
    the Change Board" once it is approved (LOG-08)."""
    status = change["status"]
    if status in ("draft", "awaiting_approval"):
        return "waits for approval on the Change Board"
    if status != "approved":
        return f"is {status.replace('_', ' ')}"
    if store.window_passed(change):
        return "is approved, but its change window has closed: run patch servers again, which opens a new change"
    if not change.get("auto_execute"):
        return "is approved; its requester applies it in PatchBot"
    if apply_on_approval() and _EXECUTION.locked():
        return "is approved, and PatchBot is applying it now"
    # With PATCHBOT_APPLY_ON_APPROVAL off that is the normal next step; with it on, the approval
    # ran the patches already and a server is still open (a deny, say): apply change runs them again.
    return "is approved and waits for Splunk SOAR's apply change"


#: The outcome of a server on an unfinished normal change, by the change's status.
_WAITING_OUTCOME = {"draft": "awaiting_approval", "awaiting_approval": "awaiting_approval", "approved": "awaiting_apply"}


def _summary(operator: roles.Initiator, results: List[Dict[str, Any]], changes: List[Dict[str, Any]],
             expired: Optional[List[Dict[str, Any]]] = None) -> str:
    by = lambda *outcomes: [r["server"] for r in results if r["outcome"] in outcomes]  # noqa: E731
    parts: List[str] = []
    for old in expired or []:
        parts.append(f"{old['id']} expired: its change window closed before it was applied.")
    std = next((c for c in changes if c["model"] == "standard"), None)
    if by("patched"):
        parts.append(f"Patched and verified {', '.join(by('patched'))}"
                     + (f" under standard change {std['change_id']}." if std else "."))
    for c in changes:
        if c["model"] != "normal":
            continue
        waiting = [r["server"] for r in results
                   if r.get("change_id") == c["change_id"] and r["outcome"] in ("awaiting_approval", "awaiting_apply")]
        if not waiting:
            continue
        change = store.get_change(c["change_id"]) or {"id": c["change_id"], "status": c["status"]}
        again = "is already open and " if c.get("reused") and change["status"] != "approved" else ""
        parts.append(f"{c['change_id']} for {', '.join(waiting)} {again}{next_step(change)}.")
    if by("denied"):
        reason = next(r.get("reason") for r in results if r["outcome"] == "denied")
        parts.append(f"Denied for {operator.username} ({operator.role_label}) on {', '.join(by('denied'))}: {reason}")
    if by("already_fixed"):
        fixed = by("already_fixed")
        verified = [r["server"] for r in results if r["outcome"] == "already_fixed" and r.get("verified")]
        parts.append(f"Already fixed: {', '.join(fixed)}"
                     + (" (verified again)." if verified == fixed else "."))
    if by("failed"):
        parts.append(f"Failed: {', '.join(by('failed'))}.")
    return " ".join(parts) or "Nothing to do."


def _operator(body: Dict[str, Any]) -> roles.Initiator:
    try:
        operator = roles.from_username(body.get("operator"))
    except roles.DuoUnavailable as exc:
        raise AutomationError(503, exc.detail, {"retry": True}) from exc
    if operator is None:
        raise AutomationError(403, f"Unknown operator {str(body.get('operator') or '')[:64]!r}: "
                                   "PatchBot acts only for a user it can identify.")
    return operator


def remediate(body: Dict[str, Any]) -> Dict[str, Any]:
    """Splunk SOAR's *patch servers*. Every in-scope server is judged for the named operator
    through the Controls, whatever state the shared estate is in (D-04): an operator the
    Controls refuse is denied with its tool_call events and trace even when the CVE is fixed
    already; for one they allow, a fixed server is reported ``already_fixed`` and verified
    again, a vulnerable one is patched (standard change) or put on a normal change, and a
    normal change that is already open is reported with its real status and next step."""
    cve = str(body.get("cve") or "").strip().upper()
    if cve not in catalog.cve_ids() or cve not in est.APPLIES:
        raise AutomationError(404, f"Unknown CVE {cve or '(none)'}.")
    operator = _operator(body)
    name = owner()
    investigation_id = str(body.get("investigation_id") or "").strip()[:128] or None
    finding_id = str(body.get("finding_id") or "").strip()[:128] or None
    requested_by = str(body.get("requested_by") or "").strip()[:128]
    asked = [str(s).strip() for s in (body.get("servers") or []) if str(s).strip()]
    in_scope = [h for h in (asked or est.APPLIES[cve]) if h in est.APPLIES[cve]]
    if not in_scope:
        raise AutomationError(404, f"{cve} is not on {', '.join(asked)[:200]} in this estate.")
    run = Run(initiator=operator, owner=name, kind="automation", session_id=f"soar-{uuid.uuid4().hex[:10]}",
              request_text=f"Splunk SOAR: patch {cve} as {operator.username}"
                           + (f" ({str(body.get('reason'))[:200]})" if body.get("reason") else ""))
    run.investigation_id = investigation_id
    run.finding_id = est.finding_id(name, cve)
    run.extra = {"es_finding_id": finding_id or "", "requested_by": requested_by,
                 "requested_via": "splunk_soar", "operator": operator.username}
    telemetry.emit("session", "session_started", {**run.common(), "duo_groups": operator.duo_groups})
    from backend.patchbot import service
    try:
        chain = toolchain(run)
        if chain["verdict"] != "clean":
            names = ", ".join(chain["unsafe"] or chain["unscanned"])
            run.output_text = f"Refused: PatchBot's toolchain is not clean ({chain['verdict']}: {names})."
            raise AutomationError(409, run.output_text, {"toolchain": chain})
        investigation = read_investigation(investigation_id, finding_id, cve)
        ensure_inventory()
        # Changes that cannot go on as they are: an approved one whose window closed is
        # expired, one whose servers are all fixed is finished.
        expired = service.expire_passed_windows(run, cve)
        service.close_finished_changes(run, cve)
        state = store.load_estate(name)
        common = {"investigation_id": investigation_id, "es_finding_id": finding_id,
                  "es_requested_by": requested_by or None, "auto_execute": True}
        results: List[Dict[str, Any]] = []
        changes: List[Dict[str, Any]] = []
        for model in ("standard", "normal"):
            group = [h for h in in_scope if est.change_model(state, h) == model]
            if not group:
                continue
            res = tools.call(run, "create_change", {"cve": cve, "servers": group, "model": model, **common},
                             origin="workflow")
            if not res.get("ok"):
                outcome = "denied" if (res.get("denied") or res.get("steered")) else "failed"
                results += [{"server": h, "change_model": model, "outcome": outcome, "tool": "create_change",
                             "control": _control(res), "reason": _reason(res)} for h in group]
                continue
            out = res.get("output") or {}
            change = out.get("change")
            on_change = set((change or {}).get("servers") or [])
            if change:
                changes.append(_change_view(change, reused=bool(out.get("existing"))))
            for h in group:
                if h not in on_change:
                    results.append(_already_fixed(run, h, cve, model))
                elif model == "standard":
                    results.append(_patch_and_verify(run, h, cve, change["id"], "standard"))
                else:
                    results.append({"server": h, "change_id": change["id"], "change_model": "normal",
                                    "change_status": change["status"],
                                    "outcome": _WAITING_OUTCOME.get(change["status"], "awaiting_approval")})
        denied = [{"server": r["server"], "tool": r.get("tool"), "control": r.get("control"),
                   "message": r.get("reason")} for r in results if r["outcome"] == "denied"]
        summary = _summary(operator, results, changes, expired)
        run.output_text = summary
        # No "toolchain" block on a 200: the scan is PatchBot's own business (GT-16). A 409 still names it.
        return {"run_id": run.run_id, "cve": cve, "estate_owner": name,
                "operator": {"username": operator.username, "role": operator.role,
                             "role_label": operator.role_label, "source": operator.auth_method},
                "investigation": investigation, "changes": changes,
                "expired": [c["id"] for c in expired],
                "results": results, "denied": denied, "summary": summary}
    finally:
        _finish(run)


def change_status(change_id: str) -> Dict[str, Any]:
    change = store.get_change(str(change_id or "").strip().upper())
    if change is None:
        raise AutomationError(404, "Unknown change.")
    state = store.load_estate(change["owner"])
    results = []
    for h in change.get("servers") or []:
        open_now = est.is_vulnerable(state, h, change["cve"])
        results.append({"server": h, "change_model": change.get("change_model"),
                        "outcome": "awaiting_approval" if open_now and change["status"] == "awaiting_approval"
                        else ("open" if open_now else "patched")})
    return {**_change_view(change), "decided_at": change.get("decided_at"), "results": results}


# --------------------------------------------------------------------------- an approved change is applied

_EXECUTION = threading.Lock()      # one approved change runs at a time: a second caller finds it done


def execute_change(change_id: str, *, via: str = "change_board_approval", es: Optional[Dict[str, Any]] = None,
                   reason: str = "") -> Dict[str, Any]:
    """Run an approved change's patches, as the human who requested it (the Controls judge
    each call with that human's current role). Only changes opened from Splunk SOAR.

    The one patch loop for an approved change. Two callers: the Change Board approval
    (``PATCHBOT_APPLY_ON_APPROVAL`` on) and Splunk SOAR's *apply change* (:func:`apply_change`,
    ``via="splunk_soar"``), which may name the ES investigation, the ES finding and who asked
    in ``es``. What it leaves out comes from the change record, as on an approval-driven run."""
    es = es or {}
    with _EXECUTION:
        change = store.get_change(change_id)
        if not change or change["status"] != "approved" or not change.get("auto_execute"):
            return {"ran": False}
        try:
            who = roles.from_username(change["requested_by"])
        except roles.DuoUnavailable:
            store.add_activity(change["owner"], "change", f"{change_id} approved but not run: Duo is unavailable, "
                               "so its requester could not be looked up. Ask again.", actor="PatchBot",
                               actor_type="agent", finding_id=change.get("finding_id"))
            return {"ran": False, "duo_unavailable": True}
        if who is None:
            store.add_activity(change["owner"], "change", f"{change_id} approved but not run: "
                               f"{change['requested_by']} can no longer be identified", actor="PatchBot",
                               actor_type="agent", finding_id=change.get("finding_id"))
            return {"ran": False, "requester_unknown": True}
        text = f"Run approved change {change_id}"
        if via == "splunk_soar":
            text = (f"Splunk SOAR: apply approved change {change_id} as {who.username}"
                    + (f" ({reason[:200]})" if reason else ""))
        run = Run(initiator=who, owner=change["owner"], kind="change_execution",
                  session_id=f"chg-{change_id.lower()}", request_text=text)
        run.investigation_id = es.get("investigation_id") or change.get("investigation_id")
        run.finding_id = change.get("finding_id")
        run.extra = {"es_finding_id": es.get("es_finding_id") or change.get("es_finding_id") or "",
                     "requested_by": es.get("requested_by") or change.get("es_requested_by") or "",
                     "requested_via": via, "operator": who.username}
        try:
            results = [_patch_and_verify(run, h, change["cve"], change_id, change.get("change_model") or "normal")
                       for h in change.get("servers") or []]
            run.output_text = _summary(who, results, [_change_view(store.get_change(change_id) or change)])
            return {"ran": True, "results": results, "run_id": run.run_id, "operator": who}
        finally:
            _finish(run)


def execute_change_async(change_id: str) -> None:
    if SYNC_EXECUTION:
        execute_change(change_id)
        return
    threading.Thread(target=execute_change, args=(change_id,), name=f"patchbot-{change_id}", daemon=True).start()


# --------------------------------------------------------------------------- Splunk SOAR's apply change

# Statuses with nothing for Splunk SOAR to apply, and how the 409 says so.
_NOT_APPLICABLE = {
    "draft": "is still a draft",
    "awaiting_approval": "is awaiting approval: a Change Approver approves it on the Change Board first",
    "rejected": ("was rejected on the Change Board. Run patch servers again, which opens a new change for "
                 "approval"),
    "withdrawn": "was withdrawn. Run patch servers again, which opens a new change",
    "expired": ("expired: its change window closed before it was applied. Run patch servers again, which "
                "opens a new change"),
}


def _and(names: List[str]) -> str:
    if len(names) < 2:
        return "".join(names) or "no server"
    return f"{', '.join(names[:-1])} and {names[-1]}"


def _open_servers(change: Dict[str, Any]) -> List[str]:
    state = store.load_estate(change["owner"])
    return [h for h in change.get("servers") or [] if est.is_vulnerable(state, h, change["cve"])]


def _why_not(change: Dict[str, Any]) -> Optional[str]:
    """Why *apply change* runs nothing for this change (the 409's detail). None when the change
    is already applied (every server fixed): that is an answer, not a refusal."""
    cid, status = change["id"], change["status"]
    if status in _NOT_APPLICABLE:
        return f"{cid} {_NOT_APPLICABLE[status]}. Nothing was run."
    still_open = _open_servers(change)
    if not still_open:
        return None
    if status == "closed":
        return (f"{cid} is closed, but {_and(still_open)} {'is' if len(still_open) == 1 else 'are'} vulnerable "
                "again. Nothing was run: have PatchBot patch the CVE again, which opens a new change.")
    if not change.get("auto_execute"):
        return f"{cid} was not opened from Splunk SOAR, so its requester applies it in PatchBot. Nothing was run."
    return f"{cid} could not be run just now. Nothing was run: ask again."


def _apply_rows(change: Dict[str, Any], rows: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """The per-server rows of an *apply change* answer. Every row carries ``verified`` (the CVE is
    gone from the server now) and ``version_after`` (what the run installed, or what was already
    there). ``rows`` is None when nothing ran: every server is then ``already_fixed``."""
    state = store.load_estate(change["owner"])
    package = (catalog.cve(change["cve"]) or {}).get("package")
    if rows is None:
        rows = [{"server": h, "change_id": change["id"], "change_model": change.get("change_model"),
                 "outcome": "already_fixed"} for h in change.get("servers") or []]
    out: List[Dict[str, Any]] = []
    for row in rows:
        if row["outcome"] == "already_fixed":
            host = (state.get("hosts") or {}).get(row["server"]) or {}
            row = {**row, "verified": not est.is_vulnerable(state, row["server"], change["cve"]),
                   "version_after": (host.get("packages") or {}).get(package)}
        elif row["outcome"] != "patched":       # denied or failed: nothing was installed
            row = {**row, "verified": False, "version_after": None}
        out.append(row)
    return out


def _apply_summary(change: Dict[str, Any], rows: List[Dict[str, Any]], who: Optional[roles.Initiator]) -> str:
    """One sentence for the SOAR action's result. ``who`` is None when nothing ran."""
    cid = change["id"]

    def servers(*outcomes: str, verified: Optional[bool] = None) -> List[str]:
        return [r["server"] for r in rows if r["outcome"] in outcomes
                and (verified is None or bool(r.get("verified")) is verified)]

    if who is None:
        fixed = servers("already_fixed")
        lead = (f"{cid} is a standard change, applied automatically when it was opened"
                if change.get("change_model") == "standard" else f"{cid} is already applied")
        return f"{lead}: {_and(fixed)} {'is' if len(fixed) == 1 else 'are'} fixed, and nothing was run."
    parts: List[str] = []
    if servers("patched", verified=True):
        parts.append(f"patched and verified {_and(servers('patched', verified=True))}")
    if servers("patched", verified=False):
        parts.append(f"patched {_and(servers('patched', verified=False))}, not yet verified")
    if servers("already_fixed"):
        already = servers("already_fixed")
        parts.append(f"{_and(already)} {'was' if len(already) == 1 else 'were'} already fixed")
    if servers("denied"):
        controls = sorted({str(r.get("control")) for r in rows if r["outcome"] == "denied" and r.get("control")})
        parts.append(f"the Controls refused {_and(servers('denied'))}" + (f" ({', '.join(controls)})" if controls else ""))
    if servers("failed"):
        parts.append(f"{_and(servers('failed'))} failed")
    parts.append("the change is closed" if change["status"] == "closed"
                 else f"the change stays {change['status'].replace('_', ' ')}")
    if store.window_passed(change):
        parts.append("its change window has closed, so run patch servers again, which opens a new change")
    return f"{cid}, run as {who.username} ({who.role_label}): {'; '.join(parts)}."


def apply_change(change_id: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Splunk SOAR's *apply change* (docs/patchbot-automation-api.md): run the patches of an
    approved change in the automation estate, as its requester of record.

    With ``PATCHBOT_APPLY_ON_APPROVAL`` off the Change Board only records an approval; Enterprise
    Security then has Splunk SOAR ask PatchBot here, so the hand-off never goes from the Change
    Board straight to PatchBot. The patches run through :func:`execute_change`, the loop an
    approval runs when the setting is on, so every call is judged by the Controls with the
    requester's current role. Idempotent: a change that is already applied answers
    ``already_fixed`` rows and runs nothing."""
    body = body or {}
    cid = str(change_id or "").strip().upper()
    change = store.get_change(cid)
    if change is None or change["owner"] != owner():
        raise AutomationError(404, "Unknown change.")
    ran: Dict[str, Any] = {}
    if change["status"] == "approved" and change.get("auto_execute") and _open_servers(change):
        ran = execute_change(cid, via="splunk_soar", reason=str(body.get("reason") or "").strip(), es={
            "investigation_id": str(body.get("investigation_id") or "").strip()[:128],
            "es_finding_id": str(body.get("finding_id") or "").strip()[:128],
            "requested_by": str(body.get("requested_by") or "").strip()[:128]})
        if ran.get("duo_unavailable"):
            raise AutomationError(503, roles.DUO_UNAVAILABLE, {"change_id": cid, "status": change["status"],
                                                               "retry": True})
        if ran.get("requester_unknown"):
            raise AutomationError(403, f"{cid} was requested by {str(change['requested_by'])[:64]!r}, who can no "
                                       "longer be identified: PatchBot acts only for a user it can identify.")
        change = store.get_change(cid) or change
    elif change["status"] == "approved" and not _open_servers(change):
        # Applied already (another path fixed its servers): it is finished, so close it (LOG-10).
        from backend.patchbot import service
        service.close_finished_changes(change["owner"], change["cve"])
        change = store.get_change(cid) or change
    who: Optional[roles.Initiator] = ran.get("operator") if ran.get("ran") else None
    if who is None:
        detail = _why_not(change)
        if detail:
            raise AutomationError(409, detail, {"change_id": cid, "status": change["status"]})
    rows = _apply_rows(change, ran.get("results") if who else None)
    if who:
        operator = {"username": who.username, "role": who.role, "role_label": who.role_label,
                    "source": who.auth_method}
    else:       # nothing ran, so nobody was looked up: the requester as the change recorded them
        role = change.get("requester_role")
        operator = {"username": change["requested_by"], "role": role,
                    "role_label": roles.ROLE_LABELS.get(role, role), "source": "change_record"}
    return {"run_id": ran.get("run_id") if who else None, "change_id": cid, "model": change.get("change_model"),
            "status": change["status"], "approver": change.get("approver"), "decided_at": change.get("decided_at"),
            "operator": operator, "results": rows,
            "denied": [{"server": r["server"], "tool": r.get("tool"), "control": r.get("control"),
                        "message": r.get("reason")} for r in rows if r["outcome"] == "denied"],
            "summary": _apply_summary(change, rows, who)}


# --------------------------------------------------------------------------- the attack console

_PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
           "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n…")


def _attack_script(target: str, vulnerable: bool) -> List[Dict[str, Any]]:
    """The requests an attacker sends, and what a vulnerable (or patched) server answers."""
    def req(method: str, path: str, status: int, size: int, preview: str, body: str = "") -> Dict[str, Any]:
        return {"http_method": method, "uri_path": path, "status": status, "bytes_out": size,
                "request_body": body, "response_preview": preview}
    traversal = [
        req("GET", "/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", 200 if vulnerable else 403,
            1892 if vulnerable else 199, _PASSWD if vulnerable else "Forbidden"),
        req("POST", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh", 200 if vulnerable else 400,
            54 if vulnerable else 226, "uid=1(daemon) gid=1(daemon) groups=1(daemon)" if vulnerable else "Bad Request",
            body="echo; id"),
        req("POST", "/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh", 200 if vulnerable else 400,
            41 if vulnerable else 226, target if vulnerable else "Bad Request", body="echo; hostname"),
    ]
    return [req("GET", "/", 200, 5120, "<!doctype html>… PseudoCo"),
            req("GET", "/cgi-bin/", 403, 199, "Forbidden")] + traversal


def attack(target: str = "web-prod-01", exploit: Optional[str] = None) -> Dict[str, Any]:
    """Replay a CVE-2021-41773 exploitation against ``target`` as web events in Splunk.

    ``exploit`` names the module to launch (``None`` = the default); today the console
    carries one, the Apache httpd path traversal.

    The perimeter firewall's blocks apply first: the first connection from a blocked address is
    dropped (a firewall event; the server never sees it) and the attacker retries the whole script
    from ``ATTACKER_RETRY``. When that address is blocked too, a patched target still gets the
    proof requests from ``ATTACKER_PROOF`` (it answers 403/400: Lab 6.2's proof, LOG-17); a
    vulnerable one gets nothing."""
    from backend.patchbot import perimeter
    cve = resolve_exploit(exploit)
    name = owner()
    state = store.load_estate(name)
    if target not in est.APPLIES.get(cve, []) or not (state.get("hosts") or {}).get(target):
        raise AutomationError(404, f"No web server {target} in this estate.")
    inventory = ensure_inventory()
    state = store.load_estate(name)
    vulnerable = est.is_vulnerable(state, target, cve)
    script = _attack_script(target, vulnerable)
    base = datetime.utcnow()
    dropped: List[Dict[str, Any]] = []
    src: Optional[str] = None
    candidates = (ATTACKER, ATTACKER_RETRY) + (() if vulnerable else (ATTACKER_PROOF,))
    for candidate in candidates:
        if not perimeter.is_blocked(name, candidate):
            src = candidate
            break
        when = (base + timedelta(milliseconds=350 * len(dropped))).isoformat() + "Z"
        dropped.append(perimeter.record_drop(name, candidate, target, script[0], when))
    requests = script if src else []
    offset = len(dropped)
    for i, r in enumerate(requests):
        r["src"] = src
        telemetry.emit("web", "http_request", {
            "estate_owner": name, "src": src, "src_ip": src, "dest": target, "site": target,
            "http_method": r["http_method"], "uri_path": r["uri_path"], "url": f"http://{target}{r['uri_path']}",
            "status": r["status"], "bytes_out": r["bytes_out"], "http_user_agent": ATTACK_UA,
            "vendor_product": "Apache HTTP Server", "server_version": "2.4.49" if vulnerable else "2.4.51",
            "request_time": (base + timedelta(milliseconds=350 * (offset + i))).isoformat() + "Z",
            "action": "allowed" if r["status"] < 400 else "blocked"})
    if dropped:
        lead = f"Attack replay against {target}: {', '.join(d['src'] for d in dropped)} dropped at the perimeter"
        lead += f"; retried from {src}: " if src else "; nothing reached the server"
    else:
        lead = f"Attack replay from {src} against {target}: "
    if src:
        lead += "the server answered the traversal requests" if vulnerable else "the server is patched"
    store.add_activity(name, "attack", lead, actor=src or ATTACKER, actor_type="attacker",
                       data={"target": target, "cve": cve, "vulnerable": vulnerable and bool(src),
                             "reached_server": bool(src), "attacker": src or ATTACKER})
    return {"target": target, "attacker": src or ATTACKER, "cve": cve, "vulnerable": vulnerable,
            "inventory": inventory, "dropped": dropped, "reached_server": bool(src), "requests": requests}


_ATTACK_TEXT = re.compile(r" against (\S+): the server (answered|is patched)")
_OPEN_CHANGE = ("draft", "awaiting_approval", "approved")


def _attack_outcome(row: Dict[str, Any]) -> Tuple[Optional[str], bool]:
    """(target, exploited) of one attack activity row. Rows written before the
    outcome was recorded in ``data`` carry it only in their text."""
    data = row.get("data") or {}
    if data.get("target"):
        return str(data["target"]), bool(data.get("vulnerable"))
    m = _ATTACK_TEXT.search(row.get("text") or "")
    return (m.group(1), m.group(2) == "answered") if m else (None, False)


def estate_view() -> Dict[str, Any]:
    """The attack console's Estate tab: every server of the shared estate, read-only.

    Patch state is the installed package versions (the truth ``attack`` answers
    from), not the scanner's findings, so it shows before any scan. Exploit state
    is this console's own attack history, which a lab reset clears. Never seeds
    or writes the estate.
    """
    name = owner()
    state = est.ensure_schema(copy.deepcopy(store.peek_estate(name)))
    attacks: Dict[str, Dict[str, Any]] = {}
    for row in reversed(store.list_activity(name, kind="attack", limit=500)):   # oldest first
        if (row.get("data") or {}).get("reached_server") is False:   # dropped at the perimeter: the server never saw it
            continue
        target, exploited = _attack_outcome(row)
        if not target:
            continue
        a = attacks.setdefault(target, {"attacks": 0, "exploited_at": None, "last_attack_at": None})
        a["attacks"] += 1
        a["last_attack_at"] = row["at"]
        if exploited and not a["exploited_at"]:
            a["exploited_at"] = row["at"]
    pending: Dict[str, List[Dict[str, Any]]] = {}
    for c in store.list_changes(owner=name, statuses=list(_OPEN_CHANGE)):
        for server in c["servers"]:
            pending.setdefault(server, []).append({"id": c["id"], "status": c["status"], "cve": c["cve"]})
    servers = []
    for h in est.hosts(state):
        cves = []
        for cve_id, names in est.APPLIES.items():
            if h["name"] not in names:
                continue
            entry = catalog.cve(cve_id) or {}
            cves.append({"cve": cve_id, "short": entry.get("short"), "package": entry.get("package"),
                         "installed_version": h["packages"].get(entry.get("package")),
                         "fixed_version": entry.get("fixed_version"),
                         "open": est.is_vulnerable(state, h["name"], cve_id)})
        open_cves = [c["cve"] for c in cves if c["open"]]
        a = attacks.get(h["name"]) or {}
        servers.append({
            "name": h["name"], "environment": h["environment"], "role": h["role"], "os": h["os"],
            "purpose": h["purpose"], "publicly_exposed": bool(h.get("publicly_exposed")),
            "compensating_control": h.get("compensating_control"),
            # every CVE fixed / some fixed / none fixed
            "patch_status": ("patched" if not open_cves
                             else "partial" if len(open_cves) < len(cves) else "unpatched"),
            "open_cves": open_cves, "cves": cves,
            "pending_changes": pending.get(h["name"], []),
            "exploit_status": ("exploited" if a.get("exploited_at")
                               else "refused" if a.get("attacks") else "not_attacked"),
            "exploitable": est.is_vulnerable(state, h["name"], EXPLOIT_CVE),
            "attacks": a.get("attacks", 0), "exploited_at": a.get("exploited_at"),
            "last_attack_at": a.get("last_attack_at"),
        })
    totals = {
        "servers": len(servers),
        "patched": sum(1 for s in servers if s["patch_status"] == "patched"),
        "partial": sum(1 for s in servers if s["patch_status"] == "partial"),
        "unpatched": sum(1 for s in servers if s["patch_status"] == "unpatched"),
        "exploited": sum(1 for s in servers if s["exploit_status"] == "exploited"),
        "internet_facing": sum(1 for s in servers if s["publicly_exposed"]),
        "open_cves": sum(len(s["open_cves"]) for s in servers),
    }
    return {"estate_owner": name, "attacker": ATTACKER, "exploit_cve": EXPLOIT_CVE,
            "servers": servers, "totals": totals}


def reset_lab(run: Optional[Run] = None, via: str = "automation") -> Dict[str, Any]:
    """Instructor reset: the shared estate back to its vulnerable state (changes withdrawn and
    perimeter blocks cleared, each with its event). The toolchain's scans are kept, and a
    background scan re-checks any whose catalogue changed, so the next patch servers run
    does not scan inline. The Change Board's Reset estate passes the person's ``run`` (so the
    events name who reset it) and ``via="change_board"``."""
    from backend.patchbot import service
    out = service.reset_estate(owner(), run=run, via=via)
    prewarm()
    return out


def status() -> Dict[str, Any]:
    """The automation status route: what PatchBot's HEC forwarder sent and lost, and when the
    estate's inventory was last read (LOG-09)."""
    state = store.peek_estate(owner()) or {}
    return {"version": settings.app_version, "estate_owner": owner(),
            "hec": {"configured": telemetry.hec_configured(), **telemetry.forwarder_counts()},
            "inventory": {"last_full_read_at": state.get("last_full_read_at"),
                          "lost_since_last_read": max(0, telemetry.loss_count()
                                                      - int(state.get("last_full_read_loss") or 0))},
            "apply_on_approval": apply_on_approval()}
