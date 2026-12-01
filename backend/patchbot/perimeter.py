"""The lab's synthetic perimeter firewall, driven by Splunk SOAR (docs/patchbot-automation-api.md).

"PseudoCo Perimeter Firewall" stands in for a real perimeter firewall such as Cisco Secure
Firewall. Its only caller is the Perimeter Firewall SOAR connector (TA-patchbot
``soar_apps/perimeter_firewall``), which the Contain task "Block the source address" of the
Exploited Vulnerability Response Plan runs from Enterprise Security.

The blocks live in the shared estate's state, so the instructor reset clears them. The attack
console honours them: a request from a blocked address is dropped at the perimeter (a firewall
event, never a web event), and the attacker retries from another address.

Every rule change and every dropped connection is a ``pseudoco:patchbot:firewall`` event in
Splunk. It never touches PatchBot's activity feed: the firewall is a separate product.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime
from typing import Any, Dict, List, Optional

from backend.patchbot import store, telemetry

FIREWALL = "pseudoco-perimeter-fw"
VENDOR_PRODUCT = "PseudoCo Perimeter Firewall"
STATE_KEY = "perimeter_blocks"


class PerimeterError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail, self.body = status, detail, {}


def _now() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def normalize_ip(value: Any) -> str:
    """One IPv4 or IPv6 address, in canonical form. Networks, names and addresses that
    would block nothing an attacker uses (unspecified, loopback, multicast) are refused."""
    raw = str(value or "").strip()
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        raise PerimeterError(400, f"'{raw[:64]}' is not a single IP address.")
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
        raise PerimeterError(400, f"{addr} cannot be blocked at the perimeter.")
    return str(addr)


def blocks(owner: str) -> Dict[str, Dict[str, Any]]:
    return dict((store.load_estate(owner) or {}).get(STATE_KEY) or {})


def is_blocked(owner: str, ip: str) -> bool:
    return ip in blocks(owner)


def _rule_event(event_type: str, owner: str, rule: Dict[str, Any], **extra: Any) -> None:
    telemetry.emit("firewall", event_type, {
        "estate_owner": owner, "src": rule["ip"], "src_ip": rule["ip"], "rule_id": rule["rule_id"],
        "dvc": FIREWALL, "vendor_product": VENDOR_PRODUCT, "action": "blocked",
        "investigation_id": rule.get("investigation_id") or "", "finding_id": rule.get("finding_id") or "",
        "requested_by": rule.get("requested_by") or "", "reason": rule.get("reason") or "",
        "requested_via": "splunk_soar", **extra})


def block(owner: str, ip: Any, *, reason: Optional[str] = None, investigation_id: Optional[str] = None,
          finding_id: Optional[str] = None, requested_by: Optional[str] = None) -> Dict[str, Any]:
    """Add a deny rule for ``ip``; a second block of the same address keeps the first rule."""
    addr = normalize_ip(ip)
    with store.owner_lock(owner):
        state = store.load_estate(owner)
        rules = dict(state.get(STATE_KEY) or {})
        rule = rules.get(addr)
        if rule:
            return {"blocked": True, "already_blocked": True, "rule": rule, "firewall": VENDOR_PRODUCT}
        rule = {"rule_id": f"BLK-{len(rules) + 1:03d}-{addr}", "ip": addr, "blocked_at": _now(),
                "requested_by": (requested_by or "").strip(), "reason": (reason or "").strip(),
                "investigation_id": (investigation_id or "").strip(), "finding_id": (finding_id or "").strip()}
        rules[addr] = rule
        state[STATE_KEY] = rules
        store.save_estate(owner, state)
    _rule_event("block_rule_added", owner, rule)
    return {"blocked": True, "already_blocked": False, "rule": rule, "firewall": VENDOR_PRODUCT}


def unblock(owner: str, ip: Any, *, reason: Optional[str] = None, requested_by: Optional[str] = None) -> Dict[str, Any]:
    addr = normalize_ip(ip)
    with store.owner_lock(owner):
        state = store.load_estate(owner)
        rules = dict(state.get(STATE_KEY) or {})
        rule = rules.pop(addr, None)
        if not rule:
            raise PerimeterError(404, f"{addr} is not blocked at the perimeter.")
        state[STATE_KEY] = rules
        store.save_estate(owner, state)
    _rule_event("block_rule_removed", owner, {**rule, "requested_by": (requested_by or "").strip(),
                                               "reason": (reason or "").strip()},
                blocked_at=rule.get("blocked_at"), action="allowed")
    return {"blocked": False, "rule": rule, "firewall": VENDOR_PRODUCT}


def rule_removed_by_reset(owner: str, rule: Dict[str, Any]) -> None:
    """A deny rule an estate reset cleared: the same ``block_rule_removed`` event an unblock
    sends, marked ``requested_via=estate_reset``, so Splunk's view of the rules is not stale."""
    if not rule.get("ip"):
        return
    _rule_event("block_rule_removed", owner, {**rule, "requested_by": "", "reason": "estate reset"},
                blocked_at=rule.get("blocked_at"), action="allowed", requested_via="estate_reset")


def list_blocks(owner: str) -> List[Dict[str, Any]]:
    return sorted(blocks(owner).values(), key=lambda r: r.get("blocked_at") or "")


def record_drop(owner: str, src: str, dest: str, request: Dict[str, Any], when: str) -> Dict[str, Any]:
    """A connection from a blocked address, dropped before it reached ``dest``."""
    rule = blocks(owner).get(src) or {}
    telemetry.emit("firewall", "connection_dropped", {
        "estate_owner": owner, "src": src, "src_ip": src, "dest": dest, "dest_port": 80, "transport": "tcp",
        "rule_id": rule.get("rule_id") or "", "dvc": FIREWALL, "vendor_product": VENDOR_PRODUCT,
        "action": "blocked", "http_method": request.get("http_method"), "uri_path": request.get("uri_path"),
        "investigation_id": rule.get("investigation_id") or "", "finding_id": rule.get("finding_id") or "",
        "request_time": when})
    return {"src": src, "dest": dest, "rule_id": rule.get("rule_id") or "", "http_method": request.get("http_method"),
            "uri_path": request.get("uri_path"), "outcome": "dropped"}
