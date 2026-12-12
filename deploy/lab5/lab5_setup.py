#!/usr/bin/env python3
"""lab5-setup: turn Splunk Show boxes into Lab 5 instances, and back.

    lab5-setup check  workshop.yaml   read-only: what `up` would change, per box
    lab5-setup up     workshop.yaml   version check, backup, Lab 5 .env keys,
                                      tunnel + DNS, HEC host, restart, preflight;
                                      then the participant accounts and the handout
    lab5-setup status workshop.yaml   per-box preflight and Cloudflare state
    lab5-setup cii-token workshop.yaml  a fresh CII access token on each box that
                                      needs one (lab-day morning: a token lasts
                                      24 h), then restart its app
    lab5-setup handouts workshop.yaml a fresh batch of persona bypass codes on
                                      each handout card (lab-day morning, a lost
                                      card); --revoke deletes the card's earlier ones
    lab5-setup down   workshop.yaml   delete the workshop's tunnels, DNS records and
                                      recorded persona bypass codes, revert the
                                      Lab 5 keys
    lab5-setup expire [workshop.yaml] participant accounts: disable at day 7,
                                      delete at day 14 (daily from launchd)

Design: docs/identity-intelligence-lab-plan.md section 12.3 (and 12.1 for the
keys), a planning note kept outside the repository; operator guide:
deploy/lab5/README.md, and docs/identity-lab-facilitator.md "Terms used here"
for the plan sections, spikes and decisions cited. Runs on the facilitator's Mac.
There is no broker and no AWS: secrets come from the Mac's Keychain, what `up`
created is recorded under ~/.pseudoco-lab5/, and everything else lives in the
boxes, Duo and Cloudflare.

Rules it keeps (I4, I5 and the secrets rule):
  * only the Lab 5 keys change; every other .env line stays byte-for-byte, and
    the HEC host is merged into the existing destination (only `host` is sent);
  * .env and medadvice.db are backed up first, on the box, timestamped;
  * no code upgrade: a box below the required release is refused;
  * SSH passwords are asked once per box per run and never stored; Keychain
    values reach a box only as file content over SSH, never in argv or output.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import lab5_bypass as bypass  # noqa: E402
import lab5_cii as cii  # noqa: E402
import lab5_envfile as envfile  # noqa: E402
from lab5_cloudflare import CloudflareAPI, urllib_transport  # noqa: E402
from lab5_common import (Keychain, Lab5Error, Redactor, Reporter, StateStore, desktop_notify,  # noqa: E402
                         last4, parse_version, private_dir, utc_now, utc_stamp, version_at_least)
import lab5_duo as duo  # noqa: E402
import lab5_participants as participants  # noqa: E402
from lab5_personas import DEFAULT_CAST, load_cast  # noqa: E402
import lab5_remote as remote  # noqa: E402

DEFAULT_ZONE = "pseudocoassistant.com"
DEFAULT_REQUIRED_VERSION = "4.23.0"     # 12.6: the first release with Lab 5 (PR-1 to PR-3); 4.22.x has none of it
DEFAULT_TRUSTED = ("marcus.bell", "elena.sousa", "grace.lin")   # 4.3 cast
# Agentic Patch Ops: the Windows and Linux patch operators and the change approver. On every
# box's IDENTITY_ALLOWED_USERS too (`room.patch_ops`), so a Lab 5 box can also run Patch Ops.
DEFAULT_PATCH_OPS = ("ravi.patel", "dana.lee", "sam.ortiz")
CLOUDFLARE_ITEM = "pseudoco-lab5-cloudflare"
# .env key -> Keychain item (service name). workshop.yaml `keychain:` overrides any of them.
DEFAULT_KEYCHAIN: Dict[str, str] = {
    "DUO_CLIENT_ID": "pseudoco-lab5-duo-websdk-client-id",
    "DUO_CLIENT_SECRET": "pseudoco-lab5-duo-websdk-client-secret",
    "DUO_API_HOST": "pseudoco-lab5-duo-websdk-api-host",
    "DUO_ADMIN_IKEY": "pseudoco-lab5-duo-status-ikey",
    "DUO_ADMIN_SKEY": "pseudoco-lab5-duo-status-skey",
    "CII_API_URL": "pseudoco-lab5-cii-api-url",
}
# The CII API client stays on this Mac (spike S16): CII gives a client only 6
# tokens a clock hour, and every box minting its own would use them up. `up`
# mints one token here and pushes it (CII_ACCESS_TOKEN); these keys are
# removed from a box that still has them from an older `up`.
CII_CLIENT_KEYS = ("CII_CLIENT_ID", "CII_CLIENT_SECRET", "CII_TOKEN_URL")
# `up` and `cii-token` keep a box's token while it has this long left; a CII
# token lasts 24 h, so one minted the day before runs out on lab day.
TOKEN_KEEP_S = 20 * 3600.0
# `status` warns below this: less than a lab day (without `room.lab_end`).
TOKEN_WARN_S = 8 * 3600.0
# With `room.lab_end`, `status` fails a box whose token runs out before the lab
# ends plus this margin (the debrief and a late finish).
LAB_END_MARGIN_S = 3600.0
IDENTITY_KEYS = {"session_ttl_minutes": "IDENTITY_SESSION_TTL_MINUTES",
                 "status_ttl_seconds": "IDENTITY_STATUS_TTL_SECONDS",
                 "fail_open": "IDENTITY_FAIL_OPEN"}
# Lab 5 credentials whose presence in a leftover backup is scrubbed by `down`.
SECRET_KEYS = ("DUO_CLIENT_SECRET", "DUO_ADMIN_SKEY", "CII_CLIENT_SECRET", "CII_ACCESS_TOKEN")

_WORKSHOP_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,48}[a-z0-9])?$")
_USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_ZONE_RE = re.compile(r"^(?=.{4,180}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
# The `identity:` settings take whole numbers in these ranges. The app reads
# them as int / bool at startup, so a value like "12h" would stop it from
# starting at all; IDENTITY_SESSION_TTL_MINUTES is the app's own clamp
# (backend/services/identity_store.ttl_minutes: 1 minute to 7 days).
IDENTITY_RANGES = {"session_ttl_minutes": (1, 7 * 24 * 60, "minutes"),
                   "status_ttl_seconds": (0, 3600, "seconds")}


def identity_values(section: Any) -> Dict[str, str]:
    """workshop.yaml `identity:` -> the .env values, refused unless the app
    can start with them: every check happens here, before any box is touched."""
    if section is None:
        return {}
    _require(isinstance(section, dict), "`identity` must be a mapping")
    unknown = sorted(str(k) for k in section if k not in IDENTITY_KEYS)
    _require(not unknown, f"`identity.{unknown[0] if unknown else ''}` is not a Lab 5 setting "
                          f"(use {', '.join(IDENTITY_KEYS)})")
    out: Dict[str, str] = {}
    for yaml_key, env_key in IDENTITY_KEYS.items():
        value = section.get(yaml_key)
        if value is None:
            continue
        if yaml_key == "fail_open":
            if isinstance(value, str) and value.strip().lower() in ("true", "false"):
                value = value.strip().lower() == "true"
            _require(isinstance(value, bool), f"`identity.fail_open` must be true or false, not {value!r}")
            out[env_key] = "true" if value else "false"
            continue
        low, high, unit = IDENTITY_RANGES[yaml_key]
        number: Optional[int] = None
        if isinstance(value, int) and not isinstance(value, bool):
            number = value
        elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}", value.strip()):
            number = int(value.strip())
        _require(number is not None and low <= number <= high,
                 f"`identity.{yaml_key}` must be a whole number of {unit} from {low} to {high}, not {value!r}")
        out[env_key] = str(number)
    return out


def _whole_number(value: Any) -> Optional[int]:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,9}", value.strip()):
        return int(value.strip())
    return None


def bypass_settings(section: Any) -> "bypass.Settings":
    """workshop.yaml `bypass_codes:` (plan 4.3), refused unless every value is
    in range. Duo's own defaults for an unset value (never expires, unlimited
    uses) are never sent: the tool always sends its own."""
    if section is None:
        return bypass.Settings()
    _require(isinstance(section, dict), "`bypass_codes` must be a mapping")
    known = ("enabled",) + tuple(bypass.RANGES)
    unknown = sorted(str(k) for k in section if k not in known)
    _require(not unknown, f"`bypass_codes.{unknown[0] if unknown else ''}` is not a setting ({', '.join(known)})")
    enabled = section.get("enabled", True)
    _require(isinstance(enabled, bool), "`bypass_codes.enabled` must be true or false")
    values: Dict[str, int] = {}
    for key, (low, high, unit) in bypass.RANGES.items():
        if section.get(key) is None:
            continue
        number = _whole_number(section[key])
        _require(number is not None and low <= number <= high,
                 f"`bypass_codes.{key}` must be a whole number of {unit} from {low} to {high}, not {section[key]!r}")
        values[key] = number
    return bypass.Settings(enabled=enabled, **values)


# =========================================================================== config
@dataclass
class BoxSpec:
    instance: int
    host: str
    port: int = 2222
    user: str = "splunk"
    checkout: str = "/home/splunk/DemoBot"
    app_unit: str = "demobot-app"
    app_port: int = 8001

    @property
    def nn(self) -> str:
        return f"{self.instance:02d}"

    @property
    def ssh_label(self) -> str:
        return f"{self.user}@{self.host}:{self.port}"


@dataclass
class Workshop:
    name: str
    hec_url: str
    victim: str
    boxes: List[BoxSpec]
    zone: str = DEFAULT_ZONE
    required_version: str = DEFAULT_REQUIRED_VERSION
    hec_token_item: str = ""
    fallback: str = ""
    trusted: List[str] = field(default_factory=lambda: list(DEFAULT_TRUSTED))
    patch_ops: List[str] = field(default_factory=lambda: list(DEFAULT_PATCH_OPS))  # room.patch_ops
    identity: Dict[str, str] = field(default_factory=dict)
    keychain: Dict[str, str] = field(default_factory=lambda: dict(DEFAULT_KEYCHAIN))
    cloudflare_item: str = CLOUDFLARE_ITEM
    account_id: str = ""
    zone_id: str = ""
    tunnel_protocol: str = ""
    concurrency: int = 4
    participants_enabled: bool = True  # 12.2: one Duo account per instance
    cii_url: str = ""                  # printed on the handout
    email_domain: str = ""             # participant emails; the zone when empty
    personas_file: str = ""            # the cast: expire never touches it, up only adds the room's bypass codes
    bypass_codes: bypass.Settings = field(default_factory=bypass.Settings)   # 4.3: persona codes per card
    lab_end: Optional[float] = None    # room.lab_end, epoch seconds (UTC): the CII token must outlast it

    def tunnel_name(self, box: BoxSpec) -> str:
        return f"l5-{self.name}-{box.nn}"

    def hostname(self, box: BoxSpec) -> str:
        return f"{self.tunnel_name(box)}.{self.zone}"


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise Lab5Error(f"workshop.yaml: {msg}")


_LAB_END_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?:Z|\+00:00)$")
_LAB_END_HINT = "an ISO-8601 UTC time such as 2026-11-24T23:00:00Z"


def lab_end_value(value: Any) -> Optional[float]:
    """workshop.yaml `room.lab_end`: when the lab ends, in UTC, as epoch
    seconds (None when unset). A quoted string and the timestamp YAML reads
    from an unquoted one are both accepted, but only with an explicit UTC
    designator (Z or +00:00): a bare time could be anyone's local time."""
    if value is None or value == "":
        return None
    shown = value.isoformat() if isinstance(value, date) else repr(value)
    _require(not isinstance(value, date) or isinstance(value, datetime),
             f"`room.lab_end` needs the time of day as well as the date: {_LAB_END_HINT}, not {shown}")
    when: Optional[datetime] = value if isinstance(value, datetime) else None
    if isinstance(value, str) and _LAB_END_RE.match(value.strip()):
        try:
            when = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:          # a month 13, a 25th hour
            when = None
    _require(when is not None, f"`room.lab_end` must be {_LAB_END_HINT}, not {shown}")
    offset = when.utcoffset()
    _require(offset is not None, f"`room.lab_end` must be {_LAB_END_HINT}, not {shown} (add Z: the time is UTC)")
    _require(offset == timedelta(0), f"`room.lab_end` must be in UTC (Z or +00:00): {_LAB_END_HINT}, not {shown}")
    return when.astimezone(timezone.utc).timestamp()


def workshop_from_dict(doc: Dict[str, Any]) -> Workshop:
    _require(isinstance(doc, dict), "the top level must be a mapping")
    name = str(doc.get("workshop") or "")
    _require(bool(_WORKSHOP_RE.match(name)),
             "`workshop` must be lowercase letters, digits and '-', at most 50 characters "
             "(it becomes the l5-<workshop>-<nn> hostname label)")
    stack = doc.get("stack") or {}
    room = doc.get("room") or {}
    hec_url = str(stack.get("hec_url") or "")
    _require(hec_url.lower().startswith("https://"), "`stack.hec_url` must be the room stack's https HEC URL")
    victim = str(room.get("victim") or "")
    _require(bool(_USER_RE.match(victim)), "`room.victim` must be a persona username")
    trusted = [str(u) for u in (room.get("trusted") or DEFAULT_TRUSTED)]
    fallback = str(room.get("fallback") or "")
    for user in trusted + ([fallback] if fallback else []):
        _require(bool(_USER_RE.match(user)), f"persona username {user!r} is not valid")
    _require(victim not in trusted, "the victim cannot also be a trusted persona")
    patch_ops_raw = room.get("patch_ops")
    _require(patch_ops_raw is None or isinstance(patch_ops_raw, list),
             "`room.patch_ops` must be a list of usernames ([] for none)")
    patch_ops = list(DEFAULT_PATCH_OPS) if patch_ops_raw is None else [str(u) for u in patch_ops_raw]
    for user in patch_ops:
        _require(bool(_USER_RE.match(user)), f"Patch Ops username {user!r} is not valid")
    _require(victim not in patch_ops and (not fallback or fallback not in patch_ops),
             "the victim (or fallback) cannot also be a Patch Ops user: the box's gate blocks the victim")
    lab_end = lab_end_value(room.get("lab_end"))

    defaults = doc.get("defaults") or {}
    boxes: List[BoxSpec] = []
    for row in doc.get("boxes") or []:
        _require(isinstance(row, dict) and "instance" in row and "host" in row,
                 "every `boxes` row needs `instance` and `host`")
        spec = BoxSpec(instance=int(row["instance"]), host=str(row["host"]))
        for attr in ("port", "user", "checkout", "app_unit", "app_port"):
            value = row.get(attr, defaults.get(attr))
            if value is not None:
                setattr(spec, attr, int(value) if attr in ("port", "app_port") else str(value))
        _require(1 <= spec.instance <= 99, f"instance {spec.instance} must be 1-99")
        boxes.append(spec)
    _require(bool(boxes), "list at least one box under `boxes`")
    numbers = [b.instance for b in boxes]
    _require(len(numbers) == len(set(numbers)), "instance numbers must be unique")

    keychain = dict(DEFAULT_KEYCHAIN)
    overrides = dict(doc.get("keychain") or {})
    cloudflare_item = str(overrides.pop("cloudflare", CLOUDFLARE_ITEM))
    for key, item in overrides.items():
        _require(key in DEFAULT_KEYCHAIN, f"`keychain.{key}` is not a Lab 5 credential key")
        keychain[key] = str(item)

    identity = identity_values(doc.get("identity"))
    zone = str(doc.get("zone") or DEFAULT_ZONE)
    _require(bool(_ZONE_RE.match(zone)), "`zone` must be a DNS zone such as pseudocoassistant.com "
                                         "(it becomes PUBLIC_BASE_URL and HEC_HOST)")

    cloudflare = doc.get("cloudflare") or {}
    part = doc.get("participants")
    part = {} if part is None else part
    _require(isinstance(part, dict), "`participants` must be a mapping")
    unknown = sorted(str(k) for k in part if k not in ("enabled", "cii_url", "email_domain"))
    _require(not unknown, f"`participants.{unknown[0] if unknown else ''}` is not a setting (enabled, cii_url, email_domain)")
    enabled = part.get("enabled", True)
    _require(isinstance(enabled, bool), "`participants.enabled` must be true or false")
    cii_url = str(part.get("cii_url") or "")
    _require(not cii_url or cii_url.lower().startswith("https://"), "`participants.cii_url` must be an https URL")
    email_domain = str(part.get("email_domain") or zone)
    _require(bool(_ZONE_RE.match(email_domain)), "`participants.email_domain` must be a domain")
    required = str(doc.get("required_version") or DEFAULT_REQUIRED_VERSION)
    _require(parse_version(required) is not None, "`required_version` must look like 4.23.0")
    protocol = str(cloudflare.get("tunnel_protocol") or "")
    _require(protocol in ("", "auto", "http2", "quic"), "`cloudflare.tunnel_protocol` is auto, http2 or quic")
    return Workshop(
        name=name, hec_url=hec_url, victim=victim, boxes=sorted(boxes, key=lambda b: b.instance),
        zone=zone, required_version=required,
        hec_token_item=str(stack.get("hec_token_item") or ""), fallback=fallback, trusted=trusted,
        patch_ops=patch_ops,
        identity=identity, keychain=keychain, cloudflare_item=cloudflare_item,
        account_id=str(cloudflare.get("account_id") or ""), zone_id=str(cloudflare.get("zone_id") or ""),
        tunnel_protocol="" if protocol == "auto" else protocol,
        concurrency=max(1, int(doc.get("concurrency") or 4)),
        participants_enabled=enabled, cii_url=cii_url, email_domain=email_domain,
        personas_file=str(doc.get("personas_file") or ""),
        bypass_codes=bypass_settings(doc.get("bypass_codes")),
        lab_end=lab_end,
    )


def load_workshop(path: Path) -> Workshop:
    try:
        import yaml  # lazy: deploy/lab5/requirements.txt
    except ImportError:
        raise Lab5Error("PyYAML is not installed: pip install -r deploy/lab5/requirements.txt")
    try:
        doc = yaml.safe_load(Path(path).read_text())
    except OSError as exc:
        raise Lab5Error(f"cannot read {path}: {exc.strerror}")
    return workshop_from_dict(doc or {})


def normalize_hec_url(url: str) -> str:
    """Same rule as backend/hec/client.normalize_hec_url, so a destination
    entered as https://host:8088 matches the room's .../services/collector/event."""
    from urllib.parse import urlsplit
    parts = urlsplit((url or "").strip())
    path = parts.path.rstrip("/")
    if not path:
        path = "/services/collector/event"
    elif path.endswith("/services/collector"):
        path += "/event"
    netloc = parts.netloc.lower()
    if netloc.endswith(":443"):
        netloc = netloc[:-4]
    return f"{parts.scheme.lower()}://{netloc}{path}"


# =========================================================================== participants
def participant_username(ws: Workshop, box: BoxSpec) -> Optional[str]:
    """This instance's participant account (12.2). The name is fixed, so it
    goes on the allowlist before `up` creates the account right after."""
    return participants.username(ws.name, box.nn) if ws.participants_enabled else None


def allowed_users(ws: Workshop, box: BoxSpec) -> List[str]:
    """IDENTITY_ALLOWED_USERS: trusted personas, the room's victim and this
    instance's participant account (12.1), then the Agentic Patch Ops users
    (`room.patch_ops`), so the same box can also run Patch Ops. The fallback
    victim is not on it: swapping victims is an edit of `room.victim` and a
    re-run of `up`."""
    users = list(ws.trusted) + [ws.victim]
    participant = participant_username(ws, box)
    if participant:
        users.append(participant)
    users.extend(ws.patch_ops)
    return list(dict.fromkeys(users))


SIGNIN_POLICY_NOTE = ("Its policy (plan 4.4) must allow bypass code + hardware token, and no other method: the "
                      "persona codes on the cards are bypass codes, and the participant passcodes come from a "
                      "hardware (HOTP) token. A policy without hardware tokens refuses every participant, and one "
                      "without bypass codes refuses the personas (deploy/lab5/README.md, Duo applications: the tools "
                      "neither set nor check it)")


def create_participants(ctx: "Ctx", reports: List["BoxReport"]) -> Tuple[List[str], List[str]]:
    """After the boxes: one account per box that came up, then the room
    personas' bypass codes on each card (4.3), then the handout. Returns the
    usernames that failed and the instance numbers whose card's persona codes
    failed. A failed account or card never stops the rest, and neither does a
    Duo error: the handout path, the password links and the Sign-in
    reminders are always printed."""
    env, failed, links, bad_cards = ctx.accounts, [], [], []
    ctx.out.line(f"== participant accounts (12.2): {len(reports)} instance(s) ==")
    try:
        if reports and participants.group_name(ctx.ws.name) not in env.groups:
            participants.preflight(env, create_missing=True)
        groups_ok = True
    except (Lab5Error, OSError, ValueError) as exc:
        ctx.out.line(f"  FAIL     groups       {exc}")
        failed = [participants.username(ctx.ws.name, r.box.nn) for r in reports]
        groups_ok = False
    if not reports:
        ctx.out.line("  SKIP     no box came up, so no participant account was created")
    elif groups_ok:
        ready: List[str] = []
        for rep in reports:
            name = participants.username(ctx.ws.name, rep.box.nn)
            try:
                (status, _, detail), link = participants.ensure(env, rep.box.nn, f"https://{rep.hostname}",
                                                                 rep.access_key, reissue=ctx.reissue)
            except (Lab5Error, OSError, ValueError) as exc:     # OSError, ValueError: its record or the handout
                status, detail, link = "FAIL", str(exc), None
            ctx.out.line(f"  {status:<8} {name:<24} {detail}")
            if status == "FAIL":
                failed.append(name)
            else:
                ready.append(rep.box.nn)
            if link:
                links.append(f"{name}: {link}")
        bad_cards = issue_bypass(ctx, ready, force=False) if ctx.ws.bypass_codes.enabled else []
    handout = env.handout()
    if handout.csv_path.exists():
        ctx.out.line(f"handout: {handout.html_path} (and .csv), mode 0600. It holds each participant's access key "
                     "and passcodes and the team's persona bypass codes: print it, then delete it after the workshop")
    if links:
        ctx.out.line("NEXT: the Admin API cannot set a password. In the Duo Admin Panel, open each account and click "
                     "Create temporary password (valid 30 days); write it on that participant's card:")
        for link in links:
            ctx.out.line(f"  {link}")
    ctx.out.line(f"Participants reach their instance through the Web SDK app {participants.SIGNIN_APP}, whose User "
                 f"access must admit {participants.CII_READ_ONLY} as well as {env.persona_group}, or Duo refuses "
                 "every participant (deploy/lab5/README.md, Duo applications: only the Admin Panel can check it)")
    ctx.out.line(SIGNIN_POLICY_NOTE)
    return failed, bad_cards


def issue_bypass(ctx: "Ctx", numbers: Sequence[str], force: bool) -> List[str]:
    """The room personas' bypass codes on each of these cards (4.3). Returns
    the instance numbers whose card did not get the batch it needed. Every
    error is a card's (lab5_bypass.issue); one that still escapes fails every
    card here, never the run."""
    codes = ctx.ws.bypass_codes
    ctx.out.line(f"== persona bypass codes (4.3): {bypass.describe(ctx.personas, codes)}, valid {codes.valid_hours} h, "
                 "one batch per instance ==")
    if not numbers:
        ctx.out.line("  SKIP     no card to put them on")
        return []
    result = issue_guarded(ctx.accounts, numbers, ctx.personas, codes, ctx.redactor, force=force)
    for status, name, detail in result.rows:
        ctx.out.line(f"  {status:<8} {name:<24} {detail}")
    ctx.partial_cards = list(result.partial)
    return result.failed


def issue_guarded(env: participants.Env, numbers: Sequence[str], personas: Sequence[Tuple[str, str]],
                  codes: "bypass.Settings", redactor: Redactor, force: bool, revoke: bool = False) -> "bypass.Issued":
    """bypass.issue(), whose errors are each a card's; one that still escapes
    (an unreadable handout, say) fails every card here and never the run, so
    up and handouts still print their RESULT."""
    try:
        return bypass.issue(env, numbers, personas, codes, redactor, force=force, revoke=revoke)
    except (Lab5Error, OSError, ValueError) as exc:
        return bypass.Issued([("FAIL", f"instance {nn}", f"no bypass codes issued ({exc}); re-run") for nn in numbers],
                             list(numbers), [])


def revoke_codes(ctx: "Ctx", deps: "Deps", numbers: Sequence[str]) -> List[str]:
    """`down`: delete the persona bypass codes this workshop recorded for
    these cards (4.3), with the Provisioner app. Returns the instance numbers
    whose codes were not all deleted. Nothing recorded: no Duo call at all."""
    todo = bypass.pending(ctx.state.root, ctx.ws.name, numbers)
    if not todo:
        return []
    ctx.out.line(f"== persona bypass codes (4.3): delete the codes recorded for {len(todo)} card(s) ==")
    try:
        admin = duo.admin_api(ctx.keychain, deps.duo_transport)
    except Lab5Error as exc:
        ctx.out.line(f"  FAIL     {'duo':<24} no bypass code deleted ({exc}); re-run down")
        return todo
    env = participants.Env(admin=admin, line=ctx.out.line, root=ctx.state.root, workshop=ctx.ws.name,
                           email_domain="", personas=set(), persona_group="", now=deps.now)
    rows, failed = bypass.revoke(env, todo)
    for status, name, detail in rows:
        ctx.out.line(f"  {status:<8} {name:<24} {detail}")
    return failed


# Runs on the box with its own venv, code and .env (the Status keys and the CII
# access token `up` wrote there): the gate's own lookup and decision for one
# username, as JSON: the room's victim, then each control. Read-only (a Duo
# Admin API GET and a CII query with the pushed token: no token is minted); it
# prints fixed-vocabulary codes, never a key, URL or answer body.
VICTIM_CHECK_SCRIPT = b"""\
import json, os, sys
checkout, user = sys.argv[1], sys.argv[2]
os.chdir(checkout)
sys.path.insert(0, checkout)
from backend.services import identity_gate, identity_lookup
answer = {"duo_configured": identity_lookup.duo_configured(), "cii_configured": identity_lookup.cii_configured()}
if answer["duo_configured"] and answer["cii_configured"]:
    status = identity_lookup.lookup(user)
    verdict = identity_gate.decide(status, fail_open=True)
    answer.update(sources=status.get("sources"), errors=status.get("errors"), available=status.get("available"),
                  verdict=verdict["verdict"], reasons=verdict["reasons"], duo_status=verdict["duo_status"],
                  trust_level=verdict["trust_level"], failing_checks=verdict["failing_checks"])
print(json.dumps(answer))
"""
# What to fix when a box's lookup cannot ask one source about the victim.
_SOURCE_FIX = {"duo": "the Status app's keys (Keychain items pseudoco-lab5-duo-status-ikey / -skey, then re-run up)",
               "cii": ("the box's CII access token (`cii-token` pushes a new one, minted from the API client in "
                       "the Keychain items pseudoco-lab5-cii-*)")}
# CII did answer: the box's API client got a token, so its ID and secret are
# right and re-entering them fixes nothing. An error that stays in the answer
# is what that client may read (its role or scopes in CII: every refusal of a
# permission, scope or role is an error, never "no such user"), or a query
# the tenant rejects (spikes S5/S6 pin the query). CII's own answer for a
# login it has no record of is an error too, but the gate reads it, matched
# exactly, as "no such user", so it never reaches this row as one. The row
# carries only the code, so the advice names
# the Mac's self-check, which asks with the same API client and prints CII's
# own message. An answer in a shape the gate cannot read is the query's.
_CII_ANSWER_FIX = {
    "graphql_error": ("CII's answer, which carried an error (a passing upstream failure is gone by the next status; "
                      "one that stays is the CII API client's role or scopes, which must let it read end users, or "
                      "a query the tenant rejects: spikes S5/S6 pin the query. `persona_activity.py selfcheck` on the "
                      "Mac asks CII with the same API client and prints CII's own message)"),
    "bad_response": ("CII's answer, in a shape the gate cannot read (a passing upstream failure is gone by the next "
                     "status; one that stays means the query does not match the tenant: spikes S5/S6 pin it)"),
    # The box's access token itself (spike S16): pushed by up / cii-token.
    "token_expired": "the box's CII access token, which has expired: run `cii-token`",
    "token_rejected": "the box's CII access token, which CII refuses: run `cii-token` to push a new one",
    "token_http_429": ("the box's own CII token requests (an older up left it the API client): CII's tokens for the "
                       "hour are used up; re-run up so the box gets a pushed token"),
}


def _source_fix(source: str, error: Optional[str]) -> str:
    return (_CII_ANSWER_FIX.get(error or "") if source == "cii" else None) or _SOURCE_FIX[source]


# Block reasons that do not hold: Duo unlocks a locked-out account on its own
# in about 15 minutes (lockout auto-revert, plan 4.4), and the gate then
# decides without the lockout.
_TEMPORARY_REASONS = frozenset({"duo_locked_out"})
_WHILE_LOCKED = "only while Duo's lockout lasts (Duo unlocks the account on its own in about 15 minutes)"


def victim_check_command(box: BoxSpec, user: str) -> Tuple[List[str], bytes]:
    """The box's own interpreter, isolated, with the script on stdin, for one
    username (the victim's or a control's)."""
    return [f"{box.checkout}/venv/bin/python", "-I", "-", box.checkout, user], VICTIM_CHECK_SCRIPT


def gate_answer(box: BoxSpec, rem: Any, user: str, what: str,
                who: str) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[str, str]]]:
    """Run VICTIM_CHECK_SCRIPT on the box for ``user``: its answer, or the
    FAIL (status, detail) when it gave none. Such a failure is the box's (no
    venv, a release without the gate, a .env without the keys), never the
    user's. ``what`` names the check ("victim", "control"), ``who`` whom the
    gate cannot check."""
    argv, script = victim_check_command(box, user)
    try:
        res = rem.run(argv, stdin=script, timeout=60.0)
    except Lab5Error as exc:
        return None, ("FAIL", f"the {what} self-check could not run on the box ({exc})")
    lines = [line for line in (res.out or "").splitlines() if line.strip()]
    try:
        answer = json.loads(lines[-1]) if res.rc == 0 and lines else None
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        tail = ((res.err or "").strip().splitlines() or ["no answer"])[-1][:200]
        return None, ("FAIL", f"the {what} self-check did not run on the box (exit {res.rc}: {tail})")
    missing = [name for name, key in (("Duo Status keys", "duo_configured"), ("CII API client", "cii_configured"))
               if not answer.get(key)]
    if missing:
        return None, ("FAIL", f"the box's .env has no {' or '.join(missing)} (DUO_ENABLED, DUO_ADMIN_*, CII_*): the "
                              f"gate cannot check {who}; re-run up")
    return answer, None


def unanswered(answer: Dict[str, Any]) -> Tuple[List[str], str, List[str]]:
    """The sources that did not answer about the user, what each said, and
    what to check for them (`_source_fix`; Duo's Status keys when no fix is
    named). CII not asked for want of a login (``no_login``) needs no fix of
    its own: Duo's covers it."""
    sources = answer.get("sources") or {}
    errors = answer.get("errors") or {}
    down = [k for k in ("duo", "cii") if sources.get(k) not in ("ok", "not_found")]
    said = ", ".join(f"{k} {errors.get(k) or sources.get(k) or 'no answer'}" for k in down)
    fixes = [_source_fix(k, errors.get(k)) for k in down if not (k == "cii" and errors.get("cii") == "no_login")]
    return down, said, (fixes or [_SOURCE_FIX["duo"]]) if down else []


def victim_blocked(ctx: "Ctx", box: BoxSpec, rem: Any) -> Tuple[str, str]:
    """`status` per box (12.3, plan 4.6): does this box's Identity Risk Gate
    block the room's victim? It runs the gate's own lookup on the box, with
    the box's own Status and CII credentials, so a key Duo or CII refuses is
    caught here instead of on lab day: with IDENTITY_FAIL_OPEN (the default)
    a lookup that cannot answer lets the victim chat, and nothing else says
    so. FAIL when Duo has no such user, or when the box cannot ask Duo or CII
    about the victim and its gate would let it chat, now or once a lockout
    reverts; WARN while CII does not show it failing yet (before the
    takeover), a lockout or not; OK when the gate blocks it on something that
    holds (contained included), even on a lookup that did not answer in full:
    such a block rests on what was learned (the row names what did not
    answer). A Duo lockout alone never makes the row OK: Duo unlocks the
    account on its own in about 15 minutes, and the gate then decides
    without it."""
    victim = ctx.ws.victim
    answer, error = gate_answer(box, rem, victim, "victim", victim)
    if answer is None:
        return error
    sources = answer.get("sources") or {}
    down, said, fix_list = unanswered(answer)
    fixes = "; ".join(fix_list)
    if sources.get("duo") == "not_found":
        return "FAIL", f"Duo has no user {victim}: provision the cast (scripts/identity/provision_personas.py)"
    reasons = list(answer.get("reasons") or [])
    blocked = answer.get("verdict") == "block"
    if blocked and any(r not in _TEMPORARY_REASONS for r in reasons):
        contained = " (contained: its Duo account is disabled)" if "duo_disabled" in reasons else ""
        partial = (f"; {said} did not answer in full, so the block rests on what was learned "
                   f"(check {fixes})" if down else "")
        return "OK", f"the box's Identity Risk Gate blocks {victim}: {', '.join(reasons)}{contained}{partial}"
    if down:
        now = f"its gate blocks the victim {_WHILE_LOCKED}; then, " if blocked else ""
        return "FAIL", (f"the box cannot verify {victim} ({said}): {now}with IDENTITY_FAIL_OPEN on, "
                        f"{'it' if blocked else 'its gate'} would let the victim chat. "
                        f"Check {fixes}")
    trust = answer.get("trust_level") or ("no record in CII yet" if sources.get("cii") == "not_found" else "unknown")
    checks = ", ".join(answer.get("failing_checks") or []) or "none"
    now = (f"blocks {victim} ({', '.join(reasons)}) {_WHILE_LOCKED}; then it would let it chat"
           if blocked else f"would let {victim} chat now")
    return "WARN", (f"the box's Identity Risk Gate {now} (trust {trust}, failing checks: "
                    f"{checks}). Expected before the takeover; by lab day (T-0) it must block: MFA Flood and "
                    "Impossible Travel")


# The CII checks the gate blocks on, matched as backend/services/identity_gate
# matches them: the check name with everything but letters and digits removed.
_BLOCKING_CHECKS = {"mfaflood": "mfa_flood", "impossibletravel": "impossible_travel"}
# The plan's fallback negative control (S1) when the room's control is refused.
FALLBACK_CONTROL = "elena.sousa"


def control_refusals(answer: Dict[str, Any]) -> List[str]:
    """Why the box's gate refuses a control, from its self-check answer: the
    gate's own reasons, plus an UNTRUSTED trust level and a failing check
    the gate blocks on, should a release's gate leave either out."""
    reasons = [str(r) for r in answer.get("reasons") or []]
    if str(answer.get("trust_level") or "").upper() == "UNTRUSTED" and "trust_untrusted" not in reasons:
        reasons.append("trust_untrusted")
    for check in answer.get("failing_checks") or []:
        flat = re.sub(r"[^a-z0-9]", "", str(check).lower())
        for needle, reason in _BLOCKING_CHECKS.items():
            if needle in flat and reason not in reasons:
                reasons.append(reason)
    if answer.get("verdict") == "block" and not reasons:
        reasons.append("blocked")
    return reasons


def controls_allowed(ctx: "Ctx", box: BoxSpec, rem: Any) -> Tuple[str, str]:
    """`status` per box, the S1 control criterion: does this box's Identity
    Risk Gate let every control (`room.trusted`) chat? The victim's
    self-check, once per control. OK when each is allowed: verdict allow,
    trust not UNTRUSTED, no failing check the gate blocks on (MFA Flood,
    Impossible Travel). FAIL naming each control the gate would block, with
    its reasons: a refused control breaks the S1 negative-control scenario
    (the plan's fallback is FALLBACK_CONTROL). WARN naming each control a
    source could not answer for, and what did not answer: with
    IDENTITY_FAIL_OPEN on (the default) the gate lets it chat unverified;
    with `identity.fail_open: false` the gate refuses it, so FAIL. A failed
    self-check is the box's, so the first one ends the row."""
    ws = ctx.ws
    fail_open = ws.identity.get("IDENTITY_FAIL_OPEN") != "false"
    refused: List[str] = []
    unverified: List[str] = []
    fixes: List[str] = []
    allowed: List[str] = []
    for user in ws.trusted:
        answer, error = gate_answer(box, rem, user, "control", f"the controls ({', '.join(ws.trusted)})")
        if answer is None:
            return error
        sources = answer.get("sources") or {}
        reasons = control_refusals(answer)
        down, said, fix = unanswered(answer)
        if reasons:
            notes = []
            if all(r in _TEMPORARY_REASONS for r in reasons):
                notes.append(_WHILE_LOCKED)
            if sources.get("duo") == "not_found":
                notes.append("provision the cast: scripts/identity/provision_personas.py")
            refused.append(f"{user} ({', '.join(reasons)}{''.join('; ' + n for n in notes)})")
        elif down:
            unverified.append(f"{user} ({said})")
            fixes += [one for one in fix if one not in fixes]
        else:
            allowed.append(f"{user} (no record in CII yet)" if sources.get("cii") == "not_found" else user)
    check = "; ".join(fixes)
    if refused or (unverified and not fail_open):
        parts = []
        if refused:
            fallback = (f"the plan's fallback, {FALLBACK_CONTROL}, is refused too: check the controls' CII exclusions"
                        if any(r.startswith(FALLBACK_CONTROL + " ") for r in refused)
                        else f"the plan's fallback control is {FALLBACK_CONTROL}")
            parts.append(f"the box's Identity Risk Gate would block {len(refused)} control(s): {', '.join(refused)}. "
                         f"A control the gate refuses breaks the S1 negative-control scenario ({fallback})")
        if unverified:
            closed = " and with IDENTITY_FAIL_OPEN off its gate refuses them" if not fail_open else ""
            parts.append(f"the box cannot verify {', '.join(unverified)}{closed}. Check {check}")
        return "FAIL", "; ".join(parts)
    if unverified:
        return "WARN", (f"the box cannot verify {len(unverified)} control(s): {', '.join(unverified)}. With "
                        "IDENTITY_FAIL_OPEN on its gate lets them chat unverified, so the S1 control proves nothing "
                        f"there. Check {check}")
    return "OK", (f"the box's Identity Risk Gate allows every control: {', '.join(allowed)} (none UNTRUSTED or "
                  "failing MFA Flood or Impossible Travel)")


def room_checks(ctx: "Ctx") -> List[Tuple[str, str, str]]:
    return [("SKIP", "room", "the victim's events in the room's Splunk stack: this needs the stack's search "
                             "credentials, which lab5-setup does not hold, so check them in the stack itself. Each "
                             "box's `victim` row says whether its gate blocks the victim, and its `controls` row "
                             "whether it allows every control")]


# =========================================================================== runtime
@dataclass
class BoxReport:
    box: BoxSpec
    hostname: str
    steps: List[Tuple[str, str, str]] = field(default_factory=list)
    blockers: List[str] = field(default_factory=list)
    extra: List[str] = field(default_factory=list)
    access_key: str = ""     # for the handout; never rendered or stored

    def add(self, status: str, name: str, detail: str = "") -> None:
        self.steps.append((status, name, detail))

    def block(self, reason: str) -> None:
        self.blockers.append(reason)
        self.add("FAIL", "blocked", reason)

    @property
    def failed(self) -> bool:
        return any(status == "FAIL" for status, _, _ in self.steps)

    def render(self) -> str:
        lines = [f"== box {self.box.nn}  {self.box.ssh_label} -> {self.hostname} =="]
        for status, name, detail in self.steps:
            lines.append(f"  {status:<8} {name:<12} {detail}".rstrip())
        for block in self.extra:
            lines.extend("      " + row for row in block.splitlines())
        return "\n".join(lines)


@dataclass
class Facts:
    home: str = ""
    env_text: Optional[str] = None
    env_mode: Optional[int] = None
    access_key: str = ""
    health_version: Optional[str] = None
    code_version: Optional[str] = None
    env_pin: Optional[str] = None
    db_path: str = ""
    app: Optional[remote.AppClient] = None
    dest: Optional[Dict[str, Any]] = None
    cloudflared: Optional[str] = None
    # Set when the box's app serves HTTPS (SSL_CERTFILE): the name its
    # certificate is verified as, by lab5-setup and by the tunnel (originServerName).
    tls_name: str = ""


@dataclass
class Ctx:
    ws: Workshop
    state: StateStore
    keychain: Keychain
    redactor: Redactor
    out: Reporter
    connect: Callable[[BoxSpec, str], Any]
    https: Callable[[str, str, Dict[str, str]], Tuple[int, bytes]]
    resolve: Callable[[str], List[str]]
    passwords: Dict[str, str] = field(default_factory=dict)
    creds: Dict[str, str] = field(default_factory=dict)
    cloudflare: Optional[CloudflareAPI] = None
    zone_id: str = ""
    account_id: str = ""
    sleep: Callable[[float], None] = time.sleep
    app_wait_s: float = 120.0
    preflight_wait_s: float = 150.0
    force_restart: bool = False
    accounts: Optional[participants.Env] = None   # the participant-account plumbing (12.2)
    reissue: bool = False
    personas: List[Tuple[str, str]] = field(default_factory=list)   # 4.3: (victim|trusted, username) for the codes
    partial_cards: List[str] = field(default_factory=list)  # 4.3: cards without a locked-out persona's codes (4.4)
    now: Callable[[], float] = time.time
    cii_mint: Optional[Callable[[], Tuple[str, float]]] = None   # S16: mints the token up / cii-token push
    cii_token: Optional[Tuple[str, float]] = None                # this run's token and its expiry
    cii_error: Optional[Lab5Error] = None                        # this run's refused mint, never retried
    cii_lock: Any = field(default_factory=threading.Lock)

    def run_token(self) -> Tuple[str, float]:
        """The CII access token this run pushes and its expiry: minted once, on
        the first box that needs one (one of the API client's 6 an hour). A
        refused mint is not tried again by the other boxes: each gets the same
        refusal, so a run spends at most one token request."""
        with self.cii_lock:
            if self.cii_token is None:
                if self.cii_error is not None:
                    raise self.cii_error
                if self.cii_mint is None:
                    raise Lab5Error("internal error: this command does not mint CII tokens")
                try:
                    token, expires = self.cii_mint()
                except Lab5Error as exc:
                    self.cii_error = exc
                    raise
                self.redactor.add(token)
                self.cii_token = (token, expires)
            return self.cii_token


def lab5_values(ws: Workshop, box: BoxSpec, creds: Dict[str, str],
                cii_token: Optional[str] = None) -> Dict[str, Optional[str]]:
    """Every Lab 5 key `up` writes for this box (12.1); ``None`` removes one.
    The CII API client never goes to a box (spike S16): CII_ACCESS_TOKEN does,
    when given, and the client keys an older `up` wrote are removed."""
    host = ws.hostname(box)
    values: Dict[str, Optional[str]] = {"PUBLIC_BASE_URL": f"https://{host}", "DUO_ENABLED": "true"}
    values.update({key: creds[key] for key in DEFAULT_KEYCHAIN})
    values.update({key: None for key in CII_CLIENT_KEYS})
    if cii_token is not None:
        values["CII_ACCESS_TOKEN"] = cii_token
    values["IDENTITY_ALLOWED_USERS"] = ",".join(allowed_users(ws, box))
    values.update(ws.identity)
    values["HEC_HOST"] = host
    return values


def box_cii_token(env_text: Optional[str]) -> Tuple[Optional[str], Optional[float]]:
    """The CII access token in a box's .env, and when it expires (None when
    the token says nothing about it)."""
    token = envfile.get(envfile.split_lines(env_text or ""), "CII_ACCESS_TOKEN") or None
    return token, (cii.jwt_expiry(token) if token else None)


def utc_text(when: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(when))


def token_left(expires: Optional[float], now: float) -> str:
    if expires is None:
        return "no expiry written in it"
    when = utc_text(expires)
    hours = (expires - now) / 3600.0
    return f"expired {when}" if hours <= 0 else f"{hours:.1f} h left, until {when}"


def token_for_box(ctx: "Ctx", env_text: Optional[str]) -> Tuple[str, str]:
    """The CII access token `up` and `cii-token` write to a box, and what was
    done: the box's own while it has TOKEN_KEEP_S left, else this run's."""
    now = ctx.now()
    current, expires = box_cii_token(env_text)
    if current and expires is not None and expires - now >= TOKEN_KEEP_S:
        ctx.redactor.add(current)
        return current, f"kept the box's token ({token_left(expires, now)})"
    token, new_expires = ctx.run_token()
    why = "the box had none" if not current else f"the box's: {token_left(expires, now)}"
    return token, f"pushed this run's token ({token_left(new_expires, now)}; {why})"


def token_plan_row(ctx: "Ctx", current: Optional[str], expires: Optional[float]) -> Tuple[str, str, str]:
    """`check`: what `up` would do with the box's CII access token."""
    now = ctx.now()
    if current and expires is not None and expires - now >= TOKEN_KEEP_S:
        return "OK", "CII token", f"up keeps the box's token ({token_left(expires, now)})"
    have = "the box has none" if not current else f"the box's: {token_left(expires, now)}"
    return "PLAN", "CII token", (f"up pushes a CII access token ({have}); it mints one per run, of the API client's "
                                 f"{cii.TOKENS_PER_HOUR} an hour")


def token_status_row(ctx: "Ctx", env_text: Optional[str]) -> Tuple[str, str, str]:
    """`status`: will the box's gate be able to ask CII through the lab? With
    `room.lab_end` the token must outlast the lab's end plus LAB_END_MARGIN_S
    (FAIL otherwise); without it, WARN below TOKEN_WARN_S. Never the token."""
    now = ctx.now()
    current, expires = box_cii_token(env_text)
    if not current:
        if envfile.get(envfile.split_lines(env_text or ""), "CII_CLIENT_SECRET"):
            return "WARN", "CII token", (f"the box mints its own CII tokens (an older up): the room's boxes share the "
                                         f"API client's {cii.TOKENS_PER_HOUR} an hour; re-run up to push one")
        return "FAIL", "CII token", "the box has no CII access token, so its gate cannot ask CII: run cii-token"
    if expires is None:
        return "OK", "CII token", token_left(expires, now)
    if expires <= now:
        return "FAIL", "CII token", f"{token_left(expires, now)}: the gate cannot ask CII; run cii-token"
    lab_end = ctx.ws.lab_end
    if lab_end is not None:
        need = lab_end + LAB_END_MARGIN_S
        if expires < need:
            return "FAIL", "CII token", (f"{token_left(expires, now)}: expires before the lab ends plus 1 hour "
                                         f"(room.lab_end {utc_text(lab_end)}): run cii-token on the morning of the lab")
        return "OK", "CII token", f"{token_left(expires, now)}: lasts past the lab's end plus 1 hour ({utc_text(need)})"
    if expires - now < TOKEN_WARN_S:
        return "WARN", "CII token", f"{token_left(expires, now)}: less than a lab day; run cii-token before the lab"
    return "OK", "CII token", token_left(expires, now)


def _code_version(config_py: Optional[bytes]) -> Optional[str]:
    m = re.search(rb'app_version:\s*str\s*=\s*"([^"]+)"', config_py or b"")
    return m.group(1).decode() if m else None


def _db_path(checkout: str, env_lines: List[str]) -> str:
    url = envfile.get(env_lines, "DATABASE_URL") or "sqlite:///./medadvice.db"
    if not url.startswith("sqlite:///"):
        return ""
    path = url[len("sqlite:///"):]
    if path.startswith("/"):
        return path
    return f"{checkout}/{path[2:] if path.startswith('./') else path}"


def _settings_code(lines: Any) -> str:
    """The box's own SETTINGS_ACCESS_CODE (from its .env, read over SSH), else
    PSEUDOCO_SETTINGS_CODE from this shell; "" when neither is set. A 4.28.0+
    box with a code answers /api/hec/* only with it; it is never printed."""
    return (envfile.get(lines, "SETTINGS_ACCESS_CODE") or os.environ.get("PSEUDOCO_SETTINGS_CODE", "")).strip()


def inspect_box(ctx: Ctx, rem: Any, box: BoxSpec, rep: BoxReport, full: bool = True) -> Facts:
    """Read-only facts about one box. Anything that makes `up` unsafe is a
    blocker on the report; nothing here changes the box."""
    ws, facts = ctx.ws, Facts()
    facts.home = rem.run(["sh", "-c", 'printf %s "$HOME"']).out.strip() or f"/home/{box.user}"
    env_path = f"{box.checkout}/.env"
    raw = rem.read_file(env_path)
    if raw is None:
        rep.block(f"{env_path} not found (is `checkout` right for this box?)")
        return facts
    facts.env_text = envfile.decode(raw)
    facts.env_mode = rem.file_mode(env_path)
    lines = envfile.split_lines(facts.env_text)
    facts.access_key = envfile.get(lines, "ACCESS_KEY") or ""
    ctx.redactor.add(facts.access_key)
    settings_code = _settings_code(lines)
    ctx.redactor.add(settings_code)
    facts.env_pin = envfile.get(lines, "APP_VERSION")
    facts.db_path = _db_path(box.checkout, lines)
    facts.code_version = _code_version(rem.read_file(f"{box.checkout}/backend/config.py"))
    try:
        facts.tls_name = box_tls_name(box, lines)
    except Lab5Error as exc:
        rep.block(str(exc))
        return facts
    facts.app = remote.AppClient(rem, facts.access_key, box.app_port, settings_code=settings_code,
                                 tls_name=facts.tls_name)

    try:
        facts.health_version = str(facts.app.health().get("version") or "")
    except Lab5Error as exc:
        rep.block(f"the app does not answer /health on the box ({exc})")
        return facts
    need = ws.required_version
    if version_at_least(facts.health_version, need):
        rep.add("OK", "version", f"/health {facts.health_version} (code {facts.code_version or '?'}) >= {need}")
    else:
        why = ""
        if facts.code_version and version_at_least(facts.code_version, need):
            why = (f"; the code is {facts.code_version}, so the running app is stale or .env pins "
                   f"APP_VERSION={facts.env_pin}")
        rep.block(f"the box runs {facts.health_version or '?'}{why}. Lab 5 needs {need} or later, and "
                  f"`up` never upgrades code (I5): the Show template needs that release (12.6)")
    if not full:
        return facts

    if rem.run(["true"], sudo=True).rc != 0:
        rep.block(f"`sudo -n` does not work for {box.user}; Show boxes are expected to have passwordless sudo")
    facts.cloudflared = remote.find_cloudflared(rem)
    if not facts.cloudflared:
        rep.block("cloudflared is not installed; the Show template installs it, without a tunnel (12.6)")
    if rem.run(["systemctl", "cat", box.app_unit]).rc != 0:
        rep.block(f"systemd unit {box.app_unit} not found")

    try:
        dests = facts.app.destinations()
    except Lab5Error as exc:
        rep.block(f"cannot read HEC destinations through the Settings API ({exc})")
        return facts
    want = normalize_hec_url(ws.hec_url)
    matching = [d for d in dests if d.get("url") and normalize_hec_url(str(d["url"])) == want]
    if not matching:
        seen = ", ".join(sorted({str(d.get("url") or "(no url)") for d in dests})) or "none"
        rep.block(f"no HEC destination on the box sends to the room stack {ws.hec_url} (it has: {seen}); "
                  "`up` only merges the host into an existing destination, it never adds or repoints one")
    elif len(matching) > 1:
        rep.block("several HEC destinations send to the room stack ("
                  + ", ".join(str(d.get("id")) for d in matching) + "); keep one")
    else:
        facts.dest = matching[0]
        if not facts.dest.get("enabled"):
            rep.add("WARN", "HEC", f"destination {facts.dest.get('id')} is disabled")
        if ws.hec_token_item:
            token = ctx.keychain.get(ws.hec_token_item)
            box_last4 = str(facts.dest.get("token_last4") or "")
            if not token:
                rep.add("WARN", "HEC", f"Keychain item {ws.hec_token_item} is missing; token not compared")
            elif box_last4 != token[-4:]:
                rep.add("WARN", "HEC", f"destination token ends {box_last4 or '(none)'}, the room's HEC token "
                                       f"({ws.hec_token_item}) ends {token[-4:]}")
    return facts


def cloudflare_view(ctx: Ctx, box: BoxSpec, record: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only: what exists in Cloudflare for this box, and what `up` would do."""
    ws, cf = ctx.ws, ctx.cloudflare
    name, fqdn = ws.tunnel_name(box), ws.hostname(box)
    view: Dict[str, Any] = {"tunnel_id": "", "tunnel_action": "create", "dns_id": "",
                            "dns_action": "create", "conflicts": []}
    rec_t = record.get("tunnel") or {}
    if rec_t.get("id") and not rec_t.get("deleted"):
        if cf.get_tunnel(ctx.account_id, rec_t["id"]):
            view.update(tunnel_id=rec_t["id"], tunnel_action="reuse")
    if view["tunnel_action"] == "create":
        found = cf.find_tunnels(ctx.account_id, name)
        if found:
            view["conflicts"].append(
                f"tunnel {name} ({found[0].get('id')}) exists in Cloudflare but {ctx.state.dir} has no "
                "record of `up` creating it; delete it (Zero Trust > Networks > Tunnels) or restore the record")
    rec_d = record.get("dns") or {}
    if rec_d.get("id") and not rec_d.get("deleted"):
        current = cf.get_record(ctx.zone_id, rec_d["id"])
        if current:
            target = f"{view['tunnel_id']}.cfargotunnel.com"
            ok = view["tunnel_id"] and current.get("content") == target and current.get("proxied")
            view.update(dns_id=rec_d["id"], dns_action="ok" if ok else "update")
    if view["dns_action"] == "create":
        found = cf.find_records(ctx.zone_id, fqdn)
        if found:
            view["conflicts"].append(
                f"DNS record {fqdn} exists but {ctx.state.dir} has no record of `up` creating it; "
                "delete it in the dashboard or restore the record")
    return view


def check_box(ctx: Ctx, box: BoxSpec) -> BoxReport:
    """`check`: everything `up` would read and decide, changing nothing."""
    ws = ctx.ws
    rep = BoxReport(box, ws.hostname(box))
    record = ctx.state.load_box(box.nn)
    try:
        rem = ctx.connect(box, ctx.passwords.get(box.nn, ""))
    except Lab5Error as exc:
        rep.add("FAIL", "ssh", str(exc))
        return rep
    try:
        for note in getattr(rem, "notes", []):
            rep.add("OK", "host key", note)
        facts = inspect_box(ctx, rem, box, rep)
        if facts.env_text is not None:
            current, expires = box_cii_token(facts.env_text)
            plan = envfile.plan_up(facts.env_text, lab5_values(ws, box, ctx.creds, current))
            if plan.changed:
                rep.add("PLAN", ".env", f"{len(plan.changes)} Lab 5 change(s) below; every other line stays byte-for-byte")
                rep.extra.append(plan.diff(f"{box.checkout}/.env"))
            else:
                rep.add("OK", ".env", "the Lab 5 keys already match workshop.yaml")
            rep.add(*token_plan_row(ctx, current, expires))
        if facts.dest:
            old = facts.dest.get("host")
            if old == rep.hostname:
                rep.add("OK", "HEC host", f"destination {facts.dest.get('id')} already stamps {old}")
            else:
                rep.add("PLAN", "HEC host", f"destination {facts.dest.get('id')}: host {old!r} -> "
                                            f"{rep.hostname!r}; every other field stays as it is")
        rep.add("PLAN", "backup", f".env and {facts.db_path or 'medadvice.db'} -> "
                                  f"{facts.home}/.pseudoco-lab5/backups/{ws.name}-<UTC stamp>/")
        view = cloudflare_view(ctx, box, record)
        for conflict in view["conflicts"]:
            rep.block(conflict)
        service, origin_request = tunnel_origin(box, facts)
        rep.add("PLAN" if view["tunnel_action"] == "create" else "OK", "tunnel",
                f"{view['tunnel_action']} {ws.tunnel_name(box)} -> {service}"
                + (f" (originServerName {origin_request['originServerName']})" if origin_request else ""))
        rep.add("PLAN" if view["dns_action"] != "ok" else "OK", "dns",
                f"{view['dns_action']} proxied CNAME {rep.hostname}")
        if facts.cloudflared:
            present = remote.connector_present(rem)
            rep.add("OK" if present else "PLAN", "connector",
                    f"{remote.UNIT_NAME} {'installed' if present else 'to install'} ({facts.cloudflared})")
        if rep.blockers:
            rep.add("FAIL", "verdict", "not ready: " + "; ".join(rep.blockers))
        else:
            rep.add("OK", "verdict", "ready, nothing to upgrade")
    except Lab5Error as exc:
        rep.add("FAIL", "check", str(exc))
    finally:
        rem.close()
    return rep


# =========================================================================== up
def new_record(ws: Workshop, box: BoxSpec) -> Dict[str, Any]:
    return {"workshop": ws.name, "instance": box.instance, "hostname": ws.hostname(box),
            "tunnel_name": ws.tunnel_name(box), "created_at": utc_now(), "backups": [], "history": []}


def make_backup(ctx: Ctx, rem: Any, box: BoxSpec, facts: Facts, rep: BoxReport) -> Dict[str, str]:
    # Unique per run, created with mkdir (not -p) so an existing backup is never reused.
    bdir = f"{facts.home}/.pseudoco-lab5/backups/{ctx.ws.name}-{utc_stamp()}-{secrets.token_hex(3)}"
    rem.run(["sh", "-c", 'umask 077 && mkdir -p "$(dirname "$1")" && mkdir "$1"', "lab5-mkdir", bdir], check=True)
    rem.write_file_atomic(f"{bdir}/.env", envfile.encode(facts.env_text or ""), 0o600)
    backup = {"at": utc_now(), "dir": bdir, "env": f"{bdir}/.env", "db": ""}
    if facts.db_path and rem.file_mode(facts.db_path) is not None:
        argv, script = remote.backup_db_command(facts.db_path, f"{bdir}/medadvice.db")
        res = rem.run(argv, stdin=script)
        if res.rc != 0:
            raise Lab5Error(f"backing up {facts.db_path} failed: {res.err.strip()[-200:]}")
        backup["db"] = f"{bdir}/medadvice.db"
    else:
        rep.add("WARN", "backup", f"no database at {facts.db_path or '(DATABASE_URL is not sqlite)'}")
    rep.add("CHANGED", "backup", f".env{' + ' + Path(facts.db_path).name if backup['db'] else ''} -> {bdir}/")
    return backup


def _write_env(rem: Any, box: BoxSpec, facts: Facts, new_text: str) -> None:
    env_path = f"{box.checkout}/.env"
    current = rem.read_file(env_path)
    if current is None or envfile.decode(current) != facts.env_text:
        raise Lab5Error(f"{env_path} changed on the box while lab5-setup was running; nothing written, re-run")
    rem.write_file_atomic(env_path, envfile.encode(new_text), facts.env_mode or 0o600)


def allowed_on(text: Optional[str]) -> List[str]:
    """The usernames a .env's IDENTITY_ALLOWED_USERS admits."""
    value = envfile.get(envfile.split_lines(text or ""), "IDENTITY_ALLOWED_USERS") or ""
    return sorted({name.strip().lower() for name in value.split(",") if name.strip()})


def apply_env(ctx: Ctx, rem: Any, box: BoxSpec, facts: Facts, record: Dict[str, Any],
              backup: Dict[str, str], rep: BoxReport) -> Optional[str]:
    """Merge the Lab 5 keys. Returns the text written, or None if .env
    already matched.

    Before anything is written, the record's ``serves`` (every username the
    box's app may admit: victim_clashes reads it) gains this run's allowlist:
    until the app restarts on the new .env, it may admit either. up_box
    narrows it once the app runs the .env on disk."""
    token, token_note = token_for_box(ctx, facts.env_text)     # may mint: before anything is written
    plan = envfile.plan_up(facts.env_text or "", lab5_values(ctx.ws, box, ctx.creds, token))
    rep.add("OK" if token_note.startswith("kept") else "CHANGED", "CII token", token_note)
    env_rec = record.get("env") or {}
    live = bool(env_rec.get("baseline")) and not env_rec.get("reverted")
    serves = env_rec.get("serves") if live else None
    before = serves if isinstance(serves, list) else allowed_on(facts.env_text)
    if not live:
        # The baseline is the box BEFORE the first `up`; a re-run keeps it.
        record["env"] = {"baseline": envfile.baseline_of(facts.env_text or ""),
                         "baseline_backup": backup["env"], "recorded_at": utc_now(), "reverted": False}
    record["env"]["serves"] = sorted(set(before) | set(allowed_on(plan.new_text)))
    ctx.state.save_box(box.nn, record)
    if not plan.changed:
        rep.add("OK", ".env", "the Lab 5 keys already match workshop.yaml")
        return None
    _write_env(rem, box, facts, plan.new_text)
    rep.add("CHANGED", ".env", ", ".join(f"{c.action} {c.key}" for c in plan.changes)
            + "; every other line unchanged")
    return plan.new_text


def roll_back_env(ctx: Ctx, rem: Any, box: BoxSpec, facts: Facts, written: str,
                  backup: Dict[str, str], rep: BoxReport, why: str) -> None:
    """The app did not come back after `up` changed .env: put this run's
    starting .env back and restart once more, so Labs 0-4 keep working. The
    box is reported FAIL either way; a rollback that cannot finish raises."""
    env_path = f"{box.checkout}/.env"
    rep.add("FAIL", "restart", why)
    current = rem.read_file(env_path)
    if current is None or envfile.decode(current) != written:
        raise Lab5Error(f"{env_path} changed after lab5-setup wrote it, so it was not rolled back; "
                        f"`down --only {box.instance}` puts the pre-Lab-5 .env back")
    rem.write_file_atomic(env_path, envfile.encode(facts.env_text or ""), facts.env_mode or 0o600)
    rep.add("CHANGED", ".env", f"rolled back to the .env this run started from (backup {backup['env']})")
    try:
        restart_app(ctx, rem, box, facts.app, rep)
    except Lab5Error as exc:
        raise Lab5Error(f"the app does not answer even with the previous .env ({exc}); "
                        f"`down --only {box.instance}` puts the pre-Lab-5 .env back")
    rep.add("FAIL", "up", "the app did not start with the Lab 5 keys, so they were rolled back and it runs "
                          f"as before this run; check workshop.yaml and `journalctl -u {box.app_unit}` on "
                          "the box, then re-run up")


def box_tls_name(box: BoxSpec, lines: List[str]) -> str:
    """"" when the box's app serves plain http. When its .env sets SSL_CERTFILE
    (4.42.0+, docs/identity.md "A Show box without a tunnel"): the name to
    verify its certificate as, SSL_SERVER_NAME or else the box's own DNS name,
    which a Show box's *.splunk.show certificate covers."""
    if not (envfile.get(lines, "SSL_CERTFILE") or "").strip():
        return ""
    explicit = (envfile.get(lines, "SSL_SERVER_NAME") or "").strip().lower()
    if explicit:
        return explicit
    host = box.host.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise Lab5Error(f"the app serves https (SSL_CERTFILE) but the box's host {host} is an IP address, "
                    "which its certificate cannot name: set SSL_SERVER_NAME in the box's .env, or use "
                    "the box's DNS name in workshop.yaml")


def tunnel_origin(box: BoxSpec, facts: "Facts") -> Tuple[str, Dict[str, Any]]:
    """The tunnel's origin in the scheme the box's app serves: http, or https
    with originServerName so cloudflared verifies the certificate by its own
    name (never noTLSVerify)."""
    if facts.tls_name:
        return f"https://localhost:{box.app_port}", {"originServerName": facts.tls_name}
    return f"http://localhost:{box.app_port}", {}


def _ingress_ok(ingress: List[Dict[str, Any]], hostname: str, service: str,
                origin_request: Optional[Dict[str, Any]] = None) -> bool:
    return (len(ingress) >= 2 and ingress[0].get("hostname") == hostname
            and ingress[0].get("service") == service
            and dict(ingress[0].get("originRequest") or {}) == dict(origin_request or {})
            and "hostname" not in ingress[-1])


def apply_tunnel(ctx: Ctx, rem: Any, box: BoxSpec, facts: Facts, record: Dict[str, Any],
                 view: Dict[str, Any], rep: BoxReport) -> None:
    ws, cf = ctx.ws, ctx.cloudflare
    name, fqdn = ws.tunnel_name(box), ws.hostname(box)
    tunnel_id = view["tunnel_id"]
    if tunnel_id:
        rep.add("OK", "tunnel", f"{name} ({tunnel_id})")
    else:
        tunnel_id = cf.create_tunnel(ctx.account_id, name)
        record["tunnel"] = {"id": tunnel_id, "name": name, "created_at": utc_now(), "deleted": False}
        ctx.state.save_box(box.nn, record)       # recorded before anything else can fail
        rep.add("CHANGED", "tunnel", f"created {name} ({tunnel_id})")
    service, origin_request = tunnel_origin(box, facts)
    shown = f"{fqdn} -> {service}" + (f" (originServerName {facts.tls_name})" if facts.tls_name else "")
    if _ingress_ok(cf.tunnel_ingress(ctx.account_id, tunnel_id), fqdn, service, origin_request):
        rep.add("OK", "ingress", shown)
    else:
        cf.set_tunnel_ingress(ctx.account_id, tunnel_id, fqdn, service, origin_request)
        rep.add("CHANGED", "ingress", shown)
    token = cf.tunnel_token(ctx.account_id, tunnel_id)
    ctx.redactor.add(token)
    changed = remote.connector_install(rem, facts.cloudflared or "/usr/bin/cloudflared", ws.name, box.nn,
                                       name, token, ws.tunnel_protocol)
    record["connector"] = {"unit": remote.UNIT_NAME, "token_file": remote.TOKEN_ENV_PATH, "installed": True}
    ctx.state.save_box(box.nn, record)
    rep.add("CHANGED" if changed else "OK", "connector",
            f"{remote.UNIT_NAME} active" + (f" ({', '.join(changed)})" if changed else ""))
    target = f"{tunnel_id}.cfargotunnel.com"
    if view["dns_id"] and view["dns_action"] == "ok":
        rep.add("OK", "dns", f"{fqdn} -> {target} (proxied)")
    elif view["dns_id"]:
        cf.update_cname(ctx.zone_id, view["dns_id"], target)
        rep.add("CHANGED", "dns", f"{fqdn} -> {target} (proxied)")
    else:
        record_id = cf.create_cname(ctx.zone_id, fqdn, target, f"lab5-setup workshop={ws.name} box={box.nn}")
        record["dns"] = {"id": record_id, "name": fqdn, "created_at": utc_now(), "deleted": False}
        ctx.state.save_box(box.nn, record)
        rep.add("CHANGED", "dns", f"created {fqdn} -> {target} (proxied)")


def apply_hec_host(ctx: Ctx, box: BoxSpec, facts: Facts, record: Dict[str, Any], rep: BoxReport) -> bool:
    dest, app, want = facts.dest or {}, facts.app, rep.hostname
    dest_id, old = str(dest.get("id")), dest.get("host")
    hec = record.get("hec") or {}
    if not hec.get("destination_id") or hec.get("reverted"):
        record["hec"] = {"destination_id": dest_id, "prior_host": old, "set_host": want, "reverted": False}
        ctx.state.save_box(box.nn, record)
    if old == want:
        rep.add("OK", "HEC host", f"destination {dest_id} already stamps {want}")
        return False
    app.set_destination_host(dest_id, want)
    after = app.destination(dest_id)
    drift = sorted(k for k in set(dest) | set(after) if k != "host" and dest.get(k) != after.get(k))
    if after.get("host") != want:
        raise Lab5Error(f"destination {dest_id} did not take the new host")
    if drift:
        rep.add("FAIL", "HEC host", f"destination {dest_id}: fields other than host changed: {', '.join(drift)}")
    else:
        rep.add("CHANGED", "HEC host", f"destination {dest_id}: {old!r} -> {want!r}; every other field unchanged")
    return True


def restart_app(ctx: Ctx, rem: Any, box: BoxSpec, app: remote.AppClient, rep: BoxReport) -> None:
    rem.run(["systemctl", "restart", box.app_unit], sudo=True, check=True)
    deadline = time.monotonic() + ctx.app_wait_s
    while True:
        try:
            version = app.health().get("version")
            rep.add("CHANGED", "restart", f"{box.app_unit} restarted; local /health {version}")
            return
        except Lab5Error:
            if time.monotonic() >= deadline:
                raise Lab5Error(f"{box.app_unit} did not answer /health within {int(ctx.app_wait_s)} s "
                                "of the restart; see `journalctl -u` on the box")
            ctx.sleep(2.0)


def _preflight_once(ctx: Ctx, box: BoxSpec, host: str, key: Optional[str]) -> List[Tuple[str, str, str]]:
    need = ctx.ws.required_version
    try:
        addrs = ctx.resolve(host)
    except OSError:
        addrs = []
    if not addrs:
        return [("FAIL", "dns", f"{host} does not resolve from this Mac yet")]
    rows = [("OK", "dns", f"{host} -> {', '.join(addrs[:2])}")]
    try:
        status, body = ctx.https("GET", f"https://{host}/health", {})
        version = str(json.loads(body or b"{}").get("version") or "") if status == 200 else ""
        if status != 200:
            rows.append(("FAIL", "https", f"https://{host}/health: HTTP {status}"))
        elif not version_at_least(version, need):
            rows.append(("FAIL", "https", f"/health reports {version or '?'}, below {need}: "
                                          f"the Show template needs {need} or later (12.6)"))
        else:
            rows.append(("OK", "https", f"https://{host}/health {version}"))
    except (Lab5Error, ValueError) as exc:
        rows.append(("FAIL", "https", f"https://{host}/health: {exc}"))
        return rows
    if key is None:
        rows.append(("SKIP", "duo_signin", "needs the box's ACCESS_KEY (SSH was not available)"))
        return rows
    try:
        status, body = ctx.https("GET", f"https://{host}/api/server-info",
                                 {"X-Access-Key": key} if key else {})
        gate = (json.loads(body or b"{}").get("gated") or {}).get("duo_signin") if status == 200 else None
        if status != 200:
            rows.append(("FAIL", "duo_signin", f"/api/server-info: HTTP {status}"))
        elif gate is None:
            rows.append(("FAIL", "duo_signin", f"/api/server-info has no gated.duo_signin: this release has "
                                               f"no Duo sign-in; the Show template needs {need} (12.6)"))
        elif not gate.get("enabled"):
            rows.append(("FAIL", "duo_signin", f"gated: {gate.get('reason') or 'no reason given'}"))
        else:
            rows.append(("OK", "duo_signin", "not gated"))
    except (Lab5Error, ValueError) as exc:
        rows.append(("FAIL", "duo_signin", f"/api/server-info: {exc}"))
    return rows


def preflight(ctx: Ctx, box: BoxSpec, key: Optional[str], rep: BoxReport, wait: bool) -> None:
    """12.3 preflight, through the public name: DNS resolves, https /health
    is at least the required release, and gated.duo_signin is enabled."""
    deadline = time.monotonic() + (ctx.preflight_wait_s if wait else 0)
    while True:
        rows = _preflight_once(ctx, box, rep.hostname, key)
        if all(status != "FAIL" for status, _, _ in rows) or time.monotonic() >= deadline:
            break
        ctx.sleep(5.0)
    for row in rows:
        rep.add(*row)


def _get_json(ctx: Ctx, host: str, path: str, key: str) -> Dict[str, Any]:
    status, body = ctx.https("GET", f"https://{host}{path}", {"X-Access-Key": key} if key else {})
    if status != 200:
        raise Lab5Error(f"{path}: HTTP {status}")
    doc = json.loads(body or b"{}")
    if not isinstance(doc, dict):
        raise Lab5Error(f"{path}: not a JSON object")
    return doc


def toggles_row(ctx: Ctx, host: str, key: Optional[str], reachable: bool) -> Tuple[str, str, str]:
    """`status` (T-0): the two box states Lab 5 needs, read through the
    public name with the box's ACCESS_KEY, as the Demo Controls page reads
    them. Trigger Demo Incident off (GET /api/incident/status: its synthetic
    incident would crowd the room stack), and Cisco AI Defense configured
    (GET /api/settings/integrations: its Enabled switch on and an inspection
    key present, which is what the app's client checks; the spray's AI
    Defense blocks are what the Lab 5 join finds, claim 3). Both are GETs
    that change nothing, and the integrations answer reports a key's
    presence, never its value. The per-chat Cisco AI Defense toggle lives
    in each browser (it starts off on a new origin), so no box can say."""
    if key is None:
        return "SKIP", "toggles", "needs the box's ACCESS_KEY (SSH was not available)"
    if not reachable:
        return "SKIP", "toggles", f"https://{host} does not answer (see the dns and https rows)"
    problems: List[str] = []
    try:
        incident = _get_json(ctx, host, "/api/incident/status", key)
        if incident.get("active"):
            left = incident.get("remaining_s")
            problems.append("Trigger Demo Incident is running" + (f" ({left} s left)" if isinstance(left, int) else "")
                            + ": turn it off in the instance's Demo Controls (its synthetic incident would crowd "
                            "the room stack)")
        cards = _get_json(ctx, host, "/api/settings/integrations", key).get("integrations")
        card = cards.get("ai_defense") if isinstance(cards, dict) else None
        fields = {str(f.get("key")): f for f in (card if isinstance(card, list) else []) if isinstance(f, dict)}
        if not fields:
            raise Lab5Error("/api/settings/integrations has no Cisco AI Defense card")
        missing = []
        if str((fields.get("enabled") or {}).get("value")).lower() != "true":
            missing.append("its Enabled switch is off")
        if not (fields.get("api_key") or {}).get("present"):
            missing.append("it has no inspection API key")
        if missing:
            problems.append(f"Cisco AI Defense is not configured on the box ({' and '.join(missing)}): set it on the "
                            "Settings page's Cisco AI Defense card; without it the spray makes no AI Defense blocks "
                            "for the Lab 5 join (claim 3)")
    except (Lab5Error, ValueError, http.client.HTTPException) as exc:
        return "FAIL", "toggles", f"cannot read the box's Demo Controls state ({exc})"
    if problems:
        return "FAIL", "toggles", "; ".join(problems)
    return "OK", "toggles", "Trigger Demo Incident off; Cisco AI Defense configured (Enabled, inspection key set)"


def up_box(ctx: Ctx, box: BoxSpec) -> BoxReport:
    ws = ctx.ws
    rep = BoxReport(box, ws.hostname(box))
    record = ctx.state.load_box(box.nn) or new_record(ws, box)
    record["ssh"] = {"host": box.host, "port": box.port, "user": box.user}
    try:
        rem = ctx.connect(box, ctx.passwords.get(box.nn, ""))
    except Lab5Error as exc:
        rep.add("FAIL", "ssh", str(exc))
        return rep
    try:
        for note in getattr(rem, "notes", []):
            rep.add("OK", "host key", note)
        facts = inspect_box(ctx, rem, box, rep)
        rep.access_key = facts.access_key
        env_rec = record.get("env") or {}
        if facts.env_text is not None and facts.health_version is None and env_rec and not env_rec.get("reverted"):
            rep.add("WARN", "hint", f"this box's .env holds the Lab 5 keys from an earlier up: "
                                    f"`down --only {box.instance}` puts the pre-Lab-5 .env back and restarts the app")
        view = cloudflare_view(ctx, box, record) if not rep.blockers else {"conflicts": []}
        for conflict in view["conflicts"]:
            rep.block(conflict)
        if rep.blockers:
            rep.add("FAIL", "up", "refused before changing anything on this box")
            return rep
        backup = make_backup(ctx, rem, box, facts, rep)
        record.setdefault("backups", []).append(backup)
        ctx.state.save_box(box.nn, record)
        written = apply_env(ctx, rem, box, facts, record, backup, rep)
        if written is not None:
            record["restart_pending"] = True      # survives a failure below: the next run restarts
            ctx.state.save_box(box.nn, record)
        apply_tunnel(ctx, rem, box, facts, record, view, rep)
        apply_hec_host(ctx, box, facts, record, rep)
        if record.get("restart_pending") or ctx.force_restart:
            try:
                restart_app(ctx, rem, box, facts.app, rep)
            except Lab5Error as exc:
                if written is None:
                    raise
                roll_back_env(ctx, rem, box, facts, written, backup, rep, str(exc))
                record["restart_pending"] = False      # it runs the .env on disk again
                record["env"]["serves"] = allowed_on(facts.env_text)    # the .env this run started from
                ctx.state.save_box(box.nn, record)
                return rep
            record["restart_pending"] = False
            ctx.state.save_box(box.nn, record)
        else:
            rep.add("OK", "restart", "not needed: .env unchanged (--restart forces one)")
        # The app runs the .env on disk now, and admits exactly its allowlist.
        record["env"]["serves"] = allowed_on(written if written is not None else facts.env_text)
        ctx.state.save_box(box.nn, record)
        preflight(ctx, box, facts.access_key, rep, wait=True)
    except Lab5Error as exc:
        rep.add("FAIL", "up", str(exc))
    finally:
        rem.close()
        if record.get("tunnel") or record.get("env") or record.get("backups"):
            if not rep.failed:
                record.pop("revert_pending", None)     # the box is a Lab 5 box again, on purpose
            record.setdefault("history", []).append({"at": utc_now(), "command": "up", "ok": not rep.failed})
            ctx.state.save_box(box.nn, record)
    return rep


# =========================================================================== cii-token
def token_box(ctx: Ctx, box: BoxSpec) -> BoxReport:
    """`cii-token` (lab-day morning): a CII access token that lasts the lab on
    this box, then a restart so the app reads it. Only CII_ACCESS_TOKEN
    changes (and API client keys an older `up` left are removed); a box with
    TOKEN_KEEP_S left keeps its token and is not restarted. A box `up` has not
    set up is refused."""
    ws = ctx.ws
    rep = BoxReport(box, ws.hostname(box))
    record = ctx.state.load_box(box.nn)
    env_rec = record.get("env") or {}
    if not env_rec.get("baseline") or env_rec.get("reverted"):
        rep.add("FAIL", "cii-token", "this box has no Lab 5 keys from up: run up")
        return rep
    try:
        rem = ctx.connect(box, ctx.passwords.get(box.nn, ""))
    except Lab5Error as exc:
        rep.add("FAIL", "ssh", str(exc))
        return rep
    try:
        facts = inspect_box(ctx, rem, box, rep, full=False)
        if facts.env_text is None or rep.blockers:
            rep.add("FAIL", "cii-token", "refused: " + ("; ".join(rep.blockers) or "no .env on the box"))
            return rep
        token, note = token_for_box(ctx, facts.env_text)
        values: Dict[str, Optional[str]] = {key: None for key in CII_CLIENT_KEYS}
        values["CII_ACCESS_TOKEN"] = token
        plan = envfile.plan_up(facts.env_text, values)
        if not plan.changed:
            rep.add("OK", "CII token", note)
            return rep
        backup = make_backup(ctx, rem, box, facts, rep)
        record.setdefault("backups", []).append(backup)
        ctx.state.save_box(box.nn, record)
        _write_env(rem, box, facts, plan.new_text)
        rep.add("CHANGED", "CII token", note)
        try:
            restart_app(ctx, rem, box, facts.app, rep)
        except Lab5Error as exc:
            roll_back_env(ctx, rem, box, facts, plan.new_text, backup, rep, str(exc))
    except Lab5Error as exc:
        rep.add("FAIL", "cii-token", str(exc))
    finally:
        rem.close()
        record.setdefault("history", []).append({"at": utc_now(), "command": "cii-token", "ok": not rep.failed})
        ctx.state.save_box(box.nn, record)
    return rep


# =========================================================================== status
def status_box(ctx: Ctx, box: BoxSpec) -> BoxReport:
    ws, cf = ctx.ws, ctx.cloudflare
    rep = BoxReport(box, ws.hostname(box))
    record = ctx.state.load_box(box.nn)
    rec_t, rec_d = record.get("tunnel") or {}, record.get("dns") or {}
    if record.get("revert_pending"):
        rep.add("FAIL", "down", f"an earlier down could not revert this box ({record['revert_pending'].get('since')}): "
                                f"its .env may still hold the Lab 5 credentials; re-run `down --only {box.instance}`")
    if rec_t.get("id") and not rec_t.get("deleted"):
        tunnel = cf.get_tunnel(ctx.account_id, rec_t["id"])
        state = (tunnel or {}).get("status") or "missing"
        rep.add("OK" if state == "healthy" else "FAIL", "tunnel", f"{rec_t.get('name')} ({rec_t['id']}): {state}")
    elif rec_t.get("deleted"):
        rep.add("FAIL", "tunnel", f"{rec_t.get('name')} was deleted by down ({rec_t.get('deleted_at')}); "
                                  "up sets the box up again")
    else:
        rep.add("FAIL", "tunnel", "no tunnel recorded for this box (run up)")
    if rec_d.get("id") and not rec_d.get("deleted"):
        dns = cf.get_record(ctx.zone_id, rec_d["id"])
        ok = dns and dns.get("content") == f"{rec_t.get('id')}.cfargotunnel.com" and dns.get("proxied")
        rep.add("OK" if ok else "FAIL", "dns record", f"{rep.hostname} -> {(dns or {}).get('content', 'missing')}")
    key: Optional[str] = None
    try:
        rem = ctx.connect(box, ctx.passwords.get(box.nn, ""))
    except Lab5Error as exc:
        rep.add("WARN", "ssh", str(exc))
        rem = None
    if rem is not None:
        try:
            facts = inspect_box(ctx, rem, box, rep, full=False)
            key = facts.access_key
            if facts.env_text is not None:
                current, _expires = box_cii_token(facts.env_text)
                plan = envfile.plan_up(facts.env_text, lab5_values(ws, box, ctx.creds, current))
                rep.add("WARN" if plan.changed else "OK", ".env",
                        f"{len(plan.changes)} Lab 5 key(s) differ from workshop.yaml (re-run up)"
                        if plan.changed else "the Lab 5 keys match workshop.yaml")
                rep.add(*token_status_row(ctx, facts.env_text))
            active = rem.run(["systemctl", "is-active", remote.UNIT_NAME]).out.strip()
            rep.add("OK" if active == "active" else "FAIL", "connector", f"{remote.UNIT_NAME}: {active or 'unknown'}")
            dests = facts.app.destinations() if facts.app and facts.health_version else []
            hosts = [str(d.get("host")) for d in dests
                     if d.get("url") and normalize_hec_url(str(d["url"])) == normalize_hec_url(ws.hec_url)]
            rep.add("OK" if hosts == [rep.hostname] else "WARN", "HEC host", ", ".join(hosts) or "no room destination")
            v_status, v_detail = victim_blocked(ctx, box, rem)
            rep.add(v_status, "victim", v_detail)
            c_status, c_detail = controls_allowed(ctx, box, rem)
            rep.add(c_status, "controls", c_detail)
        except Lab5Error as exc:
            rep.add("FAIL", "status", str(exc))
        finally:
            rem.close()
    preflight(ctx, box, key, rep, wait=False)
    reachable = not any(status == "FAIL" and name in ("dns", "https") for status, name, _ in rep.steps)
    rep.add(*toggles_row(ctx, rep.hostname, key, reachable))
    return rep


# =========================================================================== down
def _no_record_baseline(text: str) -> Dict[str, Dict[str, object]]:
    """No record of `up`: keep a Lab 5 key that is absent or empty (the 12.6
    template state) and remove one that holds a value."""
    lines = envfile.split_lines(text)
    out: Dict[str, Dict[str, object]] = {}
    for key in envfile.LAB5_KEYS:
        live = [line for line in lines if envfile.key_of(line) == key]
        out[key] = ({"present": True, "line": live[0]} if live and not envfile.value_of(live[0])
                    else {"present": False})
    return out


def _holds_lab5_secret(text: str) -> bool:
    lines = envfile.split_lines(text)
    return any(envfile.get(lines, key) for key in SECRET_KEYS)


def down_box(ctx: Ctx, box: BoxSpec) -> BoxReport:
    ws, cf = ctx.ws, ctx.cloudflare
    rep = BoxReport(box, ws.hostname(box))
    record = ctx.state.load_box(box.nn)
    had_record = bool(record)
    if record.get("revert_pending"):
        rep.add("OK", "retry", f"finishing the revert an earlier down could not ({record['revert_pending'].get('since')})")
    box_done = False
    try:
        rem = ctx.connect(box, ctx.passwords.get(box.nn, ""))
    except Lab5Error as exc:
        rep.add("FAIL", "ssh", f"{exc}. Nothing on the box was reverted: its .env still holds the Lab 5 keys "
                               "and credentials, and its HEC host and connector are unchanged")
        rem = None
    if rem is not None:
        first = len(rep.steps)
        try:
            _down_on_box(ctx, rem, box, record, rep)
            box_done = not any(status == "FAIL" for status, _, _ in rep.steps[first:])
        except Lab5Error as exc:
            rep.add("FAIL", "box", str(exc))
        finally:
            rem.close()
    if not box_done:
        rep.add("FAIL", "re-run", f"the box is not reverted: re-run `down --only {box.instance}` once it is "
                                  "reachable (if Show has destroyed it, nothing is left on it to revert)")
    if had_record:
        if box_done:
            record.pop("revert_pending", None)
        else:
            record.setdefault("revert_pending", {"since": utc_now()})   # status and the next down say so
        ctx.state.save_box(box.nn, record)
    rec_d = record.get("dns") or {}
    if rec_d.get("id") and not rec_d.get("deleted"):
        gone = cf.delete_record(ctx.zone_id, rec_d["id"])
        rec_d.update(deleted=True, deleted_at=utc_now())
        ctx.state.save_box(box.nn, record)
        rep.add("CHANGED" if gone else "OK", "dns", f"{rec_d.get('name')} {'deleted' if gone else 'already gone'}")
    else:
        rep.add("OK", "dns", "nothing recorded to delete" if not rec_d else "already deleted")
    rec_t = record.get("tunnel") or {}
    if rec_t.get("id") and not rec_t.get("deleted"):
        gone = cf.delete_tunnel(ctx.account_id, rec_t["id"])
        rec_t.update(deleted=True, deleted_at=utc_now())
        ctx.state.save_box(box.nn, record)
        rep.add("CHANGED" if gone else "OK", "tunnel", f"{rec_t.get('name')} {'deleted' if gone else 'already gone'}")
    else:
        rep.add("OK", "tunnel", "nothing recorded to delete" if not rec_t else "already deleted")
    if had_record:
        record.setdefault("history", []).append({"at": utc_now(), "command": "down", "ok": not rep.failed})
        ctx.state.save_box(box.nn, record)
    return rep


def _down_on_box(ctx: Ctx, rem: Any, box: BoxSpec, record: Dict[str, Any], rep: BoxReport) -> None:
    removed = remote.connector_remove(rem)
    rep.add("CHANGED" if removed else "OK", "connector",
            f"removed {' and '.join(removed)}" if removed else "not installed")
    if record.get("connector"):
        record["connector"]["installed"] = False
    env_path = f"{box.checkout}/.env"
    raw = rem.read_file(env_path)
    facts = Facts(env_text=envfile.decode(raw) if raw is not None else None, env_mode=rem.file_mode(env_path))
    env_rec = record.get("env") or {}
    env_changed = False
    env_now: Optional[str] = None          # the .env on the box once this is done
    if facts.env_text is None:
        rep.add("WARN", ".env", f"{env_path} not found")
    else:
        baseline = env_rec.get("baseline") or _no_record_baseline(facts.env_text)
        backup_text = None
        if any(entry.get("secret") for entry in baseline.values()) and env_rec.get("baseline_backup"):
            data = rem.read_file(env_rec["baseline_backup"])
            backup_text = envfile.decode(data) if data is not None else None
        plan = envfile.plan_revert(facts.env_text, baseline, backup_text)
        env_now = plan.new_text if plan.changed else facts.env_text
        for warning in plan.warnings:
            rep.add("WARN", ".env", warning)
        if plan.changed:
            if isinstance(env_rec.get("serves"), list):
                # Until the app restarts on the reverted .env it may admit either allowlist.
                env_rec["serves"] = sorted(set(env_rec["serves"]) | set(allowed_on(env_now)))
                ctx.state.save_box(box.nn, record)
            _write_env(rem, box, facts, plan.new_text)
            env_changed = True
            if record:
                record["restart_pending"] = True
                ctx.state.save_box(box.nn, record)
            rep.add("CHANGED", ".env", "reverted " + ", ".join(sorted({c.key for c in plan.changes}))
                    + ("" if env_rec else " (no record of up: Lab 5 keys holding a value were removed)"))
        else:
            rep.add("OK", ".env", "the Lab 5 keys are already reverted")
        if env_rec:
            env_rec["reverted"] = True
            ctx.state.save_box(box.nn, record)
    env_lines = envfile.split_lines(facts.env_text or "")
    key = envfile.get(env_lines, "ACCESS_KEY") or ""
    ctx.redactor.add(key)
    settings_code = _settings_code(env_lines)
    ctx.redactor.add(settings_code)
    try:
        tls_name = box_tls_name(box, env_lines)
    except Lab5Error as exc:
        rep.add("WARN", "https", str(exc))
        tls_name = ""
    app = remote.AppClient(rem, key, box.app_port, settings_code=settings_code, tls_name=tls_name)
    scrubbed = []
    for backup in record.get("backups") or []:
        path = backup.get("env")
        if not path or path == env_rec.get("baseline_backup") or backup.get("scrubbed"):
            continue
        data = rem.read_file(path)
        if data is not None and _holds_lab5_secret(envfile.decode(data)):
            rem.run(["rm", "-f", path], check=True)
            backup["scrubbed"] = True
            scrubbed.append(path)
    if scrubbed:
        ctx.state.save_box(box.nn, record)
        rep.add("CHANGED", "backups", f"removed {len(scrubbed)} .env backup(s) that held Lab 5 credentials")
    if env_changed or record.get("restart_pending") or ctx.force_restart:
        # Waits for /health: the HEC host below needs the app, and down is
        # only done once the box answers with its Labs 0-4 .env.
        restart_app(ctx, rem, box, app, rep)
        if record:
            record["restart_pending"] = False
            ctx.state.save_box(box.nn, record)
    if env_rec and env_now is not None:
        env_rec["serves"] = allowed_on(env_now)     # the app runs the reverted .env now (victim_clashes)
        ctx.state.save_box(box.nn, record)
    hec = record.get("hec") or {}
    if hec.get("destination_id") and not hec.get("reverted"):
        dest_id = hec["destination_id"]
        try:
            current = app.destination(dest_id).get("host")
        except remote.AppHttpError as exc:
            if exc.status != 404:
                raise Lab5Error(f"HEC host of destination {dest_id} not reverted ({exc}): the room's "
                                f"events still carry host {hec.get('set_host')!r}")
            rep.add("WARN", "HEC host", f"destination {dest_id} no longer exists; nothing to revert")
            hec["reverted"] = True
            ctx.state.save_box(box.nn, record)
        except Lab5Error as exc:
            raise Lab5Error(f"HEC host of destination {dest_id} not reverted, the app does not answer ({exc}): "
                            f"the room's events still carry host {hec.get('set_host')!r}")
        else:
            if current == hec.get("set_host"):
                app.set_destination_host(dest_id, str(hec.get("prior_host") or ""))
                rep.add("CHANGED", "HEC host", f"destination {dest_id}: {current!r} -> {hec.get('prior_host')!r}")
            elif current == hec.get("prior_host"):
                rep.add("OK", "HEC host", f"destination {dest_id} already back to {current!r}")
            else:
                rep.add("WARN", "HEC host", f"destination {dest_id} now says {current!r}, set after up; left as it is")
            hec["reverted"] = True
            ctx.state.save_box(box.nn, record)
    else:
        rep.add("OK", "HEC host", "already reverted" if hec else "no record of up setting it")


def workshop_orphans(ctx: Ctx) -> List[str]:
    """Tunnels and DNS records named for this workshop that no box record
    owns. Reported, never deleted: `down` deletes only what `up` recorded."""
    ws, cf = ctx.ws, ctx.cloudflare
    owned_t, owned_d = set(), set()
    for nn in ctx.state.recorded_boxes():
        rec = ctx.state.load_box(nn)
        if not (rec.get("tunnel") or {}).get("deleted"):
            owned_t.add((rec.get("tunnel") or {}).get("id"))
        if not (rec.get("dns") or {}).get("deleted"):
            owned_d.add((rec.get("dns") or {}).get("id"))
    pattern = re.compile(rf"^l5-{re.escape(ws.name)}-\d{{2}}(\.|$)")
    rows = [f"tunnel {t.get('name')} ({t.get('id')}) is not recorded here; left alone"
            for t in cf.tunnels_with_prefix(ctx.account_id, f"l5-{ws.name}-")
            if pattern.match(str(t.get("name") or "")) and t.get("id") not in owned_t]
    rows += [f"DNS record {r.get('name')} ({r.get('id')}) is not recorded here; left alone"
             for r in cf.records_with_prefix(ctx.zone_id, f"l5-{ws.name}-")
             if pattern.match(str(r.get("name") or "")) and r.get("id") not in owned_d]
    return rows


# =========================================================================== cli
@dataclass
class Deps:
    """Every outside effect, so the tests can swap in fakes."""
    connect: Optional[Callable[..., Any]] = None              # (box, password, ctx) -> box session
    cloudflare_transport: Callable[..., Tuple[int, bytes]] = urllib_transport
    keychain_runner: Optional[Callable[..., Any]] = None
    keychain_stdin_runner: Optional[Callable[..., Any]] = None   # Keychain writes (the cached CII token)
    https: Optional[Callable[[str, str, Dict[str, str]], Tuple[int, bytes]]] = None
    resolve: Optional[Callable[[str], List[str]]] = None
    prompt: Callable[[str], str] = getpass.getpass
    state_root: Optional[Path] = None
    out: Any = None
    sleep: Callable[[float], None] = time.sleep
    app_wait_s: float = 120.0
    preflight_wait_s: float = 150.0
    duo_transport: Callable[..., Any] = duo.duo_transport      # (kind, ikey, skey, host) -> client
    cii_transport: Callable[..., Tuple[int, bytes]] = urllib_transport   # mints the token up / cii-token push
    now: Callable[[], float] = time.time
    notify: Callable[[str, str], None] = desktop_notify


def _keychain(redactor: Redactor, deps: "Deps") -> Keychain:
    """The login Keychain, or the tests' stand-ins for `security` (reads and writes)."""
    kwargs: Dict[str, Any] = {}
    if deps.keychain_runner:
        kwargs["runner"] = deps.keychain_runner
    if deps.keychain_stdin_runner:
        kwargs["stdin_runner"] = deps.keychain_stdin_runner
    return Keychain(redactor, **kwargs)


def _resolve(host: str) -> List[str]:
    return sorted({info[4][0] for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})


def _https(method: str, url: str, headers: Dict[str, str]) -> Tuple[int, bytes]:
    return urllib_transport(method, url, dict(headers, **{"User-Agent": "lab5-setup"}), None, 20.0)


def ask_passwords(boxes: Sequence[BoxSpec], prompt: Callable[[str], str], redactor: Redactor) -> Dict[str, str]:
    """Once per box, before any work starts (the boxes then run in parallel).
    Enter reuses the previous box's password: Show often sets one per workshop."""
    passwords: Dict[str, str] = {}
    previous = ""
    for box in boxes:
        hint = " [Enter: same as the previous box]" if previous else ""
        password = prompt(f"SSH password for {box.ssh_label} (box {box.nn}){hint}: ") or previous
        if not password:
            raise Lab5Error(f"no SSH password given for box {box.nn}")
        redactor.add(password)
        passwords[box.nn] = previous = password
    return passwords


def load_creds(ctx: Ctx) -> None:
    for key, item in ctx.ws.keychain.items():
        ctx.creds[key] = ctx.keychain.require(item, key, secret=key in envfile.MASKED_KEYS)
    shown = ", ".join(f"{key} {last4(ctx.creds[key])}" for key in sorted(envfile.MASKED_KEYS) if key in ctx.creds)
    ctx.out.line(f"Keychain: {len(ctx.creds)} Lab 5 values read ({shown})")


def _cast_file(ws: Optional[Workshop]) -> Path:
    return Path(ws.personas_file).expanduser() if ws and ws.personas_file else DEFAULT_CAST


def accounts_env(ws: Workshop, keychain: Keychain, line: Callable[[str], None], root: Path,
                 deps: Deps) -> participants.Env:
    """The Provisioner app and the persona cast. Local reads only: the
    Keychain and personas.yaml. A persona is never changed, disabled or
    deleted here; the room's personas only get their handout bypass codes."""
    cast = load_cast(_cast_file(ws))
    admin = duo.admin_api(keychain, deps.duo_transport)
    line(f"Duo: Admin API app PseudoCo Provisioner on {admin.host}; persona cast of {len(cast.personas)} "
         f"({_cast_file(ws).name}): no persona is ever changed, disabled or deleted"
         + ("; the room's personas get handout bypass codes" if ws.bypass_codes.enabled else ""))
    return participants.Env(admin=admin, line=line, root=root, workshop=ws.name,
                            email_domain=ws.email_domain or ws.zone, personas=set(cast.usernames),
                            persona_group=cast.group, cii_url=ws.cii_url, secret_encoding=cast.secret_encoding,
                            now=deps.now, cast=cast)


def participant_env(ctx: Ctx, deps: Deps) -> participants.Env:
    return accounts_env(ctx.ws, ctx.keychain, ctx.out.line, ctx.state.root, deps)


def connect_cloudflare(ctx: Ctx, transport: Callable[..., Tuple[int, bytes]]) -> None:
    ws = ctx.ws
    token = ctx.keychain.require(ws.cloudflare_item, "Cloudflare API token: Tunnel edit + DNS edit")
    ctx.cloudflare = CloudflareAPI(token, transport=transport)
    if ws.zone_id and ws.account_id:
        ctx.zone_id, ctx.account_id = ws.zone_id, ws.account_id
    else:
        zone_id, account_id = ctx.cloudflare.zone(ws.zone)
        ctx.zone_id, ctx.account_id = ws.zone_id or zone_id, ws.account_id or account_id
    if not ctx.account_id:
        raise Lab5Error("could not tell the Cloudflare account from the zone; set cloudflare.account_id")
    record_file(ctx.state, ws, zone=ws.zone, zone_id=ctx.zone_id, account_id=ctx.account_id)
    ctx.out.line(f"Cloudflare: zone {ws.zone} ({ctx.zone_id}), token {last4(token)}")


def record_file(state: StateStore, ws: Workshop, **more: Any) -> None:
    """Keep in workshop.json what the workshop file says now: its victim, its
    settings, and the instances it lists, which are all that `down` and
    `handouts` reach (``more``: what this run learned besides). Every
    check, up, status, down and handouts run does, so another workshop's
    clash refusal (victim_clashes) reads the file this one last ran with; a
    box's own record says what it serves. A workshop.json that cannot be
    read is written afresh: it holds nothing a later run does not rewrite."""
    try:
        saved = state.load_workshop()
    except (OSError, ValueError):
        saved = {}
    saved = saved if isinstance(saved, dict) else {}
    saved.update(more, workshop=ws.name, victim=ws.victim, participants_enabled=ws.participants_enabled,
                 bypass_codes_enabled=ws.bypass_codes.enabled, instances=[b.nn for b in ws.boxes])
    state.save_workshop(saved)


def _state_doc(path: Path) -> Optional[Dict[str, Any]]:
    """Another workshop's state file: {} when there is none, None when it
    cannot be read or is not a JSON object (the caller assumes the worst)."""
    try:
        doc = json.loads(Path(path).read_text())
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _box_admits(rec: Optional[Dict[str, Any]], user: str, legacy_victim: Optional[str]) -> Optional[bool]:
    """Whether attendees can still reach this box of another workshop and its
    gate admits ``user``: True or False, or None when its record cannot tell
    (unreadable, or a field of the wrong type).

    Reachable: a tunnel or DNS record recorded and not deleted (`down` deletes
    them from this Mac even when the box itself is gone). What it admits is
    the ``serves`` its record keeps: every username the box's app may have on
    IDENTITY_ALLOWED_USERS, both allowlists while a changed .env waits for its
    restart (``up`` and ``down`` keep it). A record from before ``serves`` has
    the victim its workshop file named while up's .env is on the box."""
    if rec is None or any(rec.get(key) is not None and not isinstance(rec.get(key), dict)
                          for key in ("tunnel", "dns", "env")):
        return None
    if not any((rec.get(key) or {}).get("id") and not (rec.get(key) or {}).get("deleted") for key in ("tunnel", "dns")):
        return False
    env = rec.get("env") or {}
    serves = env.get("serves")
    if serves is None:
        if not env or env.get("reverted"):
            return False
        return None if not legacy_victim else user == legacy_victim
    if not isinstance(serves, list) or not all(isinstance(name, str) for name in serves):
        return None
    return user in serves


def _box_running(rec: Optional[Dict[str, Any]]) -> bool:
    """Whether this box of another workshop still runs its room, whoever its
    gate admits: attendees can still reach it (a tunnel or DNS record
    recorded and not deleted) and `down` has not started on it (no .env it
    reverted, no revert it left pending). A box whose .env `down` reverted
    but whose tunnel or DNS delete then failed does not: that room was ended,
    and a re-run of `down` finishes it. False when the record cannot tell
    (such a box holds the victim anyway, and only `down` is offered)."""
    if rec is None or any(rec.get(key) is not None and not isinstance(rec.get(key), dict)
                          for key in ("tunnel", "dns", "env")):
        return False
    if not any((rec.get(key) or {}).get("id") and not (rec.get(key) or {}).get("deleted") for key in ("tunnel", "dns")):
        return False
    return not (rec.get("env") or {}).get("reverted") and not rec.get("revert_pending")


#: When what another workshop's file says was recorded (``record_file``).
_RECORDED = "as of its last check, up, status, down or handouts"


def _listed_instances(saved: Optional[Dict[str, Any]]) -> Optional[List[str]]:
    """The instances another workshop's file listed at its last check, up,
    status, down or handouts (workshop.json), the only ones its `down` and
    `handouts` reach; None when nothing on this Mac says (a workshop.json
    from before it kept them, or a field of the wrong type)."""
    listed = (saved or {}).get("instances")
    if not isinstance(listed, list) or not all(isinstance(nn, str) for nn in listed):
        return None
    return listed


def _handouts_blocker(other: Path, saved: Optional[Dict[str, Any]], victim: str,
                      cards: Sequence[str]) -> Optional[str]:
    """Why `handouts --revoke` with that workshop's file would not delete its
    cards' codes for ``victim`` (the cards of instances ``cards``), even once
    that file lists each of those instances, or None when it would. It
    reaches only the cards of the instances its file lists, so where a card
    belongs to an instance the file no longer lists, the refusal first says
    to put that instance back in it (``_clash_advice``). It puts a fresh batch
    for the room personas that file names on each of those cards, and only
    then deletes the card's earlier batches. So it clears those codes only
    when that file names another victim and turns participant accounts and
    bypass codes on (what workshop.json kept at that workshop's last check,
    up, status, down or handouts), and when its handout has a card for each
    of those instances."""
    saved = saved or {}
    names = str(saved.get("victim") or "").strip().lower()
    if not names:
        return (f"nothing on this Mac says which victim its workshop file names, so its fresh cards may carry codes "
                f"for {victim} again")
    if names == victim.strip().lower():
        return (f"its workshop file names {victim} ({_RECORDED}), so its fresh cards would carry codes for "
                f"{victim} again")
    if saved.get("participants_enabled") is False or saved.get("bypass_codes_enabled") is False:
        return (f"its workshop file turns participant accounts or bypass codes off ({_RECORDED}), so `handouts` "
                "puts no codes on its cards")
    handout = participants.Handout(other, other.name)
    if not handout.csv_path.exists():
        return "its handout is gone, and `handouts` puts codes only on a card its handout holds"
    try:
        rows = handout.load()
    except (OSError, ValueError, KeyError, csv.Error):
        return f"its handout ({handout.csv_path}) cannot be read"
    missing = [nn for nn in cards if participants.username(other.name, nn) not in rows]
    if missing:
        return (f"its handout has no card for instance(s) {', '.join(missing)}, and `handouts` puts codes only on a "
                "card its handout holds")
    return None


def victim_clashes(root: Path, ws: Workshop, now: float) -> List[str]:
    """Another live workshop under this Mac's state root that still holds
    this room's victim. Plan 4.3 refuses a room rather than share a victim:
    one room's containment (claim 4) would end the other room's victim
    sessions and void its cards' victim codes, and lab5-setup would report
    that as the other room's own containment.

    It is read from what the other workshop's boxes and cards actually hold,
    never from the victim its workshop file names now (a swap to
    room.fallback that `check` previewed, or that `up` finished on some boxes
    only, leaves the others serving the old victim):

    - a box attendees can still reach whose gate admits the victim
      (``_box_admits``);
    - Duo codes for the victim from its cards that may still work
      (``bypass.live_codes``): ``down`` deletes those whose ids it recorded,
      the others only expire;
    - a box or participant record that cannot be read, or holds a field this
      tool did not write: nothing is known about it, so it counts (a
      participant record only until any code it can hold has expired).

    A revert still pending on a box Show destroyed does not count, and nor do
    codes `down` deleted: neither can reach a room any more. The refusal
    names each of these and the steps that clear all of them together.

    `down` and `handouts` reach only the instances that workshop's file
    lists (``_listed_instances``, as its last check, up, status, down or
    handouts recorded). A box or card that holds the victim but belongs to an
    instance the file no longer lists (a box dropped from it, say, because
    Show destroyed it) is cleared by neither until that instance is back in
    the file, so the steps start there; and only a box the file lists counts
    as running the room."""
    out: List[str] = []
    folder = Path(root) / "workshops"
    if not folder.is_dir():
        return out
    victim = ws.victim
    for other in sorted(d for d in folder.iterdir() if d.is_dir() and d.name != ws.name):
        saved = _state_doc(other / "workshop.json")
        legacy = str(saved.get("victim") or "") if saved else ""
        admits: List[str] = []
        unknown_boxes: List[str] = []
        running: List[str] = []
        for path in sorted((other / "boxes").glob("*.json")):
            rec = _state_doc(path)
            verdict = _box_admits(rec, victim, legacy)
            if verdict is None:
                unknown_boxes.append(path.stem)
            elif verdict:
                admits.append(path.stem)
            if _box_running(rec):
                running.append(path.stem)
        deletable: List[float] = []
        undeletable: List[float] = []
        code_cards: List[str] = []          # the cards whose codes for the victim `down` or --revoke can delete
        unread_cards: List[str] = []
        unread_until: List[Optional[float]] = []
        for path in sorted((other / "participants").glob("*.json")):
            rec = _state_doc(path)
            try:
                if rec is None or bypass.record_problem(rec):
                    raise ValueError(path.name)
                holds = False
                for batch in rec.get("bypass_batches") or []:
                    can, cannot = bypass.live_codes(batch, victim, now)
                    deletable += [can] if can is not None else []
                    undeletable += [cannot] if cannot is not None else []
                    holds = holds or can is not None
                if holds:
                    code_cards.append(path.stem)
            except ValueError:
                bound = bypass.unreadable_until(path)
                if bound is None or bound > now:          # any code it can hold has expired otherwise
                    unread_cards.append(path.stem)
                    unread_until.append(bound)
        why: List[str] = []
        if admits:
            why.append(f"its boxes still admit {victim} and attendees can still reach them (the tunnel or DNS "
                       f"record of instance(s) {', '.join(admits)} is not deleted)")
        if unknown_boxes:
            why.append(f"the record of its instance(s) {', '.join(unknown_boxes)} cannot be read (or holds a field "
                       f"lab5-setup did not write), so nothing tells whether attendees can still reach them as "
                       f"{victim}")
        if deletable:
            why.append(f"Duo still holds bypass codes for {victim} from its cards, valid until "
                       f"{participants.minute(max(deletable))}")
        if undeletable:
            why.append(f"Duo may still hold bypass codes for {victim} from its cards whose ids this tool never "
                       f"learned, so nothing can delete them: they expire at {participants.minute(max(undeletable))}")
        if unread_cards:
            known = [t for t in unread_until if t is not None]
            why.append(f"the participant record of its instance(s) {', '.join(unread_cards)} cannot be read (or holds "
                       f"a batch lab5-setup did not write), so nothing tells whether Duo still holds bypass codes "
                       f"for {victim} from those cards"
                       + (f": any it issued expire by {participants.minute(max(known))}"
                          if len(known) == len(unread_until) else ""))
        if not why:
            continue
        listed = _listed_instances(saved)
        unlisted: List[str] = []
        if listed is not None:
            running = [nn for nn in running if nn in listed]
            unlisted = sorted(set(admits + unknown_boxes + code_cards + unread_cards) - set(listed))
        no_handouts = (_handouts_blocker(other, saved, victim, sorted(set(code_cards) | set(unread_cards)))
                       if running and (deletable or unread_cards) and not (admits or unknown_boxes) else None)
        out.append(f"room.victim {victim} is still in use by workshop {other.name}: {'; and '.join(why)}. Every "
                   f"room needs its own victim (plan 4.3): one room's containment would end the other's victim "
                   f"sessions and codes. Use another victim (room.fallback, say), or "
                   + _clash_advice(other, admits, unknown_boxes, deletable, undeletable, unread_cards, unread_until,
                                   running, no_handouts, unlisted))
    return out


def _clash_advice(other: Path, admits: Sequence[str], unknown_boxes: Sequence[str], deletable: Sequence[float],
                  undeletable: Sequence[float], unread_cards: Sequence[str],
                  unread_until: Sequence[Optional[float]], running: Sequence[str] = (),
                  no_handouts: Optional[str] = None, unlisted: Sequence[str] = ()) -> str:
    """The steps that clear every reason of a clash, together. A box that
    admits the victim is cleared only by `down`, and a record that cannot be
    read only once it is restored; codes whose ids were recorded by `down` or
    by their own expiry; codes whose ids this tool never learned only by
    their expiry. Waiting alone is offered only when it clears everything.

    `down` and `handouts` reach only the instances the other workshop's file
    lists, so a box or card that holds the victim under an instance its file
    no longer lists (``unlisted``) is cleared by neither: the steps first put
    that instance back in the file, and a sentence after them says why.

    When only codes hold the victim and the other room is still running
    (``running``: a box its file lists that attendees can reach and `down`
    has not started on; a swap to its fallback leaves the old victim's codes
    on its cards), `down` would end that room. `handouts --revoke` deletes
    its cards' earlier codes and touches no box, so it is the step offered
    wherever it would clear them (``no_handouts`` is None:
    ``_handouts_blocker``). Its cost follows the steps, in a sentence of its
    own: it deletes the codes on the cards that room's teams hold now too, so
    their persona sign-ins fail until the new cards are printed and handed
    out. Where it would not clear them, `down` is offered, and that sentence
    says why. A room with no box running (`down` has started on every box its
    file lists) is offered `down` again: a re-run retries the delete that
    failed, and ends nothing that still runs."""
    acts: List[str] = []
    note = ""
    restore = ([f"the box record(s) of instance(s) {', '.join(unknown_boxes)}"] if unknown_boxes else []) + \
              ([f"the participant record(s) of instance(s) {', '.join(unread_cards)}"] if unread_cards else [])
    if restore:
        acts.append(f"restore {' and '.join(restore)} under {other}")
    if unlisted:
        acts.append(f"put instance(s) {', '.join(unlisted)} back in {other.name}'s workshop file")
    if admits or unknown_boxes:
        acts.append(f"run `lab5-setup down` with {other.name}'s workshop file")
    elif (deletable or unread_cards) and running and no_handouts is None:
        acts.append(f"run `lab5-setup handouts --revoke` with {other.name}'s workshop file")
        note = (f". Workshop {other.name} is still running (instance(s) {', '.join(running)}), and `down` would end "
                f"it: `handouts --revoke` touches no box, but it deletes every earlier code on the cards its workshop "
                f"file lists, these and the ones its teams hold now, and puts fresh ones on them, so its teams' "
                f"persona sign-ins fail until the new cards are printed and handed out")
    elif deletable or unread_cards:
        acts.append(f"run `lab5-setup down` with {other.name}'s workshop file")
        if running:
            note = (f". Workshop {other.name} is still running (instance(s) {', '.join(running)}), so `down` ends "
                    f"it, but `handouts --revoke` (which touches no box) would not clear these codes: {no_handouts}")
    last_wait = max(undeletable) if undeletable else None
    every = list(deletable) + list(undeletable) + list(unread_until)
    wait_alone = (max(every) if every and not admits and not unknown_boxes and None not in every else None)
    if last_wait is not None and wait_alone is not None and wait_alone <= last_wait:
        return f"wait until {participants.minute(last_wait)}"
    advice = " and ".join(acts) + (" first" if acts else "")
    if last_wait is not None:
        advice += f"{', then ' if acts else ''}wait until {participants.minute(last_wait)}"
    if wait_alone is not None and acts:
        advice += f", or wait until {participants.minute(wait_alone)}"
    if unlisted:
        note = (f". Workshop {other.name}'s file no longer lists instance(s) {', '.join(unlisted)} ({_RECORDED}), "
                f"and `down` and `handouts` reach only the instances it lists") + note
    return advice + note


def run_parallel(ctx: Ctx, boxes: Sequence[BoxSpec], fn: Callable[[Ctx, BoxSpec], BoxReport]) -> List[BoxReport]:
    def guarded(box: BoxSpec) -> BoxReport:
        try:
            return fn(ctx, box)
        except Lab5Error as exc:
            rep = BoxReport(box, ctx.ws.hostname(box))
            rep.add("FAIL", fn.__name__.replace("_box", ""), str(exc))
            return rep
        except Exception as exc:  # noqa: BLE001 - one box never takes the others down
            rep = BoxReport(box, ctx.ws.hostname(box))
            rep.add("FAIL", "error", f"unexpected {type(exc).__name__}: {exc}")
            return rep

    reports: Dict[str, BoxReport] = {}
    with ThreadPoolExecutor(max_workers=max(1, min(ctx.ws.concurrency, len(boxes)))) as pool:
        for rep in pool.map(guarded, boxes):
            reports[rep.box.nn] = rep
            ctx.out.line(rep.render())
    return [reports[b.nn] for b in boxes]


def _print_rows(ctx: Ctx, title: str, rows: List[Tuple[str, str, str]]) -> int:
    ctx.out.line(title)
    for status, name, detail in rows:
        ctx.out.line(f"  {status:<8} {name:<24} {detail}")
    return sum(1 for status, _, _ in rows if status == "FAIL")


def run_expire(args: argparse.Namespace, deps: Deps) -> int:
    """`lab5-setup expire [workshop.yaml] [--dry-run]`: every participant
    account lab5-setup created (or one workshop's), day 7 and day 14 (12.3).
    Safe to run any time; launchd runs it daily."""
    out = deps.out or sys.stdout
    root = Path(deps.state_root or StateStore.default_root())
    ws: Optional[Workshop] = None
    redactor = Redactor()
    try:
        if args.workshop_yaml:
            ws = load_workshop(args.workshop_yaml)
    except Lab5Error as exc:
        print(f"lab5-setup: {exc}", file=out)
        return 2
    private_dir(root)
    reporter = Reporter(redactor, out=out, log_path=root / "runs" / f"{utc_stamp()}-expire.log")
    keychain = _keychain(redactor, deps)
    try:
        cast = load_cast(_cast_file(ws))
        admin = duo.admin_api(keychain, deps.duo_transport)
        scope = f"workshop {ws.name}" if ws else "every workshop"
        reporter.line(f"lab5-setup expire{' --dry-run' if args.dry_run else ''}: {scope}; disable at day "
                      f"{participants.DISABLE_DAYS}, delete at day {participants.DELETE_DAYS}; the "
                      f"{len(cast.personas)} personas of {_cast_file(ws).name} are never touched, nor is a bypass "
                      "code: down deletes the ones it recorded, the rest run out at their own valid_secs")
        counts, failed = participants.expire(admin, root, set(cast.usernames), cast.group, deps.now(),
                                             reporter.line, workshop=ws.name if ws else "", dry_run=args.dry_run)
        reporter.line(f"RESULT: expire: {counts['disabled']} disabled, {counts['deleted']} deleted, "
                      f"{counts['unchanged']} unchanged, {counts['skipped']} left alone, {len(failed)} failed"
                      + (" (dry run: nothing changed)" if args.dry_run else ""))
        if failed:
            deps.notify("lab5-setup expire", f"{len(failed)} participant account(s) could not be expired; "
                                             f"see {root}/runs/")
        return 1 if failed else 0
    except Lab5Error as exc:
        reporter.line(f"lab5-setup expire: {exc}")
        deps.notify("lab5-setup expire", "did not run: " + redactor.scrub(str(exc))[:150])
        return 2
    except Exception as exc:  # noqa: BLE001 - a daily job no one watches: a crash must notify too
        reporter.line(f"lab5-setup expire: crashed ({type(exc).__name__}); see the traceback in "
                      f"logs/launchd-lab5-expire.log")
        deps.notify("lab5-setup expire", f"crashed ({type(exc).__name__}); see {root}/runs/")
        raise
    finally:
        reporter.close()


def select_boxes(ws: Workshop, only: str, yaml_path: Path) -> List[BoxSpec]:
    if not only:
        return list(ws.boxes)
    try:
        wanted = {int(n) for n in only.split(",") if n.strip()}
    except ValueError:
        raise Lab5Error("--only takes instance numbers, e.g. 1,3")
    boxes = [b for b in ws.boxes if b.instance in wanted]
    if not boxes:
        raise Lab5Error(f"--only {only} matches no box in {yaml_path}")
    return boxes


def run_handouts(args: argparse.Namespace, deps: Deps) -> int:
    """`lab5-setup handouts workshop.yaml [--only N] [--revoke]`: a fresh
    batch of the room personas' bypass codes on each handout card (plan 4.3),
    for lab-day morning or a lost card. It touches no box, tunnel or
    participant account, and asks for no SSH password. The codes it replaces
    stay valid until their own valid_secs, unless --revoke deletes the
    recorded ids of each card's earlier batches (lab5_bypass)."""
    out = deps.out or sys.stdout
    redactor = Redactor()
    try:
        ws = load_workshop(args.workshop_yaml)
        boxes = select_boxes(ws, args.only, args.workshop_yaml)
    except Lab5Error as exc:
        print(f"lab5-setup: {exc}", file=out)
        return 2
    state = StateStore(deps.state_root or StateStore.default_root(), ws.name)
    # Before any refusal: another workshop's clash refusal names this step
    # and reads what this file says (a box dropped from it, say).
    record_file(state, ws)
    if not ws.participants_enabled:
        print("lab5-setup handouts: participants.enabled is false, so there is no handout to put codes on", file=out)
        return 2
    if not ws.bypass_codes.enabled:
        print("lab5-setup handouts: bypass_codes.enabled is false in the workshop file", file=out)
        return 2
    state.ensure()
    reporter = Reporter(redactor, out=out, log_path=state.run_log("handouts"))
    keychain = _keychain(redactor, deps)
    try:
        clashes = victim_clashes(state.root, ws, deps.now())
        if clashes:
            raise Lab5Error(clashes[0])
        env = accounts_env(ws, keychain, reporter.line, state.root, deps)
        personas = bypass.room_personas(ws.victim, ws.trusted, env.cast)
        codes = ws.bypass_codes
        reporter.line(f"lab5-setup handouts: workshop {ws.name}, {len(boxes)} card(s): a fresh batch each, "
                      f"{bypass.describe(personas, codes)}, valid {codes.valid_hours} h"
                      + ("; the codes of each card's earlier batches are deleted once its new batch is on it "
                         "(--revoke)" if args.revoke else ""))
        result = issue_guarded(env, [b.nn for b in boxes], personas, codes, redactor, force=True, revoke=args.revoke)
        for status, name, detail in result.rows:
            reporter.line(f"  {status:<8} {name:<24} {detail}")
        failed, changed = result.failed, result.changed
        handout = env.handout()
        if changed and handout.csv_path.exists():
            reporter.line(f"handout: {handout.html_path} (and .csv), mode 0600: print the changed card(s) again, "
                          f"instance {', '.join(changed)}. "
                          + ("The codes they replace are deleted where the rows above say so; any other stays valid "
                             "until it expires" if args.revoke else
                             "The codes they replace stay valid until they expire (--revoke deletes them)"))
        elif handout.csv_path.exists():
            reporter.line(f"handout: {handout.html_path} (and .csv), mode 0600: no card changed, so there is nothing "
                          "to print again; every card keeps the codes it has")
        partial = [nn for nn in result.partial if nn not in failed]
        reporter.line(f"RESULT: handouts: {len(boxes) - len(failed) - len(partial)} card(s) ok, {len(failed)} failed"
                      + (f" (instance {', '.join(failed)})" if failed else "")
                      + (f"; {len(partial)} partial (instance {', '.join(partial)}): a room persona is locked out, "
                         "retry handouts for them once Duo unlocks it" if partial else ""))
        return 1 if failed else 0
    except Lab5Error as exc:
        reporter.line(f"lab5-setup handouts: {exc}")
        return 2
    finally:
        reporter.close()


COMMANDS = {"check": check_box, "up": up_box, "status": status_box, "down": down_box, "cii-token": token_box}


def main(argv: Optional[Sequence[str]] = None, deps: Optional[Deps] = None) -> int:
    deps = deps or Deps()
    ap = argparse.ArgumentParser(prog="lab5-setup", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("command", choices=sorted(list(COMMANDS) + ["expire", "handouts"]))
    ap.add_argument("workshop_yaml", type=Path, nargs="?",
                    help="the workshop file (optional for expire: without it, every workshop)")
    ap.add_argument("--only", default="", help="comma list of instance numbers, e.g. 1,3 (not for expire)")
    ap.add_argument("--restart", action="store_true", help="up/down: restart the app even if .env is unchanged")
    ap.add_argument("--dry-run", action="store_true", help="expire: list what it would do, change nothing")
    ap.add_argument("--reissue-passcodes", action="store_true",
                    help="up: replace each participant's HOTP token and print new passcodes on the handout "
                         "(the old ones stop working)")
    ap.add_argument("--revoke", action="store_true",
                    help="handouts: also delete the persona bypass codes of each card's earlier batches "
                         "(a lost card)")
    args = ap.parse_args(argv)
    out = deps.out or sys.stdout
    if args.revoke and args.command != "handouts":
        print("lab5-setup: --revoke is for handouts (down deletes every recorded persona bypass code itself)",
              file=out)
        return 2
    if args.command == "expire":
        return run_expire(args, deps)
    if args.workshop_yaml is None:
        print(f"lab5-setup {args.command}: the workshop file is required", file=out)
        return 2
    if args.dry_run:
        print("lab5-setup: --dry-run is for expire; check is the dry run of up", file=out)
        return 2
    if args.command == "handouts":
        return run_handouts(args, deps)

    redactor = Redactor()
    try:
        ws = load_workshop(args.workshop_yaml)
        boxes = select_boxes(ws, args.only, args.workshop_yaml)
    except Lab5Error as exc:
        print(f"lab5-setup: {exc}", file=out)
        return 2
    state = StateStore(deps.state_root or StateStore.default_root(), ws.name)
    state.ensure()
    reporter = Reporter(redactor, out=out, log_path=state.run_log(args.command))
    ctx = Ctx(ws=ws, state=state, keychain=_keychain(redactor, deps), redactor=redactor, out=reporter,
              connect=lambda box, pw: (deps.connect(box, pw, ctx) if deps.connect else remote.ParamikoBox(
                  box.host, box.port, box.user, pw, remote.KnownHosts(state.known_hosts), redactor)),
              https=deps.https or _https, resolve=deps.resolve or _resolve, sleep=deps.sleep,
              app_wait_s=deps.app_wait_s, preflight_wait_s=deps.preflight_wait_s, force_restart=args.restart,
              reissue=args.reissue_passcodes, now=deps.now)
    if args.command in ("up", "cii-token"):
        # S16: one token for the run, minted on this Mac only when a box needs one.
        ctx.cii_mint = lambda: cii.access_token(ctx.keychain, deps.cii_transport, ctx.state.root, TOKEN_KEEP_S)
    with_participants = ws.participants_enabled and args.command in ("check", "up", "status")
    with_codes = with_participants and ws.bypass_codes.enabled      # 4.3: the room personas' handout codes
    try:
        reporter.line(f"lab5-setup {args.command}: workshop {ws.name}, {len(boxes)} box(es), "
                      f"required release {ws.required_version}, state {state.dir}")
        if args.command in ("check", "up"):
            clashes = victim_clashes(state.root, ws, deps.now())
            if clashes:
                raise Lab5Error(clashes[0])
        if args.command in ("check", "up", "status"):
            load_creds(ctx)                 # local first: a missing item fails before any network call
        if with_participants:
            ctx.accounts = participant_env(ctx, deps)
        if with_codes:
            ctx.personas = bypass.room_personas(ws.victim, ws.trusted, ctx.accounts.cast)
        if args.command != "cii-token":
            connect_cloudflare(ctx, deps.cloudflare_transport)
        if with_participants and args.command in ("check", "up"):
            participants.preflight(ctx.accounts, create_missing=False)   # before any box changes
        ctx.passwords = ask_passwords(boxes, deps.prompt, redactor)
        reports = run_parallel(ctx, boxes, COMMANDS[args.command])
        failed = [r.box.nn for r in reports if r.failed]
        bad_accounts = bad_codes = 0
        bad_cards: List[str] = []          # up and down: the cards whose persona codes failed
        numbers = [b.nn for b in boxes]
        if with_participants and args.command == "up":
            failed_accounts, bad_cards = create_participants(ctx, [r for r in reports if not r.failed])
            bad_accounts = len(failed_accounts)
        if with_participants and args.command == "check":
            bad_accounts = _print_rows(ctx, "== participant accounts (12.2): what up would do ==",
                                       participants.plan_rows(ctx.accounts, numbers))
            if with_codes:
                bad_codes = _print_rows(ctx, "== persona bypass codes (4.3): what up would do ==",
                                        bypass.plan_rows(ctx.accounts, numbers, ctx.personas, ws.bypass_codes))
        if args.command == "status":
            for status, name, detail in room_checks(ctx):
                reporter.line(f"  {status:<8} {name:<12} {detail}")
            if with_participants:
                bad_accounts = _print_rows(ctx, "== participant accounts (12.2) ==",
                                           participants.status_rows(ctx.accounts, numbers))
            if with_codes:
                bad_codes = _print_rows(ctx, "== persona bypass codes (4.3): each room persona's Duo status, then "
                                             "each card ==",
                                        bypass.status_rows(ctx.accounts, numbers, ctx.personas, ws.bypass_codes))
        if args.command in ("status", "down"):
            try:
                orphans = workshop_orphans(ctx)
            except (Lab5Error, OSError, ValueError, http.client.HTTPException) as exc:
                # a report only: down still deletes the recorded bypass codes and prints its RESULT
                orphans = ["not looked for: Cloudflare did not answer "
                           f"({exc if isinstance(exc, Lab5Error) else type(exc).__name__})"]
            for row in orphans:
                reporter.line(f"  WARN     orphan       {row}")
        if args.command == "down":
            bad_cards = revoke_codes(ctx, deps, numbers)
        codes_note = ""
        if bad_cards:
            what = "not deleted" if args.command == "down" else "failed"
            codes_note = f"; persona bypass codes {what} on {len(bad_cards)} card(s) (instance {', '.join(bad_cards)})"
        elif bad_codes:
            codes_note = f"; persona bypass codes: {bad_codes} failed"
        if ctx.partial_cards:
            codes_note += (f"; persona bypass codes partial on {len(ctx.partial_cards)} card(s) (instance "
                           f"{', '.join(ctx.partial_cards)}): a room persona is locked out, retry handouts for them "
                           "once Duo unlocks it")
        if ctx.cii_token is not None:
            reporter.line(f"CII: minted one access token for this run ({token_left(ctx.cii_token[1], ctx.now())}), "
                          f"one of the API client's {cii.TOKENS_PER_HOUR} an hour")
        reporter.line(f"RESULT: {args.command}: {len(reports) - len(failed)} ok, {len(failed)} failed"
                      + (f" (box {', '.join(failed)})" if failed else "")
                      + (f"; {bad_accounts} participant account(s) failed" if bad_accounts else "")
                      + codes_note)
        if args.command == "down" and failed:
            only = ",".join(str(r.box.instance) for r in reports if r.failed)
            reporter.line(f"NEXT: re-run `lab5-setup down {args.workshop_yaml} --only {only}` once those boxes "
                          "are reachable; until then they keep the Lab 5 keys and credentials")
        if args.command == "down" and ws.participants_enabled:
            reporter.line("Participant accounts stay until `lab5-setup expire` disables them at day "
                          f"{participants.DISABLE_DAYS} and deletes them at day {participants.DELETE_DAYS}")
        if args.command == "down":
            note = bypass.down_note(state.root, ws.name, deps.now(), numbers)
            if note:
                reporter.line(note)
        return 1 if failed or bad_accounts or bad_codes or bad_cards else 0
    except Lab5Error as exc:
        reporter.line(f"lab5-setup: {exc}")
        return 2
    finally:
        reporter.close()


if __name__ == "__main__":
    sys.exit(main())
