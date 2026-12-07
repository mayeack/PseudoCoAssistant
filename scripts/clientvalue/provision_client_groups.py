#!/usr/bin/env python3
"""provision_client_groups.py: the Client Value Duo groups and the lab identities' memberships.

    provision_client_groups.py                    # dry run: print the difference, change nothing
    provision_client_groups.py --apply            # create the missing groups, add the missing memberships
    provision_client_groups.py --remove           # dry run of the rollback
    provision_client_groups.py --remove --apply   # remove exactly what --apply added

The groups are the clients' ``duo_group`` in backend/data/client_sites/
clients.json (one per client). The memberships are the seven lab identities
of backend/data/client_personas.json: each joins the group of every client it
is assigned to, and an identity with no client joins none. Which clients a
consultant may see comes only from these Duo groups (backend/services/
client_access.py).

What it does and never does:
  - creates a missing client group, and adds a missing membership;
  - uses a client group that already exists only while its status is
    Active: a Bypass or Disabled group (Duo applies a group's status to its
    members) is a FAIL with its status, and no one is added to it;
  - never creates, deletes, enables or disables a user, and never touches a
    user's status, tokens, phones or bypass codes; a lab identity missing
    from Duo is reported, not created (scripts/identity/provision_personas.py
    and the Lab 5 tools own the users);
  - never removes a membership it did not add. Every group it created and
    every membership it added is written to a ledger
    (~/.pseudoco-lab5/clientvalue/client-groups-ledger.json); --remove
    reverses exactly those, and deletes a group it created only when the
    group has no members left.

The hidden --clients and --personas options take other files (the tests use
them). In every mode a file is refused before the Keychain or Duo is touched
(exit 2, "RESULT: <mode>: refused") when its "clients" is not a list of
client objects or a persona's "clients" is not a list of strings. With
--apply the guard compares mappings, not names: each client's (key,
duo_group) pair must equal the committed clients.json pair, and each
persona's username must be a committed client_personas.json identity whose
client list equals the committed one. So no other Duo group or user can be
changed, and no consultant can join another client's group. A file may list
fewer personas, and fewer clients when the personas file names none of the
clients it leaves out; otherwise the run stops in every mode, dry run
included (exit 2, "RESULT: <mode>: stopped"), before the Keychain or Duo is
touched. Apart from that, a dry run takes any well-formed file.

Runs on the facilitator's Mac with the Duo Admin API app PseudoCo Provisioner
(Keychain items pseudoco-lab5-duo-provisioner-ikey/-skey and the API host),
through the repo's existing client (deploy/lab5/lab5_duo.py AdminAPI). Keys
are never printed. A dry run only reads.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvsetup.common import (CLIENTS_FILE, PERSONAS_FILE, Keychain, Redactor, Reporter, clients,  # noqa: E402
                            make_reporter, personas, state_dir, utc_stamp)
from cvsetup.common import read_json as read_file  # noqa: E402  (raises on a missing file)
import lab5_duo as duo  # noqa: E402  (on sys.path through cvsetup.common)
from lab5_common import Lab5Error, read_json, utc_now, write_json_private  # noqa: E402

SCRIPT = "provision_client_groups"
LEDGER = "client-groups-ledger.json"


class ReadOnlyDuo:
    """A dry run's Duo transport: reads pass, anything else is refused."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    def json_api_call(self, method: str, path: str, params: Dict[str, str]) -> Any:
        if method.upper() != "GET":
            raise duo.DuoError(f"dry run: refusing {method.upper()} {path}")
        return self.inner.json_api_call(method, path, params)

    def json_paging_api_call(self, method: str, path: str, params: Dict[str, str]) -> Any:
        if method.upper() != "GET":
            raise duo.DuoError(f"dry run: refusing {method.upper()} {path}")
        return self.inner.json_paging_api_call(method, path, params)


@dataclass
class Deps:
    keychain_runner: Optional[Callable[..., Any]] = None
    duo_transport: Callable[..., Any] = duo.duo_transport
    state_root: Optional[Path] = None
    out: Any = None


def plan(registry: List[Dict[str, Any]], cast: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """username -> the Duo groups it must be in, from the registry keys."""
    group_of = {c["key"]: c["duo_group"] for c in registry}
    out: Dict[str, List[str]] = {}
    for p in cast:
        unknown = [k for k in p.get("clients") or [] if k not in group_of]
        if unknown:
            raise Lab5Error(f"persona {p['username']} names clients that are not in the clients file: {unknown}")
        out[p["username"]] = [group_of[k] for k in p.get("clients") or []]
    return out


def malformed(registry: Any, cast: Any) -> List[str]:
    """What makes --clients/--personas files unusable in any mode (empty
    when nothing): the clients field must be a list of client objects, each
    with a string key, duo_group and display_name, and every persona an
    object with a string username and a list of strings as its clients."""
    problems: List[str] = []
    if not isinstance(registry, list) or not all(isinstance(c, dict) for c in registry):
        problems.append("the clients file holds no list of clients")
    elif not all(isinstance(c.get(k), str) for c in registry for k in ("key", "duo_group", "display_name")):
        problems.append("a client has no key, duo_group or display_name")
    if not isinstance(cast, list) or not all(isinstance(p, dict) for p in cast):
        problems.append("the personas file holds no list of personas")
    else:
        for p in cast:
            cl = p.get("clients")
            if not isinstance(p.get("username"), str):
                problems.append("a persona has no username")
            elif not (isinstance(cl, list) and all(isinstance(k, str) for k in cl)):
                problems.append(f"persona {p['username']}: clients is not a list of client keys")
    return problems


def foreign(registry: List[Dict[str, Any]], cast: List[Dict[str, Any]]) -> List[str]:
    """Why well-formed --clients/--personas files may not be used with
    --apply (empty when they may). Mappings, not names: each client's (key,
    duo_group) pair must equal the committed registry's pair, its
    display_name the committed one (it goes into the description of a group
    the run creates), and each persona's client list must equal the
    committed persona's list (a file may list fewer clients or personas)."""
    problems: List[str] = []
    committed_groups = {c.get("key"): c.get("duo_group") for c in clients()}
    committed_names = {c.get("key"): c.get("display_name") for c in clients()}
    committed_clients = {p.get("username"): sorted(p.get("clients") or []) for p in personas()}
    remapped = [f"{c['key']} -> {c['duo_group']}" for c in registry
                if c["key"] not in committed_groups or committed_groups[c["key"]] != c["duo_group"]]
    if remapped:
        problems.append(f"client(s) whose key -> Duo group is not the committed clients.json pair: "
                        f"{', '.join(remapped)}")
    renamed = [f"{c['key']} ({c['display_name']})" for c in registry
               if c["key"] in committed_names and committed_names[c["key"]] != c["display_name"]]
    if renamed:
        problems.append(f"client(s) whose display_name is not the committed one: {', '.join(renamed)}")
    outside = [p["username"] for p in cast if p["username"] not in committed_clients]
    if outside:
        problems.append(f"username(s) outside the committed client_personas.json: {', '.join(outside)}")
    changed = [f"{p['username']} {p['clients']}" for p in cast
               if p["username"] in committed_clients and sorted(p["clients"]) != committed_clients[p["username"]]]
    if changed:
        problems.append(f"persona(s) whose clients are not the committed list: {', '.join(changed)}")
    return problems


class Provision:
    def __init__(self, admin: duo.AdminAPI, out: Reporter, apply: bool, ledger_path: Path) -> None:
        self.admin, self.out, self.apply, self.ledger_path = admin, out, apply, ledger_path
        self.ledger = read_json(ledger_path) or {}
        self.ledger.setdefault("groups_created", [])
        self.ledger.setdefault("memberships_added", [])
        self.failed = 0
        self.unusable: Dict[str, str] = {}   # group name -> its status, for an existing group that is not Active

    def row(self, status: str, name: str, detail: str) -> None:
        if status == "FAIL":
            self.failed += 1
        self.out.line(f"  {status:<8} {name:<16} {detail}")

    def save(self) -> None:
        self.ledger["updated"] = utc_now()
        write_json_private(self.ledger_path, self.ledger)

    # ------------------------------------------------------------------ add
    def groups(self, registry: List[Dict[str, Any]]) -> Dict[str, str]:
        ids: Dict[str, str] = {}
        for c in registry:
            name = c["duo_group"]
            g = self.admin.group_by_name(name)
            if g and duo.group_status(g) != "active":
                # Duo applies a group's status to its members: Bypass skips
                # MFA, Disabled refuses sign-in. Never add anyone to it.
                status = duo.group_status(g) or "unknown"
                self.unusable[name] = status
                self.row("FAIL", name, f"group exists with status {status}, not Active; fix it in Duo first "
                                       "(no one is added to it)")
            elif g:
                ids[name] = str(g["group_id"])
                self.row("OK", name, f"group exists ({c['display_name']})")
            elif not self.apply:
                self.row("PLAN", name, f"create group ({c['display_name']})")
            else:
                g = self.admin.create_group(name, f"Client Value: consultants assigned to {c['display_name']} "
                                                  "(scripts/clientvalue/provision_client_groups.py)")
                ids[name] = str(g["group_id"])
                self.ledger["groups_created"].append({"name": name, "group_id": ids[name], "at": utc_now()})
                self.save()
                self.row("CHANGED", name, "group created")
        return ids

    def members(self, wanted: Dict[str, List[str]], ids: Dict[str, str]) -> None:
        for username, groups in wanted.items():
            user = self.admin.user_by_name(username)
            if not user:
                self.row("FAIL", username, "not in Duo: this script never creates users "
                                           "(scripts/identity/provision_personas.py and the Lab 5 tools do)")
                continue
            have = set(duo.group_names(user))
            if not groups:
                self.row("OK", username, "assigned to no client: joins no client group")
            for group in groups:
                if group in self.unusable:
                    self.row("SKIPPED", username, f"not added to {group} (status {self.unusable[group]})")
                elif group in have:
                    self.row("OK", username, f"already in {group}")
                elif not self.apply:
                    self.row("PLAN", username, f"add to {group}")
                elif group not in ids:
                    self.row("FAIL", username, f"group {group} is missing")
                else:
                    self.admin.add_user_group(str(user["user_id"]), ids[group])
                    self.ledger["memberships_added"].append({"username": username, "user_id": str(user["user_id"]),
                                                             "group": group, "group_id": ids[group],
                                                             "at": utc_now()})
                    self.save()
                    self.row("CHANGED", username, f"added to {group}")

    # ------------------------------------------------------------------ remove
    def remove(self) -> None:
        added = list(self.ledger["memberships_added"])
        created = list(self.ledger["groups_created"])
        if not added and not created:
            self.row("OK", "ledger", "nothing to reverse: the ledger is empty")
            return
        for m in added:
            if not self.apply:
                self.row("PLAN", m["username"], f"remove from {m['group']}")
                continue
            try:
                self.admin.call("DELETE", f"/admin/v1/users/{duo._id(m['user_id'])}/groups/{duo._id(m['group_id'])}")
            except duo.DuoError as exc:
                if exc.status != 404:
                    raise
            self.ledger["memberships_added"].remove(m)
            self.save()
            self.row("CHANGED", m["username"], f"removed from {m['group']}")
        for g in created:
            if not self.apply:
                self.row("PLAN", g["name"], "delete the group if no member is left")
                continue
            left = self.admin.page(f"/admin/v2/groups/{duo._id(g['group_id'])}/users")
            if left:
                self.row("KEPT", g["name"], f"{len(left)} member(s) it did not add; the group is left")
                continue
            self.admin.call("DELETE", f"/admin/v1/groups/{duo._id(g['group_id'])}")
            self.ledger["groups_created"].remove(g)
            self.save()
            self.row("CHANGED", g["name"], "group deleted")


def _field(path: Path, key: str) -> Any:
    """The list a clients or personas file holds under ``key``, as read (no
    conversion, so a number or a string is seen and refused, not iterated)."""
    doc = read_file(path)
    return doc.get(key)


def main(argv: Optional[Sequence[str]] = None, deps: Optional[Deps] = None) -> int:
    deps = deps or Deps()
    ap = argparse.ArgumentParser(prog="provision_client_groups.py", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("--apply", action="store_true", help="change things (default: dry run)")
    ap.add_argument("--remove", action="store_true", help="reverse what --apply added (needs --apply to change)")
    ap.add_argument("--clients", type=Path, default=CLIENTS_FILE, help=argparse.SUPPRESS)
    ap.add_argument("--personas", type=Path, default=PERSONAS_FILE, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    redactor = Redactor()
    root = state_dir(deps.state_root)
    mode = "remove" if args.remove else "provision"
    out = make_reporter(redactor, out=deps.out,
                        log_path=root / "runs" / f"{utc_stamp()}-{SCRIPT}-{mode}{'' if args.apply else '-dry-run'}.log")
    try:
        try:
            registry, cast = _field(args.clients, "clients"), _field(args.personas, "personas")
        except (OSError, ValueError, AttributeError) as exc:
            out.line(f"provision_client_groups: --clients/--personas refused: cannot read them "
                     f"({type(exc).__name__})")
            out.line(f"RESULT: {mode}: refused")
            return 2
        problems = malformed(registry, cast)
        if not problems and args.apply:
            problems = foreign(registry, cast)
        if problems:
            # Refused before the Keychain or Duo is touched: nothing is read or sent.
            out.line(f"provision_client_groups: --clients/--personas refused: {'; '.join(problems)}")
            out.line(f"RESULT: {mode}: refused")
            return 2
        wanted = plan(registry, cast)
        kwargs = {"runner": deps.keychain_runner} if deps.keychain_runner else {}
        keychain = Keychain(redactor, **kwargs)
        factory = deps.duo_transport if args.apply else (
            lambda *a, **k: ReadOnlyDuo(deps.duo_transport(*a, **k)))
        try:
            admin = duo.admin_api(keychain, factory)
        except Lab5Error as exc:
            if args.apply:
                raise
            out.line(f"No live read: {exc}")
            out.line("Planned from the files alone (whether each already exists is unknown):")
            for c in registry:
                out.line(f"  PLAN     {c['duo_group']:<16} group for {c['display_name']}")
            for username, groups in wanted.items():
                out.line(f"  PLAN     {username:<16} {', '.join(groups) if groups else 'no client group'}")
            out.line("Dry run: nothing changed.")
            out.line(f"RESULT: {mode}: 0 failed (offline plan)")
            return 0
        run = Provision(admin, out, args.apply, root / LEDGER)
        out.line(f"provision_client_groups {mode}{'' if args.apply else ' (dry run)'}: {len(registry)} group(s), "
                 f"{len(wanted)} identit(ies), Duo {admin.host}, at {utc_now()}")
        if args.remove:
            run.remove()
        else:
            ids = run.groups(registry)
            run.members(wanted, ids)
        if not args.apply:
            out.line("Dry run: nothing changed.")
        out.line(f"RESULT: {mode}: {run.failed} failed")
        return 1 if run.failed else 0
    except Lab5Error as exc:
        out.line(f"provision_client_groups: {exc}")
        out.line(f"RESULT: {mode}: stopped")
        return 2
    finally:
        out.close()


if __name__ == "__main__":
    sys.exit(main())
