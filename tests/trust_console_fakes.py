"""A fake AI Trust Console home for tests/test_trust_console.py.

``build(home)`` writes a registry, one batch script, a passcode tool and a
workshop-code tool into a temp folder. They take the same arguments and answer
in the same shapes as the facilitator's real tools, and they talk to nothing:
no Duo, no Keychain, no network.
"""
from __future__ import annotations

import json
from pathlib import Path

PASSCODE = "730915"        # what the fake passcode tool issues
WORKSHOP_CODE = "481926357"

BATCH = r'''
import os, signal, sys, time
from collections import namedtuple
signal.signal(signal.SIGINT, signal.default_int_handler)
Place = namedtuple("Place", "ipaddr hostname")
ARMS = [("A1", "pat.fake", "burst", Place("192.0.2.10", "edge-a"), "does a burst trip it?", ("check-a",)),
        ("A2", "lee.fake", "push", Place("192.0.2.11", "edge-b"), "does a push trip it?", ("check-a",)),
        ("B1", "kim.fake", "travel", Place("192.0.2.12", "edge-c"), "does travel trip it?", ("check-b",)),
        ("Z9", "new.fake", "other", Place("192.0.2.13", "edge-d"), "an arm nobody listed", ("check-z",))]
OPTIONAL = {"B1"}
AFTER = {"A2": ("A1", 30)}
if __name__ == "__main__":
    args = sys.argv[1:]
    print("ARGS " + " ".join(args), flush=True)
    if args[:1] == ["env"]:
        print("ENV " + ",".join(sorted(os.environ)), flush=True)
    elif args[:1] == ["slow"]:
        try:
            while True:
                time.sleep(0.1)
        except KeyboardInterrupt:
            print("interrupted", flush=True)
            sys.exit(130)
    elif args[:1] == ["run"] and "--dry-run" not in args:
        sys.stdout.write("Press Enter to send: ")
        sys.stdout.flush()
        sys.stdin.readline()
        sys.stdout.write("Type yes to confirm: ")
        sys.stdout.flush()
        answer = sys.stdin.readline().strip()
        print("SENT" if answer == "yes" else "REFUSED", flush=True)
        sys.exit(0 if answer == "yes" else 3)
'''

NEXT_PASSCODE = r'''
import json, sys
from pathlib import Path
ROSTER = [{"username": "pat.fake", "name": "Pat Fake", "role": "victim"},
          {"username": "lee.fake", "name": "Lee Fake", "role": "trusted"}]
args = sys.argv[1:]
if args == ["--list"]:
    print(json.dumps({"personas": ROSTER}))
    sys.exit(0)
user = args[0]
counter = Path(__file__).with_name("counter.txt")
n = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(n))
print(json.dumps({"user": user, "name": "Pat Fake", "counter": n, "code": "__PASSCODE__"}))
'''

WORKSHOP = r'''
import json, os, sys, time
from pathlib import Path
STATE = Path(os.environ["WORKSHOP_CODE_STATE"])
VAULT = Path(__file__).with_name("vault.txt")          # stands in for the Keychain
ELIGIBLE = [{"username": "pat.fake", "name": "Pat Fake", "workshop_code": "default"}]
args = [a for a in sys.argv[1:] if a != "--json"]
cur = json.loads(STATE.read_text()) if STATE.exists() else None
def out(d):
    print(json.dumps(d))
    sys.exit(0)
if args[:1] == ["status"]:
    out({"ok": True, "eligible": ELIGIBLE, "current": cur, "limits": {"min_s": 3600}, "live": "--live" in args})
if args[:1] == ["set"]:
    code = sys.stdin.readline().strip()
    users = args[args.index("--users") + 1].split(",")
    until = int(args[args.index("--until") + 1])
    if until <= time.time():
        out({"ok": False, "error": "the expiry is in the past"})
    VAULT.write_text(code)
    cur = {"status": "active", "set_at": time.time(), "expires_at": until, "users": {u: {} for u in users}}
    STATE.write_text(json.dumps(cur))
    out({"ok": True, "current": cur})
if args[:1] == ["show"]:
    if not VAULT.exists():
        out({"ok": False, "error": "no workshop code is set"})
    out({"ok": True, "code": VAULT.read_text(), "current": cur})
if args[:1] == ["revoke"]:
    VAULT.unlink(missing_ok=True)
    cur = {**(cur or {}), "status": "revoked"}
    STATE.write_text(json.dumps(cur))
    out({"ok": True, "current": cur})
sys.exit(2)
'''

REGISTRY = {
    "updated": "test",
    "cii_timing": "judged daily",
    "scenarios": [
        {"id": "scen-a", "title": "Scenario A", "short": "A", "status": "ready", "checks": ["check-a"],
         "arms": ["T1:A1", "T1:A2"], "commands": ["cmd-ok"], "planned": []},
        {"id": "scen-b", "title": "Scenario B", "status": "blocked", "checks": ["check-b"], "arms": ["T1:B1"]},
        {"id": "scen-gone", "title": "Scenario with a stale name", "status": "planned", "arms": ["T1:NOPE"]},
    ],
    "batches": {
        "spike_batch_t1.py": {
            "id": "T1", "title": "T1: test batch", "status": "active", "summary": "a fake batch",
            "actions": {
                "plan": {"label": "Plan", "kind": "read", "argv": ["plan"]},
                "env": {"label": "Env", "kind": "read", "argv": ["env"]},
                "slow": {"label": "Slow", "kind": "read", "argv": ["slow"]},
                "run_all": {"label": "Run", "kind": "live", "argv": ["run"], "options": ["again"]},
            },
            "arm_argv": ["run", "--only", "{arm}"],
            "optional_extra": ["--with-optional"],
            "dry_extra": ["--dry-run", "--allow-window"],
            "arm_options": ["again"],
            "options": {"again": "--again", "window": "--allow-window"},
            "arm_notes": {"B1": {"disabled": "its persona aged out", "label": "Travel"}},
        }
    },
    "commands": [
        {"id": "cmd-ok", "title": "Selfcheck", "kind": "read", "script": "{wt}/tool.py", "argv": ["selfcheck"],
         "options": {"quiet": "--quiet"}},
        {"id": "cmd-off", "title": "Baseline", "kind": "live", "script": "{wt}/tool.py", "argv": ["baseline"],
         "disabled": "ships test addresses"},
        {"id": "cmd-missing", "title": "Gone", "kind": "read", "script": "{wt}/gone.py", "argv": []},
    ],
    "planned": [],
}


def build(home: Path) -> Path:
    """Write the fake home; returns the folder standing in for the {wt} checkout."""
    home = Path(home)
    (home / "console").mkdir(parents=True)
    (home / "scripts").mkdir()
    worktree = home / "checkout"
    worktree.mkdir()
    (home / "console" / "registry.json").write_text(json.dumps(REGISTRY))
    (home / "scripts" / "spike_batch_t1.py").write_text(BATCH)
    (home / "scripts" / "next_passcode.py").write_text(NEXT_PASSCODE.replace("__PASSCODE__", PASSCODE))
    (home / "scripts" / "workshop_code.py").write_text(WORKSHOP)
    (worktree / "tool.py").write_text('import sys\nprint("TOOL " + " ".join(sys.argv[1:]))\n')
    return worktree
