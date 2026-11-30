#!/usr/bin/env python3
"""Generate a new Settings code and write it into .env.

The Settings code is the second gate, in front of /settings-ui and the AI Trust
Console (backend/middleware/settings_gate.py). There is no built-in code: the
repository is public. A host without SETTINGS_ACCESS_CODE keeps both pages
locked, so this script is how a host gets one, and how it gets a new one.

    venv/bin/python scripts/settings_code.py              # new code, written to .env, printed once
    venv/bin/python scripts/settings_code.py --restart    # ...and restart the app
    venv/bin/python scripts/settings_code.py --status     # is one set? (never prints it)

A new code is 20 random characters from a 31-character alphabet with no
look-alikes (about 99 bits), in five groups of four, like ABCD-EFGH-JKMN-PQRS-TUVW.
Running it again
rotates the code: the Settings cookie is derived from the code, so every
browser that unlocked Settings with the old one is locked out again.

How it writes: re-read .env, back it up to .env.bak.settings-code.<timestamp>
(0600, gitignored), then set SETTINGS_ACCESS_CODE as one live line (after
ACCESS_KEY when there is one), everything else byte-identical, by an atomic
rename that keeps the file's mode and owner. The code is printed once, to this
terminal, and written nowhere else. The app reads .env at start, so restart it
afterwards (--restart does that).
"""
from __future__ import annotations

import argparse
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from set_ao_api_token import (  # noqa: E402  (the same .env helpers and restart)
    Abort, _key_of, _match_owner, get_value, restart_app, restart_hint, write_atomic)

KEY = "SETTINGS_ACCESS_CODE"
ANCHOR = "ACCESS_KEY"
ROOT = Path(__file__).resolve().parents[1]
# No 0/O, 1/I/L: read aloud or copied by hand, it still types right.
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
GROUPS, GROUP_LEN = 5, 4
MIN_LENGTH = 12                                  # backend/middleware/settings_gate.py MIN_CODE_LENGTH


def new_code() -> str:
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(GROUP_LEN)) for _ in range(GROUPS))


def set_value(lines: List[str], key: str, value: str) -> List[str]:
    """One live KEY=VALUE line: replace the first (an `export` form included),
    drop the rest; if absent, place it after the last live ACCESS_KEY line, or
    at the end."""
    out: List[str] = []
    done = False
    for line in lines:
        if _key_of(line) == key:
            if not done:
                out.append(f"{key}={value}\n")
                done = True
            continue
        out.append(line)
    if done:
        return out
    if out and not out[-1].endswith("\n"):
        out[-1] += "\n"
    anchor = max((i for i, line in enumerate(out) if _key_of(line) == ANCHOR), default=None)
    if anchor is None:
        out.append(f"{key}={value}\n")
    else:
        out.insert(anchor + 1, f"{key}={value}\n")
    return out


def backup(path: Path, content: bytes) -> Path:
    dest = path.with_name(f"{path.name}.bak.settings-code.{time.strftime('%Y%m%d%H%M%S')}")
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        _match_owner(out.fileno(), path.stat())
        out.write(content)
    return dest


def status(lines: List[str]) -> str:
    value = (get_value(lines, KEY) or "").strip()
    if not value:
        return "not set: Settings and the AI Trust Console are locked on this host"
    if len(value) < MIN_LENGTH:
        return (f"too short ({len(value)} characters, at least {MIN_LENGTH}): Settings stays locked. "
                "Run this script to replace it")
    return f"set ({len(value)} characters)"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 epilog=__doc__.split("\n\n", 1)[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env-file", type=Path, default=ROOT / ".env")
    ap.add_argument("--status", action="store_true", help="say whether .env holds a code; change nothing")
    ap.add_argument("--restart", action="store_true", help="restart the app afterwards")
    args = ap.parse_args(argv)

    written = False
    try:
        env_path = args.env_file
        if not env_path.is_file():
            raise Abort(f"{env_path} not found (copy .env.example to .env first)")
        env_path = env_path.resolve()
        owner = env_path.stat().st_uid
        if os.geteuid() not in (0, owner):
            raise Abort(f"run this as the owner of {env_path} (uid {owner})")
        content = env_path.read_bytes()
        lines = content.decode().splitlines(keepends=True)
        if args.status:
            print(f"{KEY}: {status(lines)}")
            return 0

        code = new_code()
        saved = backup(env_path, content)
        write_atomic(env_path, set_value(lines, KEY, code))
        written = True
        print(f"wrote a new {KEY} to {env_path} (backup: {saved.name})")
        if env_path.stat().st_mode & 0o077:
            print(f"note: {env_path.name} is readable by other users; consider chmod 600")
        print(f"\n  Settings code: {code}\n")

        if args.restart:
            try:
                print(f"restarted {restart_app()}: the new code works now, and the old one no longer does")
            except (Abort, subprocess.CalledProcessError, OSError) as exc:
                print(f"error: the code is written, but the restart failed ({exc}). Restart the app "
                      f"yourself:\n  {restart_hint()}", file=sys.stderr)
                return 2
        else:
            print(f"next: restart the app so it reads the new code (until then the old one still works):\n"
                  f"  {restart_hint()}")
        return 0
    except Abort as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        if written:
            print(f"\ninterrupted after {KEY} was written; restart the app yourself:\n  {restart_hint()}",
                  file=sys.stderr)
        else:
            print("\naborted; nothing written", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
