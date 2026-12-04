#!/usr/bin/env python3
"""build_definitions.py: regenerate scripts/clientvalue/definitions/ from the
client registry (backend/data/client_sites/clients.json).

    venv/bin/python scripts/clientvalue/build_definitions.py           # dry run: say which files would change
    venv/bin/python scripts/clientvalue/build_definitions.py --apply   # write them

Writes controls.json, evaluators.json and stream.json (scenarios.json is
written by hand), and backend/data/steer_corrections.json: what the app does
itself when the figures Control steers, with that Control's own pattern. Local
files only: no network. After a client rename in clients.json and a pack
rebuild, or a change to a pattern, run it with --apply, then push the Controls
and evaluators again (docs/client-value-operations.md).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cvsetup.common import DEFINITIONS  # noqa: E402
from cvsetup.definitions import generated, generated_app_files  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def render(content) -> str:
    return json.dumps(content, indent=2, ensure_ascii=False) + "\n"


def main(argv: Optional[Sequence[str]] = None, out=None, directory: Optional[Path] = None,
         repo: Optional[Path] = None) -> int:
    ap = argparse.ArgumentParser(prog="build_definitions.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--apply", action="store_true", help="write the files (default: dry run)")
    args = ap.parse_args(argv)
    out = out or sys.stdout
    directory = Path(directory or DEFINITIONS)
    repo = Path(repo or REPO)
    files = [(name, directory / name, content) for name, content in generated().items()]
    files += [(name, repo / name, content) for name, content in generated_app_files().items()]
    changed = 0
    for name, path, content in files:
        text = render(content)
        old = path.read_text(encoding="utf-8") if path.exists() else None
        if old == text:
            print(f"same     {name}", file=out)
            continue
        changed += 1
        if args.apply:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"written  {name}", file=out)
        else:
            print(f"differs  {name} (run with --apply to write it)", file=out)
    print(f"RESULT: {changed} file(s) {'written' if args.apply else 'would change'}", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
