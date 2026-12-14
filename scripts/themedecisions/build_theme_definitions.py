"""build_theme_definitions.py: write the theme decision gates' generated files.

    venv/bin/python scripts/themedecisions/build_theme_definitions.py           # dry run: say which files would change
    venv/bin/python scripts/themedecisions/build_theme_definitions.py --apply   # write them

Writes scripts/themedecisions/definitions/theme_decisions.json (what
push_theme_decisions.py pushes) and backend/data/decision_gate_themes.json
(what the app asks the decision model), both from theme_definitions.py, so the app,
the evaluators and the Controls hold one wording. Local files only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import theme_definitions as D  # noqa: E402

REPO = D.REPO
DEFINITIONS_FILE = D.DEFINITIONS_FILE


def render(content: Any) -> str:
    return json.dumps(content, indent=2, ensure_ascii=False) + "\n"


def generated() -> Dict[str, Any]:
    """path from the repository root -> content."""
    return {DEFINITIONS_FILE: D.build_definitions_file(), D.GATE_FILE: D.build_gate_file()}


def main(argv: Optional[Sequence[str]] = None, out=None, repo: Optional[Path] = None) -> int:
    ap = argparse.ArgumentParser(prog="build_theme_definitions.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--apply", action="store_true", help="write the files (default: dry run)")
    args = ap.parse_args(argv)
    out = out or sys.stdout
    repo = Path(repo or REPO)
    changed = 0
    for name, content in generated().items():
        path = repo / name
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
