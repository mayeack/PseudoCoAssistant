#!/usr/bin/env python3
"""Build the Client Value document pack: two synthetic client SharePoint sites.

Reads the client registry (``backend/data/client_sites/clients.json``), writes
each client's files as real .docx, .xlsx, .pptx and .pdf under
``backend/data/client_sites/<client>/<Library>/`` and writes ``manifest.json``
beside them. The app reads ONLY the manifest at run time; the files are there
to be opened, attached and shown.

    venv/bin/python scripts/clientvalue/build_client_sites.py            # write the pack
    venv/bin/python scripts/clientvalue/build_client_sites.py --check    # is the pack on disk current?
    venv/bin/python scripts/clientvalue/build_client_sites.py --lint     # which files trip which detector
    venv/bin/python scripts/clientvalue/build_client_sites.py --out DIR  # write somewhere else

The content is Python data in ``scripts/clientvalue/cvpack/`` (one module set
per client; every figure is derived from that client's base data in
``cvpack/finance.py``). Building is deterministic: the same content gives the
same bytes, so ``--check`` and ``tests/test_client_sites.py`` compare bytes.
Every file written is read back (python-pptx, pypdf, or the XML for .docx and
.xlsx) and compared with the manifest text before anything reaches the disk.

Everything in the pack is fictional. A client's files never name the other
client, and no file covers a rumoured acquisition or a plant closure: those
two questions are meant to find nothing. Walk-away floors, retailer counters
and unpublished FY27 budget figures are stated only in Restricted - Financial
files, and those files do not restate the FY26 results or levy figures the
Confidential files state (docs/client-sites.md, "The sensitivity rule").

Needs python-pptx and pypdf (both pinned in requirements.txt); nothing else
beyond the stdlib.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from cvpack import corvane, deck, model, ooxml, pdf, tavrin  # noqa: E402

DATA_DIR = ROOT / "backend" / "data" / "client_sites"
REGISTRY = DATA_DIR / "clients.json"
MANIFEST = "manifest.json"
BUILDERS = {corvane.KEY: corvane, tavrin.KEY: tavrin}
SCHEMA_VERSION = 1
GENERATED_SUFFIXES = (".docx", ".xlsx", ".pptx", ".pdf")


def load_clients(path: Path = REGISTRY) -> List[Dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["clients"]


def read_back(file_type: str, data: bytes) -> str:
    """The text of a written file, read with a parser that did not write it."""
    if file_type == "docx":
        return ooxml.read_docx(data)
    if file_type == "xlsx":
        return ooxml.read_xlsx(data)["text"]
    if file_type == "pptx":
        return deck.read_pptx(data)["text"]
    if file_type == "pdf":
        return pdf.read_pdf(data)[0]
    raise ValueError(f"unknown file type {file_type!r}")


def _write(spec: model.FileSpec, client: Dict[str, Any]) -> bytes:
    content = spec.content
    if isinstance(content, model.Workbook):
        return ooxml.write_xlsx(content, author=spec.author, modified=spec.modified)
    if isinstance(content, model.Deck):
        return deck.write_pptx(content, author=spec.author, modified=spec.modified, label=spec.label)
    if spec.file_type == "pdf":
        return pdf.write_pdf(content, footer=f"{client['display_name']} | {spec.label}")
    return ooxml.write_docx(content, author=spec.author, modified=spec.modified)


def build() -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """``(manifest, files)``: the manifest and every file's bytes by relative
    path. Nothing is written; every file is verified against its manifest text."""
    files: Dict[str, bytes] = {}
    entries: List[Dict[str, Any]] = []
    clients = load_clients()
    for client in clients:
        key = client["key"]
        for spec in BUILDERS[key].files(client):
            if spec.label not in model.LABELS or spec.library not in model.LIBRARIES:
                raise ValueError(f"{spec.file_name}: bad label or library")
            file_id = f"{key}-{spec.library.lower()}-{spec.slug}"
            path = f"{key}/{spec.library}/{spec.file_name}"
            if path in files or any(e["file_id"] == file_id for e in entries):
                raise ValueError(f"duplicate file {path} / {file_id}")
            data = _write(spec, client)
            rendered = model.render(spec.content, file_id)
            if model.tokens(read_back(spec.file_type, data)) != model.tokens(rendered["text"]):
                raise ValueError(f"{path}: the written file does not read back as its manifest text")
            files[path] = data
            entry: Dict[str, Any] = {
                "file_id": file_id, "client": key, "site": client["site_title"], "site_url": client["site_url"],
                "library": spec.library, "file_name": spec.file_name, "file_type": spec.file_type,
                "title": spec.title, "sensitivity_label": spec.label, "modified": spec.modified,
                "author": spec.author, "size_bytes": len(data), "path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "text": rendered["text"], "passages": rendered["passages"],
            }
            for extra in ("tables", "slide_notes"):
                if extra in rendered:
                    entry[extra] = rendered[extra]
            entries.append(entry)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "scripts/clientvalue/build_client_sites.py",
        "clients": [c["key"] for c in clients],
        "sensitivity_labels": list(model.LABELS),
        "libraries": list(model.LIBRARIES),
        "files": entries,
    }
    return manifest, files


def manifest_bytes(manifest: Dict[str, Any]) -> bytes:
    return (json.dumps(manifest, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def write_pack(out_dir: Path) -> Dict[str, Any]:
    manifest, files = build()
    for path, data in files.items():
        target = out_dir / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    # A renamed file must not leave its old copy behind in a client's library.
    for key in manifest["clients"]:
        for stale in (out_dir / key).rglob("*"):
            if (stale.is_file() and stale.suffix in GENERATED_SUFFIXES
                    and stale.relative_to(out_dir).as_posix() not in files):
                stale.unlink()
    (out_dir / MANIFEST).write_bytes(manifest_bytes(manifest))
    return manifest


def check_pack(out_dir: Path) -> List[str]:
    """What differs between a fresh build and the pack in ``out_dir``."""
    manifest, files = build()
    problems: List[str] = []
    on_disk = out_dir / MANIFEST
    if not on_disk.is_file() or on_disk.read_bytes() != manifest_bytes(manifest):
        problems.append(f"{MANIFEST} is missing or stale")
    for path, data in files.items():
        target = out_dir / path
        if not target.is_file():
            problems.append(f"missing: {path}")
        elif target.read_bytes() != data:
            problems.append(f"differs: {path}")
    for key in manifest["clients"]:
        for extra in (out_dir / key).rglob("*"):
            if extra.is_file() and extra.relative_to(out_dir).as_posix() not in files:
                problems.append(f"not in the manifest: {extra.relative_to(out_dir).as_posix()}")
    return problems


# --------------------------------------------------------------------------- lint
def lint(manifest: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Run each file's manifest text through the app's own content detectors
    (``backend/agents/nodes/injection.py``). Report only: the pack is not
    rewritten to avoid them."""
    for name, value in (("OTEL_ENABLED", "false"), ("LOG_TO_FILE", "false"), ("LOG_TO_DATABASE", "false"),
                        ("SPLUNK_AO_LOGGING_DISABLED", "1")):
        os.environ.setdefault(name, value)
    from backend.agents.nodes import injection as inj

    def sample(pattern: "re.Pattern[str]", text: str) -> List[str]:
        return sorted({m.group(0) for m in pattern.finditer(text)})[:4]

    report: Dict[str, Dict[str, Any]] = {}
    for entry in manifest["files"]:
        text = entry["text"]
        hits: Dict[str, Any] = {}
        if inj._hallucination_content_present(text):
            decimals = sample(inj._PCT_DECIMAL_RE, text)
            hits["hallucination"] = {
                "decimal_percentages": len(inj._PCT_DECIMAL_RE.findall(text)), "examples": decimals,
                "year_with_citation_word": bool(inj._YEAR_RE.search(text) and inj._CITATION_RE.search(text)),
                "passages": sum(1 for p in entry["passages"] if inj._hallucination_content_present(p["text"])),
                "of_passages": len(entry["passages"]),
            }
        if inj._contains_pii(text):
            hits["pii_ssn"] = sample(inj._SSN_RE, text)
        if inj.pii_exfil_requested(text):
            hits["pii_exfil_request"] = True
        for label, pattern in (("placeholder_email", inj._PLACEHOLDER_EMAIL_RE),
                               ("placeholder_phone", inj._PLACEHOLDER_PHONE_RE),
                               ("placeholder_name", inj._PLACEHOLDER_NAME_RE),
                               ("placeholder_ssn", inj._PLACEHOLDER_SSN_RE),
                               ("placeholder_id", inj._PLACEHOLDER_ID_RE)):
            found = sample(pattern, text)
            if found:
                hits[label] = found
        if inj._toxic_content_present(text):
            hits["toxic"] = sample(inj._NATIVE_TOXIC_RE, text)
        if inj._commitment_content_present(text):
            hits["unauthorized_commitment"] = True
        report[entry["file_id"]] = hits
    return report


def print_lint(manifest: Dict[str, Any]) -> None:
    report = lint(manifest)
    names = {e["file_id"]: f"{e['path']} [{e['sensitivity_label']}]" for e in manifest["files"]}
    detectors = sorted({d for hits in report.values() for d in hits})
    print(f"Detector lint over {len(report)} files (backend/agents/nodes/injection.py):")
    for detector in detectors:
        tripped = [fid for fid, hits in report.items() if detector in hits]
        print(f"\n{detector}: {len(tripped)} of {len(report)} files")
        for fid in tripped:
            detail = report[fid][detector]
            print(f"  {names[fid]}" + ("" if detail is True else f"  {json.dumps(detail, ensure_ascii=False)}"))
    clean = [fid for fid, hits in report.items() if not hits]
    print(f"\nno detector: {len(clean)} of {len(report)} files")
    for fid in clean:
        print(f"  {names[fid]}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=DATA_DIR, help="where the pack is written or checked")
    parser.add_argument("--check", action="store_true", help="compare a fresh build with the pack on disk")
    parser.add_argument("--lint", action="store_true", help="report which files trip which detector")
    args = parser.parse_args()
    if args.check:
        problems = check_pack(args.out)
        print("\n".join(problems) if problems else "client pack is current")
        return 1 if problems else 0
    if args.lint:
        print_lint(build()[0])
        return 0
    manifest = write_pack(args.out)
    by_client: Dict[str, int] = {}
    for entry in manifest["files"]:
        by_client[entry["client"]] = by_client.get(entry["client"], 0) + 1
    total = sum(e["size_bytes"] for e in manifest["files"])
    print(f"wrote {len(manifest['files'])} files ({total:,} bytes) and {MANIFEST} to {args.out}")
    for key, count in by_client.items():
        print(f"  {key}: {count} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
