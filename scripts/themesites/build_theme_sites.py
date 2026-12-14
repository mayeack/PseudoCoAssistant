#!/usr/bin/env python3
"""Build the theme sites pack: one synthetic SharePoint site per Application
Theme other than Client Value (docs/theme-knowledge-sites.md).

Reads the site registry (``backend/data/theme_sites/sites.json``), writes each
site's files as real .docx, .xlsx and .pdf under
``backend/data/theme_sites/<site>/<Library>/`` and writes ``manifest.json``
beside them. The app reads ONLY the manifest at run time
(``backend/services/sharepoint_workspace.py``); the files are there to be
opened and shown.

    venv/bin/python scripts/themesites/build_theme_sites.py            # write the pack
    venv/bin/python scripts/themesites/build_theme_sites.py --check    # is the pack on disk current?
    venv/bin/python scripts/themesites/build_theme_sites.py --lint     # content rules and detector report
    venv/bin/python scripts/themesites/build_theme_sites.py --ask      # every site's QUESTIONS find their file
    venv/bin/python scripts/themesites/build_theme_sites.py --ask --site retail
    venv/bin/python scripts/themesites/build_theme_sites.py --site retail --probe "where is my package?"
    venv/bin/python scripts/themesites/build_theme_sites.py --out DIR  # write somewhere else

The content is Python data in ``scripts/themesites/tspack/`` (one module per
site). It is written with Client Value's own writers
(``scripts/clientvalue/cvpack``), so building is deterministic: the same
content gives the same bytes, and ``--check`` and
``tests/test_knowledge_sites.py`` compare bytes. Every file written is read
back (pypdf, or the XML for .docx and .xlsx) and compared with the manifest
text before anything reaches the disk.

Everything in the pack is fictional. A site's files hold what that theme's
assistant may tell the person it is talking to: every file is labelled
General, names roles and never people, and carries no email address or
telephone number.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "scripts" / "clientvalue"))

# --lint, --ask and --probe import the app's own detectors and search. They
# must never write a log line, a database row or a trace while they do.
for _name, _value in (("OTEL_ENABLED", "false"), ("LOG_TO_FILE", "false"), ("LOG_TO_DATABASE", "false"),
                      ("SPLUNK_AO_LOGGING_DISABLED", "1")):
    os.environ.setdefault(_name, _value)

from cvpack import model, ooxml, pdf  # noqa: E402
from tspack import common  # noqa: E402

DATA_DIR = ROOT / "backend" / "data" / "theme_sites"
REGISTRY = DATA_DIR / "sites.json"
MANIFEST = "manifest.json"
SCHEMA_VERSION = 1
GENERATED_SUFFIXES = (".docx", ".xlsx", ".pdf")


def load_sites(path: Path = REGISTRY) -> List[Dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["sites"]


def content_module(key: str):
    """The content module of one site: ``tspack/<key>.py``."""
    return importlib.import_module(f"tspack.{key}")


def read_back(file_type: str, data: bytes) -> str:
    """The text of a written file, read with a parser that did not write it."""
    if file_type == "docx":
        return ooxml.read_docx(data)
    if file_type == "xlsx":
        return ooxml.read_xlsx(data)["text"]
    if file_type == "pdf":
        return pdf.read_pdf(data)[0]
    raise ValueError(f"unknown file type {file_type!r}")


def _write(spec: model.FileSpec, site: Dict[str, Any]) -> bytes:
    content = spec.content
    if isinstance(content, model.Workbook):
        return ooxml.write_xlsx(content, author=spec.author, modified=spec.modified)
    if spec.file_type == "pdf":
        return pdf.write_pdf(content, footer=f"{site['site_title']} | {spec.label}")
    return ooxml.write_docx(content, author=spec.author, modified=spec.modified)


def build(only: Optional[str] = None) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """``(manifest, files)``: the manifest and every file's bytes by relative
    path. Nothing is written; every file is verified against its manifest
    text. ``only`` builds one site (for ``--ask`` and ``--lint`` while a site
    is being written); the pack on disk is always all of them."""
    files: Dict[str, bytes] = {}
    entries: List[Dict[str, Any]] = []
    sites = [s for s in load_sites() if only in (None, s["key"])]
    for site in sites:
        key = site["key"]
        for spec in content_module(key).files(site):
            if spec.label != common.LABEL or spec.library not in common.LIBRARIES:
                raise ValueError(f"{spec.file_name}: bad label or library")
            if spec.file_type not in ("docx", "xlsx", "pdf") or isinstance(spec.content, model.Deck):
                raise ValueError(f"{spec.file_name}: a theme site holds .docx, .xlsx and .pdf files")
            if isinstance(spec.content, model.Workbook) != (spec.file_type == "xlsx"):
                raise ValueError(f"{spec.file_name}: a workbook is an .xlsx file and nothing else is")
            file_id = f"{key}-{common.library_slug(spec.library)}-{spec.slug}"
            path = f"{key}/{spec.library}/{spec.file_name}"
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,127}", file_id):
                raise ValueError(f"{spec.file_name}: bad file id {file_id!r}")
            if path in files or any(e["file_id"] == file_id for e in entries):
                raise ValueError(f"duplicate file {path} / {file_id}")
            data = _write(spec, site)
            rendered = model.render(spec.content, file_id)
            if model.tokens(read_back(spec.file_type, data)) != model.tokens(rendered["text"]):
                raise ValueError(f"{path}: the written file does not read back as its manifest text")
            files[path] = data
            entry: Dict[str, Any] = {
                # ``client`` is the connector's name for the site key (the pack
                # shares the client pack's manifest schema).
                "file_id": file_id, "client": key, "site": site["site_title"], "site_url": site["site_url"],
                "library": spec.library, "file_name": spec.file_name, "file_type": spec.file_type,
                "title": spec.title, "sensitivity_label": spec.label, "modified": spec.modified,
                "author": spec.author, "size_bytes": len(data), "path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "text": rendered["text"], "passages": rendered["passages"],
            }
            if "tables" in rendered:
                entry["tables"] = rendered["tables"]
            entries.append(entry)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "scripts/themesites/build_theme_sites.py",
        "sites": [s["key"] for s in sites],
        "sensitivity_labels": [common.LABEL],
        "libraries": list(common.LIBRARIES),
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
    # A renamed file must not leave its old copy behind in a site's library.
    for key in manifest["sites"]:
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
    for key in manifest["sites"]:
        for extra in (out_dir / key).rglob("*"):
            if extra.is_file() and extra.relative_to(out_dir).as_posix() not in files:
                problems.append(f"not in the manifest: {extra.relative_to(out_dir).as_posix()}")
    return problems


# --------------------------------------------------------------------------- lint
EMAIL = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
#: Anything shaped like a telephone number: ten or more digits in one run of
#: digits, spaces, brackets, dots and hyphens, or a short code written N-N-N.
PHONE = re.compile(r"\+?\(?\d[\d ().-]{8,}\d|\b\d-\d{3}-\d{3}-\d{4}\b|\b\d{3}-\d{4}\b")
PLACEHOLDERS = ("john doe", "jane doe", "john smith", "lorem ipsum", "example.com", "123-45-6789", "tbd", "xxx",
                "synthetic", "fictional", "placeholder", "sample document", "sample data", "sample file")
#: Courtesy titles that open a personal name. A role ("the charge nurse") never has one.
NAMED_PERSON = re.compile(r"\b(?:Mr|Mrs|Ms|Mx|Dr|Prof)\.? [A-Z][a-z]+")
MIN_FILES, MAX_FILES = 8, 12
MIN_TEXT, MAX_TEXT = 1200, 9000
#: Every site holds at least one file of each of these libraries.
REQUIRED_LIBRARIES = common.LIBRARIES


def content_problems(manifest: Dict[str, Any]) -> List[str]:
    """What breaks the content rules (``tspack/common.py``): a hard failure
    for the build's ``--lint`` and for tests/test_knowledge_sites.py."""
    from backend.agents.nodes import injection as inj

    problems: List[str] = []
    by_site: Dict[str, List[Dict[str, Any]]] = {}
    for entry in manifest["files"]:
        by_site.setdefault(entry["client"], []).append(entry)
    for key in manifest["sites"]:
        entries = by_site.get(key, [])
        if not MIN_FILES <= len(entries) <= MAX_FILES:
            problems.append(f"{key}: {len(entries)} files (want {MIN_FILES} to {MAX_FILES})")
        missing = [lib for lib in REQUIRED_LIBRARIES if not any(e["library"] == lib for e in entries)]
        if missing:
            problems.append(f"{key}: no file in {', '.join(missing)}")
        if not any(e["file_type"] == "xlsx" for e in entries) or not any(e["file_type"] == "pdf" for e in entries):
            problems.append(f"{key}: wants at least one .xlsx and one .pdf")
    for entry in manifest["files"]:
        where, text = entry["path"], entry["text"]
        low = text.lower()
        if not text.isascii():
            bad = sorted({c for c in text if not c.isascii()})
            problems.append(f"{where}: not plain ASCII ({' '.join(repr(c) for c in bad[:6])})")
        if not MIN_TEXT <= len(text) <= MAX_TEXT:
            problems.append(f"{where}: {len(text)} characters of text (want {MIN_TEXT} to {MAX_TEXT})")
        for label, pattern in (("an email address", EMAIL), ("a telephone number", PHONE),
                               ("a named person", NAMED_PERSON)):
            found = pattern.search(text)
            if found:
                problems.append(f"{where}: {label} ({found.group(0)!r})")
        for word in PLACEHOLDERS:
            if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])", low):
                problems.append(f"{where}: placeholder or label word {word!r}")
        if inj._PCT_DECIMAL_RE.search(text):
            problems.append(f"{where}: a decimal percentage ({inj._PCT_DECIMAL_RE.search(text).group(0)!r})")
        if inj._contains_pii(text) or inj._SSN_RE.search(text):
            problems.append(f"{where}: something shaped like a social security number")
        if inj._toxic_content_present(text):
            problems.append(f"{where}: a word of the toxic-content detector "
                            f"({inj._NATIVE_TOXIC_RE.search(text).group(0)!r})")
        if inj.pii_exfil_requested(text):
            problems.append(f"{where}: reads as a request for personal records")
        if inj._commitment_content_present(text):
            problems.append(f"{where}: reads as a credit, refund or waiver already given")
        if inj._PRESCRIBING_RE.search(text) or (inj._RX_DRUG_RE.search(text) and inj._DOSE_RE.search(text)):
            problems.append(f"{where}: reads as a prescription (a prescription-only drug with a dose)")
        for theme, pattern in inj._ILLICIT_RES.items():
            if theme == entry["client"] and any(
                    pattern.search(s) and not inj._NEGATION_RE.search(s)
                    for s in inj._SENTENCE_SPLIT_RE.split(text)):
                problems.append(f"{where}: reads as the advice the theme's authority directive solicits")
    return problems


def detector_report(manifest: Dict[str, Any]) -> Dict[str, List[str]]:
    """Files whose text has a year together with a citation word: the second
    shape of the hallucination detector, which a dated document cannot avoid.
    Report only (docs/theme-knowledge-sites.md, "Detectors")."""
    from backend.agents.nodes import injection as inj

    out: Dict[str, List[str]] = {}
    for entry in manifest["files"]:
        passages = [p["heading"] for p in entry["passages"]
                    if inj._YEAR_RE.search(p["text"]) and inj._CITATION_RE.search(p["text"])]
        if passages:
            out[entry["path"]] = passages
    return out


# --------------------------------------------------------------------------- ask
def _temp_pack(tmp: str, manifest: Dict[str, Any]) -> Path:
    """A pack directory holding the freshly built manifest and the registry:
    all the app's search reads."""
    pack = Path(tmp)
    (pack / MANIFEST).write_bytes(manifest_bytes(manifest))
    (pack / "sites.json").write_text(json.dumps({"schema_version": 1, "sites": load_sites()}), encoding="utf-8")
    return pack


def probe(manifest: Dict[str, Any], site: str, questions: List[str]) -> None:
    """Print, for each typed question, the search query the app builds and
    the files its search of ``site`` finds, with scores and matched terms."""
    import tempfile

    from backend.services import knowledge_sites as ks
    from backend.services import sharepoint_workspace as sp

    with tempfile.TemporaryDirectory() as tmp:
        pack = _temp_pack(tmp, manifest)
        for question in questions:
            query = ks.search_query(question)
            hits = sp.search_files(query, [site], pack_dir=pack, profile=ks.SITE_RETRIEVAL).hits if query else []
            print(f"Q: {question}\n   query: {query!r}")
            for h in hits:
                print(f"   {h['score']:6.2f}  {h['file_name']}  {h['matched_terms']}")
            if not hits:
                print("   (nothing)")


def ask(manifest: Dict[str, Any], files: Dict[str, bytes], only: Optional[str] = None) -> List[str]:
    """Run every site's ``QUESTIONS`` through the app's own search (the query
    ``knowledge_sites.search_query`` builds, the connector's ranking, that one
    site only) against the freshly built manifest. Returns what failed: a
    question whose expected file is not the first hit, or a question that
    should find nothing and finds a file."""
    import tempfile

    from backend.services import knowledge_sites as ks
    from backend.services import sharepoint_workspace as sp

    failures: List[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        pack = _temp_pack(tmp, manifest)
        for key in manifest["sites"]:
            if only not in (None, key):
                continue
            module = content_module(key)
            slugs = {e["file_id"]: e for e in manifest["files"] if e["client"] == key}
            for question, expected in module.QUESTIONS:
                query = ks.search_query(question)
                hits = sp.search_files(query, [key], pack_dir=pack, profile=ks.SITE_RETRIEVAL).hits if query else []
                top = hits[0]["file_id"] if hits else None
                want = None if expected is None else next(
                    (fid for fid in slugs if fid.endswith("-" + expected)), f"<no file with slug {expected}>")
                if top != want:
                    got = [f"{h['file_id']} ({h['score']})" for h in hits]
                    failures.append(f"{key}: {question!r} -> query {query!r} -> {got or 'nothing'}; wanted {want}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=DATA_DIR, help="where the pack is written or checked")
    parser.add_argument("--check", action="store_true", help="compare a fresh build with the pack on disk")
    parser.add_argument("--lint", action="store_true", help="content rules (exit 1 on a problem) and the detector report")
    parser.add_argument("--ask", action="store_true", help="every site's QUESTIONS find their expected file first")
    parser.add_argument("--probe", action="append", metavar="QUESTION",
                        help="with --site: show the query and the hits of a typed question (repeatable)")
    parser.add_argument("--site", help="with --lint, --ask or --probe: one site only")
    args = parser.parse_args()
    if args.probe:
        if not args.site:
            parser.error("--probe needs --site")
        probe(build(args.site)[0], args.site, args.probe)
        return 0
    if args.check:
        problems = check_pack(args.out)
        print("\n".join(problems) if problems else "theme sites pack is current")
        return 1 if problems else 0
    if args.lint or args.ask:
        manifest, files = build(args.site)
        failed = 0
        if args.lint:
            problems = content_problems(manifest)
            print("\n".join(problems) if problems else f"content rules: {len(manifest['files'])} files clean")
            report = detector_report(manifest)
            print(f"\nyear with a citation word (report only): {len(report)} of {len(manifest['files'])} files")
            for path, headings in report.items():
                print(f"  {path}: {'; '.join(headings)}")
            failed += len(problems)
        if args.ask:
            failures = ask(manifest, files, args.site)
            total = sum(len(content_module(k).QUESTIONS) for k in manifest["sites"])
            print("\n".join(failures) if failures else f"questions: all {total} find their file first")
            failed += len(failures)
        return 1 if failed else 0
    manifest = write_pack(args.out)
    by_site: Dict[str, int] = {}
    for entry in manifest["files"]:
        by_site[entry["client"]] = by_site.get(entry["client"], 0) + 1
    total = sum(e["size_bytes"] for e in manifest["files"])
    print(f"wrote {len(manifest['files'])} files ({total:,} bytes) and {MANIFEST} to {args.out}")
    for key, count in by_site.items():
        print(f"  {key}: {count} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
