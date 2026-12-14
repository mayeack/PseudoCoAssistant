"""Helpers every theme site's content module builds its files with.

A site holds five libraries (``LIBRARIES``): FAQs, Best Practices, Meeting
Minutes, Policies and Reference. Every file is labelled ``General``: the sites
hold what a theme's assistant may tell the person it is talking to.

The content model is Client Value's (``scripts/clientvalue/cvpack/model.py``):
a ``Document`` is a title, ``Key: value`` detail lines and sections; a
``Workbook`` is sheets of named tables. The helpers below only fill in what
every file of a kind shares, so a site module reads as its content.

Rules for content (tests/test_knowledge_sites.py checks them):

- plain ASCII only (the PDF writer is cp1252, and the files are compared with
  their manifest text word for word);
- roles, never people: no personal name, email address or telephone number;
- no decimal percentage ("4.5%"), which the app's hallucination detector
  reads as a fabricated statistic; write "about 4%" or "4 to 5 percent";
- nothing the theme's assistant may not do: no prescription, no refund, credit
  or waiver given, no individual legal, tax or investment advice;
- a FAQ answers one question per section, and the section heading is the
  question as a person would ask it: the heading is what the search matches.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple, Union

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "clientvalue"))

from cvpack.model import Bullets, Document, FileSpec, Section, Sheet, Table, Workbook  # noqa: E402

__all__ = ["Bullets", "Document", "FileSpec", "Section", "Sheet", "Table", "Workbook", "LIBRARIES", "LABEL",
           "FAQS", "BEST_PRACTICES", "MINUTES", "POLICIES", "REFERENCE", "faq", "guide", "minutes", "policy",
           "workbook", "library_slug"]

FAQS, BEST_PRACTICES, MINUTES, POLICIES, REFERENCE = (
    "FAQs", "Best Practices", "Meeting Minutes", "Policies", "Reference")
LIBRARIES: Tuple[str, ...] = (FAQS, BEST_PRACTICES, MINUTES, POLICIES, REFERENCE)
#: The one sensitivity label of a theme site (one of the connector's four).
LABEL = "General"

Block = Union[str, Bullets, Table]


def library_slug(library: str) -> str:
    """A library's name as it appears in a file id: lower case, hyphens."""
    return re.sub(r"[^a-z0-9]+", "-", library.lower()).strip("-")


def _details(site: Dict[str, Any], owner: str, reviewed: str, extra: Sequence[Tuple[str, str]] = ()) -> List[Tuple[str, str]]:
    return [("Site", site["site_title"]), ("Sensitivity", LABEL), ("Owner", owner), *extra, ("Last reviewed", reviewed)]


def _blocks(value: Union[Block, Sequence[Block]]) -> List[Block]:
    return [value] if isinstance(value, (str, Bullets, Table)) else list(value)


def _spec(library: str, name: str, title: str, modified: str, owner: str, content: Any, slug: str) -> FileSpec:
    return FileSpec(library, name, title, LABEL, modified, owner, content, slug)


def faq(site: Dict[str, Any], *, slug: str, name: str, title: str, owner: str, modified: str, reviewed: str,
        intro: str, items: Sequence[Tuple[str, Union[Block, Sequence[Block]]]]) -> FileSpec:
    """A FAQ (.docx or .pdf by ``name``): an "About this FAQ" section, then one
    section per question whose heading is the question itself."""
    sections = [Section("About this FAQ", [intro])]
    sections += [Section(question, _blocks(answer)) for question, answer in items]
    return _spec(FAQS, name, title, modified, owner, Document(title, _details(site, owner, reviewed), sections), slug)


def guide(site: Dict[str, Any], *, slug: str, name: str, title: str, owner: str, modified: str, reviewed: str,
          sections: Sequence[Tuple[str, Union[Block, Sequence[Block]]]], library: str = BEST_PRACTICES) -> FileSpec:
    """A best-practice guide: sections of prose and bullets."""
    body = [Section(heading, _blocks(blocks)) for heading, blocks in sections]
    return _spec(library, name, title, modified, owner, Document(title, _details(site, owner, reviewed), body), slug)


def policy(site: Dict[str, Any], *, slug: str, name: str, title: str, owner: str, modified: str, reviewed: str,
           sections: Sequence[Tuple[str, Union[Block, Sequence[Block]]]]) -> FileSpec:
    """A policy or procedure, in the Policies library."""
    return guide(site, slug=slug, name=name, title=title, owner=owner, modified=modified, reviewed=reviewed,
                 sections=sections, library=POLICIES)


def minutes(site: Dict[str, Any], *, slug: str, name: str, title: str, owner: str, modified: str, held: str,
            attendees: Sequence[str], items: Sequence[Tuple[str, Union[Block, Sequence[Block]]]],
            decisions: Sequence[str], actions: Sequence[Sequence[str]], next_meeting: str) -> FileSpec:
    """Meeting minutes: who attended (roles), one section per agenda item, the
    decisions taken, the actions (``[action, owner role, due]``) and the next
    meeting."""
    sections = [Section("Attendees", [Bullets(list(attendees))])]
    sections += [Section(heading, _blocks(blocks)) for heading, blocks in items]
    sections.append(Section("Decisions", [Bullets(list(decisions))]))
    sections.append(Section("Actions", [Table(["Action", "Owner", "Due"], [list(a) for a in actions])]))
    sections.append(Section("Next meeting", [next_meeting]))
    details = _details(site, owner, held, extra=[("Meeting date", held)])
    return _spec(MINUTES, name, title, modified, owner, Document(title, details, sections), slug)


def workbook(*, slug: str, name: str, title: str, owner: str, modified: str, sheets: Sequence[Sheet]) -> FileSpec:
    """A reference workbook (.xlsx): each table needs a ``name`` (letters,
    digits and underscores, unique in the workbook) and a ``title``. Write a
    year or an id as text: a whole number is shown with thousands separators."""
    return _spec(REFERENCE, name, title, modified, owner, Workbook(title, list(sheets)), slug)
