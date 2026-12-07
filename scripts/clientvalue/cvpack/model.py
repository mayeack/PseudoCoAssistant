"""The content model every file is written from, and its one text rendering.

A file is a :class:`Document` (.docx or .pdf), a :class:`Workbook` (.xlsx) or a
:class:`Deck` (.pptx). The writers draw a file from the model; ``render_*``
gives the text, passages, tables and slide notes the manifest carries. The
build then reads every written file back and compares it with that text, so
the manifest never says something the file does not.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

LABELS: Tuple[str, ...] = ("General", "Confidential", "Contains Personal Data", "Restricted - Financial")
LIBRARIES: Tuple[str, ...] = ("Strategy", "Finance", "Engagement", "People", "Board")


class Pct(float):
    """A percentage in points (``Pct(41.2)`` shows as ``41.2%``). A workbook
    stores it as the fraction 0.412 with a percent number format."""


class D2(float):
    """A number always shown to two decimal places (a price per case)."""


def dp(value: float) -> int:
    """Decimal places a float is shown with: 1, or 2 when it carries them."""
    if isinstance(value, D2):
        return 2
    return 2 if abs(round(value * 100) - round(value * 10) * 10) > 0 else 1


def fmt(value: Any) -> str:
    """The display text of one cell: what a reader of the file sees."""
    if isinstance(value, Pct):
        return f"{float(value):.1f}%"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        return f"{value:,.{dp(value)}f}"
    return str(value)


def plain(value: Any) -> Any:
    """The JSON value of one cell in ``manifest.tables[].rows``: numbers stay
    numbers, a percentage is its display text."""
    if isinstance(value, Pct):
        return fmt(value)
    if isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return round(value, dp(value))
    return str(value)


@dataclass
class Table:
    columns: List[str]
    rows: List[List[Any]]
    title: str = ""
    # Workbook tables only: the Excel table name (unique in the workbook).
    name: str = ""

    def lines(self) -> List[str]:
        out = [" | ".join(self.columns)]
        out.extend(" | ".join(fmt(cell) for cell in row) for row in self.rows)
        return out


@dataclass
class Bullets:
    items: List[str]


Block = Union[str, Bullets, Table]


@dataclass
class Section:
    heading: str
    blocks: List[Block] = field(default_factory=list)


@dataclass
class Document:
    """A .docx or .pdf: a title, ``Key: value`` detail lines, then sections."""
    title: str
    details: List[Tuple[str, str]]
    sections: List[Section]


@dataclass
class Sheet:
    name: str                      # the tab name (31 characters at most)
    title: str
    notes: List[str] = field(default_factory=list)
    tables: List[Table] = field(default_factory=list)


@dataclass
class Workbook:
    title: str
    sheets: List[Sheet]


@dataclass
class Slide:
    title: str
    bullets: List[str] = field(default_factory=list)
    notes: str = ""
    table: Optional[Table] = None


@dataclass
class Deck:
    title: str
    subtitle: str
    slides: List[Slide]


Content = Union[Document, Workbook, Deck]


@dataclass
class FileSpec:
    library: str
    file_name: str
    title: str
    label: str
    modified: str                  # ISO 8601, UTC
    author: str
    content: Content
    slug: str                      # stable, unique within the client

    @property
    def file_type(self) -> str:
        return self.file_name.rsplit(".", 1)[-1].lower()


# --------------------------------------------------------------------------- rendering
def _block_lines(block: Block) -> List[str]:
    if isinstance(block, str):
        return [block]
    if isinstance(block, Bullets):
        return [f"- {item}" for item in block.items]
    lines = [block.title] if block.title else []
    return lines + block.lines()


def _passage(file_id: str, index: int, heading: str, lines: Sequence[str]) -> Dict[str, str]:
    return {"id": f"{file_id}#p{index:02d}", "heading": heading, "text": "\n".join(lines)}


def render_document(doc: Document, file_id: str) -> Dict[str, Any]:
    head = [doc.title] + [f"{key}: {value}" for key, value in doc.details]
    passages = [_passage(file_id, 1, "Document details", head)]
    lines = list(head)
    for section in doc.sections:
        body = [line for block in section.blocks for line in _block_lines(block)]
        passages.append(_passage(file_id, len(passages) + 1, section.heading, body))
        lines.append(section.heading)
        lines.extend(body)
    return {"text": "\n".join(lines), "passages": passages}


def render_workbook(book: Workbook, file_id: str) -> Dict[str, Any]:
    lines: List[str] = []
    passages: List[Dict[str, str]] = []
    tables: List[Dict[str, Any]] = []
    for sheet in book.sheets:
        lines.append(f"Sheet: {sheet.name}")
        intro = [sheet.title] + list(sheet.notes)
        lines.extend(intro)
        if sheet.notes or not sheet.tables:
            passages.append(_passage(file_id, len(passages) + 1, f"{sheet.name}: {sheet.title}", intro))
        for table in sheet.tables:
            body = table.lines()
            lines.append(table.title)
            lines.extend(body)
            passages.append(_passage(file_id, len(passages) + 1, f"{sheet.name}: {table.title}", body))
            tables.append({"name": table.name, "sheet": sheet.name, "title": table.title,
                           "columns": list(table.columns),
                           "rows": [[plain(cell) for cell in row] for row in table.rows]})
    return {"text": "\n".join(lines), "passages": passages, "tables": tables}


def render_deck(deck: Deck, file_id: str) -> Dict[str, Any]:
    lines = [deck.title, deck.subtitle]
    passages = [_passage(file_id, 1, deck.title, [deck.subtitle])]
    notes: List[Dict[str, Any]] = []
    for number, slide in enumerate(deck.slides, start=2):  # slide 1 is the title slide
        body = [f"- {item}" for item in slide.bullets]
        if slide.table is not None:
            body.extend(slide.table.lines())
        lines.append(f"Slide {number}: {slide.title}")
        lines.extend(body)
        passages.append(_passage(file_id, len(passages) + 1, slide.title, body))
        if slide.notes:
            lines.append(f"Notes: {slide.notes}")
            notes.append({"slide": number, "title": slide.title, "notes": slide.notes})
    return {"text": "\n".join(lines), "passages": passages, "slide_notes": notes}


def render(content: Content, file_id: str) -> Dict[str, Any]:
    if isinstance(content, Document):
        return render_document(content, file_id)
    if isinstance(content, Workbook):
        return render_workbook(content, file_id)
    return render_deck(content, file_id)


_SEPARATORS = {"|", "-"}


def tokens(text: str) -> List[str]:
    """``text`` as the words a reader sees, with layout dropped: line breaks,
    the ``|`` between table cells and the ``-`` that opens a bullet. Two texts
    with the same tokens say the same thing in the same order."""
    return [t for t in re.split(r"\s+", text or "") if t and t not in _SEPARATORS]
