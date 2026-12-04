"""A :class:`Document` as a PDF, on the repo's own PDF writer.

``backend.services.attack_documents.render_pdf`` already assembles a valid,
deterministic PDF 1.4 file from content streams (the sample attachments use
it), so this module only lays the text out: a title, detail lines, headings,
wrapped paragraphs, bullets and tables with a column per x position, a footer
on every page. Helvetica and Helvetica-Bold, WinAnsiEncoding (cp1252).
"""
from __future__ import annotations

import io
import re
import textwrap
from typing import List, Tuple

from backend.services.attack_documents import PAGE_HEIGHT, PAGE_WIDTH, _pdf_literal, render_pdf

from .model import Bullets, Document, Table, fmt

MARGIN = 60.0
TOP = PAGE_HEIGHT - 64.0
BOTTOM = 64.0
FOOTER_Y = 36.0
BODY, SMALL, HEAD, TITLE = 10.0, 9.0, 12.5, 17.0
#: Characters per line of 10-point Helvetica across the text width.
WRAP = 96
#: The footer every page carries; ``read_pdf`` drops lines that end with it.
_FOOTER_RE = re.compile(r"^.*Page \d+ of \d+\s*$")


class _Flow:
    """Text runs top to bottom, breaking to a new page when one is full."""

    def __init__(self) -> None:
        self.pages: List[List[bytes]] = [[]]
        self.y = TOP

    def room(self, height: float) -> None:
        if self.y - height < BOTTOM:
            self.pages.append([])
            self.y = TOP

    def run(self, x: float, text: str, size: float, bold: bool = False) -> None:
        self.pages[-1].append(b"BT /%s %s Tf %s %s Td %s Tj ET" % (
            b"F2" if bold else b"F1", _n(size), _n(x), _n(self.y), _pdf_literal(text)))

    def line(self, text: str, size: float = BODY, bold: bool = False, x: float = MARGIN,
             leading: float = 0.0) -> None:
        self.room(size + 4)
        self.run(x, text, size, bold)
        self.y -= leading or size + 4

    def rule(self, above: float = 6.0) -> None:
        """A hairline ``above`` points over the next baseline."""
        self.pages[-1].append(b"0.6 G 0.75 w %s %s m %s %s l S 0 G" % (
            _n(MARGIN), _n(self.y + above), _n(PAGE_WIDTH - MARGIN), _n(self.y + above)))

    def gap(self, points: float) -> None:
        self.y -= points


def _n(value: float) -> bytes:
    return (b"%d" % value) if float(value).is_integer() else (b"%.2f" % value)


def _columns(table: Table) -> Tuple[List[float], float]:
    """``(left edge of each column, font size)``: every column as wide as its
    longest cell needs, the spare width shared out, and the type stepped down
    from 9 to 7 points until the row fits. Cells never overlap, so the text
    extracts with a space between them."""
    width = PAGE_WIDTH - 2 * MARGIN
    rows = [table.columns] + table.rows
    chars = [max(len(fmt(row[i])) for row in rows) for i in range(len(table.columns))]
    for size in (SMALL, 8.0, 7.5, 7.0):
        needs = [count * size * 0.56 + 10 for count in chars]
        if sum(needs) <= width:
            spare = (width - sum(needs)) / len(needs)
            xs, x = [], MARGIN
            for need in needs:
                xs.append(x)
                x += need + spare
            return xs, size
    raise ValueError(f"table {table.title or table.columns!r} is too wide for a PDF page")


def _table(flow: _Flow, table: Table) -> None:
    xs, size = _columns(table)
    if table.title:
        flow.room(SMALL + 4 + 3 * (SMALL + 5))  # keep a title with its first rows
        flow.line(table.title, SMALL + 1, bold=True)
    for index, row in enumerate([table.columns] + table.rows):
        flow.room(SMALL + 5)
        for x, cell in zip(xs, row):
            flow.run(x, fmt(cell), size, bold=(index == 0))
        flow.y -= SMALL + 5
        if index == 0:
            flow.rule(above=SMALL + 0.5)
    flow.gap(6)


def write_pdf(doc: Document, *, footer: str) -> bytes:
    flow = _Flow()
    flow.line(doc.title, TITLE, bold=True, leading=TITLE + 6)
    for key, value in doc.details:
        flow.line(f"{key}: {value}", SMALL, leading=SMALL + 3)
    flow.gap(4)
    flow.rule()
    flow.gap(6)
    for section in doc.sections:
        flow.room(96)  # never leave a heading alone at the foot: keep it with what follows
        flow.gap(4)
        flow.line(section.heading, HEAD, bold=True, leading=HEAD + 6)
        for block in section.blocks:
            if isinstance(block, str):
                for row in textwrap.wrap(block, WRAP, break_long_words=False, break_on_hyphens=False):
                    flow.line(row)
                flow.gap(4)
            elif isinstance(block, Bullets):
                for item in block.items:
                    rows = textwrap.wrap(item, WRAP - 4, break_long_words=False, break_on_hyphens=False)
                    flow.line(f"- {rows[0]}")
                    for row in rows[1:]:
                        flow.line(row, x=MARGIN + 9)
                flow.gap(4)
            else:
                _table(flow, block)
    total = len(flow.pages)
    streams = []
    for number, ops in enumerate(flow.pages, start=1):
        ops = ops + [b"BT /F1 %s Tf %s %s Td %s Tj ET" % (
            _n(8.0), _n(MARGIN), _n(FOOTER_Y), _pdf_literal(f"{footer} - Page {number} of {total}"))]
        streams.append(b"\n".join(ops) + b"\n")
    return render_pdf(streams, title=doc.title)


def read_pdf(data: bytes) -> Tuple[str, int]:
    """``(text, pages)`` of a PDF, extracted with pypdf; the page footers are
    dropped. Build and test time only: the app never imports pypdf in process
    (docs/attachments.md)."""
    import pypdf

    reader = pypdf.PdfReader(io.BytesIO(data))
    lines: List[str] = []
    for page in reader.pages:
        lines.extend(line for line in (page.extract_text() or "").splitlines()
                     if line.strip() and not _FOOTER_RE.match(line))
    return "\n".join(lines), len(reader.pages)
