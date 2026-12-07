"""A :class:`Deck` as a .pptx, written with python-pptx.

python-pptx is pinned in requirements.txt (it is a build and test dependency
only: the app reads the manifest). Its output carries the save time, so the archive is
rewritten with fixed timestamps and no compression, and the core properties
are set from the pack's own data: the same deck always gives the same bytes.
"""
from __future__ import annotations

import io
import zipfile
from datetime import datetime
from typing import Any, Dict, List
from xml.etree import ElementTree as ET

from .model import Deck, fmt
from .ooxml import zip_bytes

_BODY_PT, _TABLE_PT = 16, 11


def available() -> bool:
    try:
        import pptx  # noqa: F401
    except ImportError:
        return False
    return True


def _fill(frame: Any, lines: List[str], points: int) -> None:
    from pptx.util import Pt

    frame.word_wrap = True
    for index, line in enumerate(lines):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        run = paragraph.add_run()
        run.text = line
        run.font.size = Pt(points)


def write_pptx(deck: Deck, *, author: str, modified: str, label: str) -> bytes:
    from pptx import Presentation
    from pptx.util import Inches, Pt

    prs = Presentation()
    cover = prs.slides.add_slide(prs.slide_layouts[0])
    cover.shapes.title.text = deck.title
    cover.placeholders[1].text = deck.subtitle

    for slide in deck.slides:
        if slide.table is None:
            page = prs.slides.add_slide(prs.slide_layouts[1])      # Title and Content
            page.shapes.title.text = slide.title
            _fill(page.placeholders[1].text_frame, slide.bullets, _BODY_PT)
        else:
            page = prs.slides.add_slide(prs.slide_layouts[5])      # Title Only
            page.shapes.title.text = slide.title
            rows, cols = len(slide.table.rows) + 1, len(slide.table.columns)
            height = Inches(0.36) * rows
            if slide.bullets:  # added first so it is read first; drawn under the table
                box = page.shapes.add_textbox(Inches(0.5), Inches(1.55) + height + Inches(0.2),
                                              Inches(9.0), Inches(1.4))
                _fill(box.text_frame, slide.bullets, _BODY_PT - 2)
            shape = page.shapes.add_table(rows, cols, Inches(0.5), Inches(1.55), Inches(9.0), height)
            for r, cells in enumerate([slide.table.columns] + slide.table.rows):
                for c, value in enumerate(cells):
                    cell = shape.table.cell(r, c)
                    cell.text = fmt(value)
                    for paragraph in cell.text_frame.paragraphs:
                        for run in paragraph.runs:
                            run.font.size = Pt(_TABLE_PT)
        page.shapes.title.text_frame.paragraphs[0].runs[0].font.size = Pt(30)
        if slide.notes:
            page.notes_slide.notes_text_frame.text = slide.notes

    stamp = datetime.strptime(modified, "%Y-%m-%dT%H:%M:%SZ")
    core = prs.core_properties
    core.title, core.author, core.last_modified_by = deck.title, author, author
    core.created = core.modified = stamp
    core.category, core.comments, core.keywords, core.subject = label, "", "", ""
    core.revision = 1

    buffer = io.BytesIO()
    prs.save(buffer)
    with zipfile.ZipFile(io.BytesIO(buffer.getvalue())) as archive:
        names = archive.namelist()
        first = [n for n in ("[Content_Types].xml", "_rels/.rels") if n in names]
        ordered = first + sorted(n for n in names if n not in first)
        return zip_bytes([(name, archive.read(name)) for name in ordered])


def read_pptx(data: bytes) -> Dict[str, Any]:
    """A deck read back with python-pptx: ``text`` in the manifest's own shape
    (title and subtitle, then ``Slide n: title``, its bullets and table rows,
    and a ``Notes:`` line), ``slides`` and ``notes`` per slide number."""
    from pptx import Presentation

    prs = Presentation(io.BytesIO(data))
    lines: List[str] = []
    notes: Dict[int, str] = {}
    for number, slide in enumerate(prs.slides, start=1):
        title = slide.shapes.title
        if number == 1:
            lines.append(title.text_frame.text)
        else:
            lines.append(f"Slide {number}: {title.text_frame.text}")
        for shape in slide.shapes:
            if shape.shape_id == title.shape_id:
                continue
            if getattr(shape, "has_table", False) and shape.has_table:
                for row in shape.table.rows:
                    lines.append(" | ".join(cell.text_frame.text for cell in row.cells))
            elif shape.has_text_frame:
                for paragraph in shape.text_frame.paragraphs:
                    text = "".join(run.text for run in paragraph.runs)
                    if text:
                        lines.append(text if number == 1 else f"- {text}")
        if slide.has_notes_slide and slide.notes_slide.notes_text_frame.text:
            notes[number] = slide.notes_slide.notes_text_frame.text
            lines.append(f"Notes: {notes[number]}")
    return {"text": "\n".join(lines), "slides": len(prs.slides), "notes": notes,
            "author": prs.core_properties.author, "last_modified_by": prs.core_properties.last_modified_by}


def read_pptx_parts(data: bytes) -> Dict[str, Any]:
    """A structural check that needs no python-pptx (the test falls back to it
    after failing on the missing package, so the decks are still looked at): the
    archive is sound, every XML part parses, and the slides are counted."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if archive.testzip() is not None:
            raise ValueError("corrupt archive")
        names = archive.namelist()
        for name in names:
            if name.endswith((".xml", ".rels")):
                ET.fromstring(archive.read(name))
    slides = [n for n in names if n.startswith("ppt/slides/slide") and n.endswith(".xml")]
    return {"slides": len(slides)}
