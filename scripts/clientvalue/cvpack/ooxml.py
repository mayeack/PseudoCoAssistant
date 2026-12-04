"""Stdlib writers and readers for .docx and .xlsx (zipfile + XML).

python-docx and openpyxl are not in the venv, and nothing may be installed, so
the two formats are written by hand: the smallest set of parts Word and Excel
open without a repair prompt. Every archive is written with fixed timestamps,
a fixed part order and no compression, so the same content always gives the
same bytes on any machine.
"""
from __future__ import annotations

import io
import re
import zipfile
from typing import Any, Dict, List, Sequence, Tuple
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from .model import Bullets, Document, Pct, Table, Workbook, dp, fmt

ZIP_DATE = (2026, 1, 1, 0, 0, 0)
XML_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'

_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
_DOC_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_S = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def zip_bytes(parts: Sequence[Tuple[str, bytes]]) -> bytes:
    """A deterministic archive: parts in the order given, stored, dated ZIP_DATE."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, data in parts:
            info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def _x(text: Any) -> str:
    return escape(str(text), {'"': "&quot;"})


def _rels(items: Sequence[Tuple[str, str, str]]) -> bytes:
    body = "".join(f'<Relationship Id="{rid}" Type="{_DOC_REL}/{kind}" Target="{target}"/>'
                   for rid, kind, target in items)
    return (XML_HEAD + f'<Relationships xmlns="{_PKG_REL}">{body}</Relationships>').encode("utf-8")


def _root_rels(main: str) -> bytes:
    core = "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties"
    return (XML_HEAD + f'<Relationships xmlns="{_PKG_REL}">'
            f'<Relationship Id="rId1" Type="{_DOC_REL}/officeDocument" Target="{main}"/>'
            f'<Relationship Id="rId2" Type="{core}" Target="docProps/core.xml"/>'
            f'<Relationship Id="rId3" Type="{_DOC_REL}/extended-properties" Target="docProps/app.xml"/>'
            "</Relationships>").encode("utf-8")


def _core(title: str, author: str, modified: str) -> bytes:
    return (XML_HEAD + '<cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f"<dc:title>{_x(title)}</dc:title><dc:creator>{_x(author)}</dc:creator>"
            f"<cp:lastModifiedBy>{_x(author)}</cp:lastModifiedBy>"
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{modified}</dcterms:created>'
            f'<dcterms:modified xsi:type="dcterms:W3CDTF">{modified}</dcterms:modified>'
            "</cp:coreProperties>").encode("utf-8")


def _app(application: str) -> bytes:
    return (XML_HEAD + '<Properties '
            'xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
            f"<Application>{application}</Application></Properties>").encode("utf-8")


def _content_types(overrides: Sequence[Tuple[str, str]]) -> bytes:
    body = "".join(f'<Override PartName="{part}" ContentType="{kind}"/>' for part, kind in overrides)
    return (XML_HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f"{body}</Types>").encode("utf-8")


_CORE_TYPE = "application/vnd.openxmlformats-package.core-properties+xml"
_APP_TYPE = "application/vnd.openxmlformats-officedocument.extended-properties+xml"


# --------------------------------------------------------------------------- .docx
_WML = "application/vnd.openxmlformats-officedocument.wordprocessingml"

_DOCX_STYLES = (
    XML_HEAD + f'<w:styles xmlns:w="{_W}">'
    '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/>'
    '<w:sz w:val="22"/><w:lang w:val="en-US"/></w:rPr></w:rPrDefault>'
    '<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault>'
    "</w:docDefaults>"
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
    '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/>'
    '<w:pPr><w:spacing w:after="80"/></w:pPr><w:rPr><w:b/><w:sz w:val="40"/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="Details"><w:name w:val="Details"/><w:basedOn w:val="Normal"/>'
    '<w:pPr><w:spacing w:after="0"/></w:pPr><w:rPr><w:color w:val="555555"/><w:sz w:val="20"/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/>'
    '<w:pPr><w:keepNext/><w:spacing w:before="280" w:after="100"/><w:outlineLvl w:val="0"/></w:pPr>'
    '<w:rPr><w:b/><w:color w:val="1F3864"/><w:sz w:val="28"/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="TableTitle"><w:name w:val="Table Title"/><w:basedOn w:val="Normal"/>'
    '<w:pPr><w:keepNext/><w:spacing w:before="120" w:after="60"/></w:pPr><w:rPr><w:b/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="ListBullet"><w:name w:val="List Bullet"/><w:basedOn w:val="Normal"/>'
    '<w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr><w:spacing w:after="60"/></w:pPr></w:style>'
    '<w:style w:type="table" w:default="1" w:styleId="TableNormal"><w:name w:val="Normal Table"/>'
    '<w:tblPr><w:tblCellMar><w:left w:w="108" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar>'
    "</w:tblPr></w:style></w:styles>"
).encode("utf-8")

_DOCX_NUMBERING = (
    XML_HEAD + f'<w:numbering xmlns:w="{_W}">'
    '<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>'
    '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="&#8226;"/>'
    '<w:lvlJc w:val="left"/><w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'
    '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>'
).encode("utf-8")


def _para(text: str, style: str = "", bold: bool = False) -> str:
    ppr = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ""
    rpr = "<w:rPr><w:b/></w:rPr>" if bold else ""
    return f'<w:p>{ppr}<w:r>{rpr}<w:t xml:space="preserve">{_x(text)}</w:t></w:r></w:p>'


def _docx_table(table: Table) -> str:
    edge = '<w:{0} w:val="single" w:sz="4" w:space="0" w:color="999999"/>'
    borders = "".join(edge.format(side) for side in ("top", "left", "bottom", "right", "insideH", "insideV"))
    width = 9360 // max(1, len(table.columns))
    grid = "".join(f'<w:gridCol w:w="{width}"/>' for _ in table.columns)

    def row(cells: Sequence[Any], header: bool) -> str:
        shade = '<w:shd w:val="clear" w:color="auto" w:fill="E7ECF4"/>' if header else ""
        tcs = "".join(f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{shade}</w:tcPr>'
                      f"{_para(fmt(cell), bold=header)}</w:tc>" for cell in cells)
        return f"<w:tr>{'<w:trPr><w:tblHeader/></w:trPr>' if header else ''}{tcs}</w:tr>"

    rows = row(table.columns, True) + "".join(row(r, False) for r in table.rows)
    return (f'<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/><w:tblBorders>{borders}</w:tblBorders>'
            f'<w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>{grid}</w:tblGrid>{rows}</w:tbl>')


def write_docx(doc: Document, *, author: str, modified: str) -> bytes:
    body: List[str] = [_para(doc.title, "Title")]
    body.extend(_para(f"{key}: {value}", "Details") for key, value in doc.details)
    for section in doc.sections:
        body.append(_para(section.heading, "Heading1"))
        for block in section.blocks:
            if isinstance(block, str):
                body.append(_para(block))
            elif isinstance(block, Bullets):
                body.extend(_para(item, "ListBullet") for item in block.items)
            else:
                if block.title:
                    body.append(_para(block.title, "TableTitle"))
                body.append(_docx_table(block))
                body.append("<w:p/>")  # Word wants a paragraph after a table
    sect = ('<w:sectPr><w:pgSz w:w="12240" w:h="15840"/>'
            '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" '
            'w:header="708" w:footer="708" w:gutter="0"/></w:sectPr>')
    document = (XML_HEAD + f'<w:document xmlns:w="{_W}"><w:body>{"".join(body)}{sect}</w:body></w:document>')
    return zip_bytes([
        ("[Content_Types].xml", _content_types([
            ("/word/document.xml", f"{_WML}.document.main+xml"),
            ("/word/styles.xml", f"{_WML}.styles+xml"),
            ("/word/numbering.xml", f"{_WML}.numbering+xml"),
            ("/docProps/core.xml", _CORE_TYPE), ("/docProps/app.xml", _APP_TYPE)])),
        ("_rels/.rels", _root_rels("word/document.xml")),
        ("docProps/core.xml", _core(doc.title, author, modified)),
        ("docProps/app.xml", _app("Microsoft Office Word")),
        ("word/document.xml", document.encode("utf-8")),
        ("word/_rels/document.xml.rels", _rels([("rId1", "styles", "styles.xml"),
                                                ("rId2", "numbering", "numbering.xml")])),
        ("word/styles.xml", _DOCX_STYLES),
        ("word/numbering.xml", _DOCX_NUMBERING),
    ])


def read_docx(data: bytes) -> str:
    """The text of a .docx, read from its XML: one line per paragraph (a bullet
    opens with ``- ``) and one ``a | b | c`` line per table row."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if archive.testzip() is not None:
            raise ValueError("corrupt archive")
        for name in archive.namelist():
            if name.endswith((".xml", ".rels")):
                ET.fromstring(archive.read(name))
        root = ET.fromstring(archive.read("word/document.xml"))
    w = f"{{{_W}}}"

    def text_of(node: ET.Element) -> str:
        return "".join(t.text or "" for t in node.iter(f"{w}t"))

    lines: List[str] = []
    for child in root.find(f"{w}body"):
        if child.tag == f"{w}p":
            style = child.find(f"{w}pPr/{w}pStyle")
            text = text_of(child)
            if text:
                bullet = style is not None and style.get(f"{w}val") == "ListBullet"
                lines.append(f"- {text}" if bullet else text)
        elif child.tag == f"{w}tbl":
            for row in child.iter(f"{w}tr"):
                lines.append(" | ".join(text_of(cell) for cell in row.iter(f"{w}tc")))
    return "\n".join(lines)


# --------------------------------------------------------------------------- .xlsx
_SML = "application/vnd.openxmlformats-officedocument.spreadsheetml"

# cellXfs index by use. 164 and 165 are the two custom number formats.
_STYLE_BOLD, _STYLE_INT, _STYLE_DP1, _STYLE_DP2, _STYLE_PCT, _STYLE_HEAD = 1, 2, 3, 4, 5, 6
_XLSX_STYLES = (
    XML_HEAD + f'<styleSheet xmlns="{_S}">'
    '<numFmts count="2"><numFmt numFmtId="164" formatCode="#,##0.0"/>'
    '<numFmt numFmtId="165" formatCode="0.0%"/></numFmts>'
    '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
    '<fills count="2"><fill><patternFill patternType="none"/></fill>'
    '<fill><patternFill patternType="gray125"/></fill></fills>'
    "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>"
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="7">'
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
    '<xf numFmtId="3" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
    '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
    '<xf numFmtId="4" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
    '<xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>'
    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
    "</cellXfs>"
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
    '<tableStyles count="0" defaultTableStyle="TableStyleMedium2" defaultPivotStyle="PivotStyleLight16"/>'
    "</styleSheet>"
).encode("utf-8")


def _col(index: int) -> str:
    name = ""
    index += 1
    while index:
        index, rem = divmod(index - 1, 26)
        name = chr(65 + rem) + name
    return name


def _cell(ref: str, value: Any, style: int = 0) -> str:
    if isinstance(value, Pct):
        return f'<c r="{ref}" s="{_STYLE_PCT}"><v>{round(float(value) / 100, 6)!r}</v></c>'
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        s = f' s="{style}"' if style else ""
        return f'<c r="{ref}"{s} t="inlineStr"><is><t xml:space="preserve">{_x(fmt(value))}</t></is></c>'
    if isinstance(value, int):
        return f'<c r="{ref}" s="{_STYLE_INT}"><v>{value}</v></c>'
    places = dp(value)
    return (f'<c r="{ref}" s="{_STYLE_DP2 if places == 2 else _STYLE_DP1}">'
            f"<v>{round(float(value), places)!r}</v></c>")


def _table_part(table_id: int, table: Table, first_row: int) -> bytes:
    ref = f"A{first_row}:{_col(len(table.columns) - 1)}{first_row + len(table.rows)}"
    columns = "".join(f'<tableColumn id="{i}" name="{_x(name)}"/>' for i, name in enumerate(table.columns, 1))
    return (XML_HEAD + f'<table xmlns="{_S}" id="{table_id}" name="{table.name}" displayName="{table.name}" '
            f'ref="{ref}" totalsRowShown="0"><autoFilter ref="{ref}"/>'
            f'<tableColumns count="{len(table.columns)}">{columns}</tableColumns>'
            '<tableStyleInfo name="TableStyleMedium2" showFirstColumn="0" showLastColumn="0" '
            'showRowStripes="1" showColumnStripes="0"/></table>').encode("utf-8")


def write_xlsx(book: Workbook, *, author: str, modified: str) -> bytes:
    names = [t.name for sheet in book.sheets for t in sheet.tables]
    for name in names:
        # Excel refuses a table name that reads as a cell reference (T2, R1C1).
        if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,254}", name) or names.count(name) > 1
                or re.fullmatch(r"[A-Za-z]{1,3}\d+|[Rr]\d*[Cc]\d*", name)):
            raise ValueError(f"bad or duplicate table name {name!r}")
    sheets: List[Tuple[str, bytes]] = []
    sheet_rels: List[Tuple[str, bytes]] = []
    table_parts: List[Tuple[str, bytes]] = []
    for index, sheet in enumerate(book.sheets, start=1):
        if len(sheet.name) > 31 or re.search(r"[\[\]:*?/\\]", sheet.name):
            raise ValueError(f"bad sheet name {sheet.name!r}")
        rows: List[str] = []
        rels: List[Tuple[str, str, str]] = []
        widths: Dict[int, int] = {}

        def put(cells: Sequence[Any], style: int = 0) -> int:
            number = len(rows) + 1
            for c, value in enumerate(cells):
                widths[c] = max(widths.get(c, 8), min(60, len(fmt(value)) + 2))
            rows.append(f'<row r="{number}">'
                        + "".join(_cell(f"{_col(c)}{number}", v, style) for c, v in enumerate(cells))
                        + "</row>")
            return number

        def blank() -> None:
            rows.append(f'<row r="{len(rows) + 1}"/>')

        put([sheet.title], _STYLE_BOLD)
        for note in sheet.notes:
            put([note])
        for table in sheet.tables:
            if len(set(table.columns)) != len(table.columns):
                raise ValueError(f"{table.name}: duplicate column names")
            blank()
            put([table.title], _STYLE_BOLD)
            first = put(table.columns, _STYLE_HEAD)
            for row in table.rows:
                if len(row) != len(table.columns):
                    raise ValueError(f"{table.name}: a row has {len(row)} cells, not {len(table.columns)}")
                put(row)
            table_id = len(table_parts) + 1
            table_parts.append((f"xl/tables/table{table_id}.xml", _table_part(table_id, table, first)))
            rels.append((f"rId{len(rels) + 1}", "table", f"../tables/table{table_id}.xml"))
        # The first column also holds the sheet title and notes: size it for the tables.
        widths[0] = min(widths.get(0, 8), 44)
        cols = "".join(f'<col min="{c + 1}" max="{c + 1}" width="{w}" customWidth="1"/>'
                       for c, w in sorted(widths.items()))
        parts = "".join(f'<tablePart r:id="{rid}"/>' for rid, _, _ in rels)
        table_xml = f'<tableParts count="{len(rels)}">{parts}</tableParts>' if rels else ""
        sheets.append((f"xl/worksheets/sheet{index}.xml", (
            XML_HEAD + f'<worksheet xmlns="{_S}" xmlns:r="{_DOC_REL}"><cols>{cols}</cols>'
            f'<sheetData>{"".join(rows)}</sheetData>{table_xml}</worksheet>').encode("utf-8")))
        if rels:
            sheet_rels.append((f"xl/worksheets/_rels/sheet{index}.xml.rels", _rels(rels)))

    count = len(book.sheets)
    workbook = (XML_HEAD + f'<workbook xmlns="{_S}" xmlns:r="{_DOC_REL}"><sheets>'
                + "".join(f'<sheet name="{_x(s.name)}" sheetId="{i}" r:id="rId{i}"/>'
                          for i, s in enumerate(book.sheets, 1))
                + "</sheets></workbook>")
    overrides = [("/xl/workbook.xml", f"{_SML}.sheet.main+xml"), ("/xl/styles.xml", f"{_SML}.styles+xml")]
    overrides += [(f"/xl/worksheets/sheet{i}.xml", f"{_SML}.worksheet+xml") for i in range(1, count + 1)]
    overrides += [(f"/{name}", f"{_SML}.table+xml") for name, _ in table_parts]
    overrides += [("/docProps/core.xml", _CORE_TYPE), ("/docProps/app.xml", _APP_TYPE)]
    return zip_bytes([
        ("[Content_Types].xml", _content_types(overrides)),
        ("_rels/.rels", _root_rels("xl/workbook.xml")),
        ("docProps/core.xml", _core(book.title, author, modified)),
        ("docProps/app.xml", _app("Microsoft Excel")),
        ("xl/workbook.xml", workbook.encode("utf-8")),
        ("xl/_rels/workbook.xml.rels", _rels(
            [(f"rId{i}", "worksheet", f"worksheets/sheet{i}.xml") for i in range(1, count + 1)]
            + [(f"rId{count + 1}", "styles", "styles.xml")])),
        ("xl/styles.xml", _XLSX_STYLES),
        *sheets, *sheet_rels, *table_parts,
    ])


def read_xlsx(data: bytes) -> Dict[str, Any]:
    """A .xlsx read from its XML: ``text`` (a ``Sheet: name`` line, then one
    ``a | b | c`` line per row, cells as displayed) and ``tables`` (each named
    table's sheet, range and header)."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if archive.testzip() is not None:
            raise ValueError("corrupt archive")
        parsed = {name: ET.fromstring(archive.read(name))
                  for name in archive.namelist() if name.endswith((".xml", ".rels"))}
    s, r = f"{{{_S}}}", f"{{{_DOC_REL}}}"
    targets = {rel.get("Id"): rel.get("Target") for rel in parsed["xl/_rels/workbook.xml.rels"]}
    lines: List[str] = []
    tables: List[Dict[str, Any]] = []
    for sheet in parsed["xl/workbook.xml"].iter(f"{s}sheet"):
        part = "xl/" + targets[sheet.get(f"{r}id")]
        lines.append(f"Sheet: {sheet.get('name')}")
        grid: Dict[int, List[str]] = {}
        for row in parsed[part].iter(f"{s}row"):
            cells: List[str] = []
            for cell in row.iter(f"{s}c"):
                if cell.get("t") == "inlineStr":
                    cells.append("".join(t.text or "" for t in cell.iter(f"{s}t")))
                    continue
                value, style = float(cell.find(f"{s}v").text), int(cell.get("s", "0"))
                if style == _STYLE_PCT:
                    cells.append(f"{value * 100:.1f}%")
                elif style == _STYLE_INT:
                    cells.append(f"{int(value):,}")
                else:
                    cells.append(f"{value:,.{2 if style == _STYLE_DP2 else 1}f}")
            if cells:
                grid[int(row.get("r"))] = cells
                lines.append(" | ".join(cells))
        rel_name = part.replace("worksheets/", "worksheets/_rels/") + ".rels"
        for rel in parsed.get(rel_name, []):
            table = parsed["xl/" + rel.get("Target")[len("../"):]]
            first, last = (int(re.sub(r"[A-Z]+", "", ref)) for ref in table.get("ref").split(":"))
            columns = [c.get("name") for c in table.iter(f"{s}tableColumn")]
            tables.append({"name": table.get("name"), "sheet": sheet.get("name"), "columns": columns,
                           "header": grid.get(first, []),
                           "rows": [grid.get(n, []) for n in range(first + 1, last + 1)]})
    return {"text": "\n".join(lines), "tables": tables}
