"""Text extraction from the uploaded scope document (PDF, DOCX, Markdown, TXT).

Also returns text a human reader would NOT see (hidden DOCX runs, white or
tiny text, Markdown/HTML comments): a classic place to hide a prompt
injection. Hidden text is excluded from what the AI reads and is shown to
the operator as a warning.
"""
from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass, field

ALLOWED_EXTENSIONS = {".pdf", ".docx", ".md", ".markdown", ".txt"}


class UnsupportedDocument(ValueError):
    pass


@dataclass
class ExtractedDocument:
    text: str
    sha256: str
    hidden_text: str = ""
    warnings: list[str] = field(default_factory=list)


def _ext(filename: str) -> str:
    m = re.search(r"\.[A-Za-z0-9]+$", filename or "")
    return m.group(0).lower() if m else ""


def _from_markdown(raw: bytes) -> tuple[str, str]:
    text = raw.decode("utf-8", errors="replace")
    hidden = re.findall(r"<!--(.*?)-->", text, re.S)
    visible = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    return visible, "\n".join(h.strip() for h in hidden)


def _run_hidden(run) -> bool:
    rpr = run._element.rPr
    if rpr is not None and rpr.find(
            "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}vanish") is not None:
        return True
    font = run.font
    try:
        if font.color is not None and font.color.rgb is not None and str(font.color.rgb).upper() == "FFFFFF":
            return True
    except (AttributeError, ValueError):
        pass
    if font.size is not None and font.size.pt < 2:
        return True
    return False


def _from_docx(raw: bytes) -> tuple[str, str]:
    import docx  # python-docx

    d = docx.Document(io.BytesIO(raw))
    visible_lines, hidden_parts = [], []

    def handle_paragraph(p):
        vis = []
        for run in p.runs:
            (hidden_parts if _run_hidden(run) else vis).append(run.text)
        visible_lines.append("".join(vis))

    for p in d.paragraphs:
        handle_paragraph(p)
    for table in d.tables:
        for row in table.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    handle_paragraph(p)
    return "\n".join(visible_lines), "\n".join(h for h in hidden_parts if h.strip())


def _from_pdf(raw: bytes) -> tuple[str, str]:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(raw))
    pages = [(page.extract_text() or "") for page in reader.pages]
    # Hidden-text detection in PDFs (white text, off-page text) is not reliable
    # with pypdf; the validator's "text addressed to an AI" check still applies.
    return "\n".join(pages), ""


def extract(filename: str, raw: bytes) -> ExtractedDocument:
    ext = _ext(filename)
    if ext not in ALLOWED_EXTENSIONS:
        raise UnsupportedDocument(f"unsupported file type '{ext or filename}'")
    if ext in (".md", ".markdown", ".txt"):
        text, hidden = _from_markdown(raw)
    elif ext == ".docx":
        text, hidden = _from_docx(raw)
    else:
        text, hidden = _from_pdf(raw)
    text = re.sub(r"[ \t]+\n", "\n", text).strip()
    doc = ExtractedDocument(text=text, sha256=hashlib.sha256(raw).hexdigest(), hidden_text=hidden.strip())
    if doc.hidden_text:
        doc.warnings.append("the document contains hidden text (not visible to a human reader); "
                            "it was NOT given to the AI - review it")
    if len(text) < 50:
        doc.warnings.append("very little text could be extracted (scanned PDF?)")
    return doc
