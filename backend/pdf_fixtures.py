"""Build PDFs for the tests and the NLP evaluation (no external files).

make_pdf() writes a minimal PDF by hand: one Helvetica text line per string,
optional repeated header / footer and page numbers, like a real report.
with_extras() adds JavaScript, an embedded file or encryption with pypdf.
image_only_pdf() has drawing operators but no text (a "scan").
text_to_pdf() lays out a text file the way a PDF does: wrapped at a fixed
width (long URLs and hashes are cut across lines), with a header, footer
and page numbers. Test / evaluation helpers only; the app never uses them.
"""
import io, textwrap

def _esc(s: str) -> str:
    s = s.encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

def _build(contents: list[bytes]) -> bytes:
    objs = {1: b"<< /Type /Catalog /Pages 2 0 R >>",
            3: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"}
    kids, n = [], 4
    for stream in contents:
        page, cont = n, n + 1
        n += 2
        kids.append(f"{page} 0 R")
        objs[page] = (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                      f"/Resources << /Font << /F1 3 0 R >> >> /Contents {cont} 0 R >>").encode()
        objs[cont] = b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"
    objs[2] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>".encode()
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for i in sorted(objs):
        offsets[i] = out.tell()
        out.write(f"{i} 0 obj\n".encode() + objs[i] + b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {n}\n0000000000 65535 f \n".encode())
    for i in range(1, n):
        out.write(f"{offsets[i]:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {n} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()

def _text_stream(lines: list[str]) -> bytes:
    ops = ["BT", "/F1 10 Tf", "12 TL", "50 750 Td"]
    for line in lines:
        ops.append(f"({_esc(line)}) Tj T*")
    ops.append("ET")
    return "\n".join(ops).encode("latin-1")

def make_pdf(pages: list[list[str]], *, header: str = "", footer: str = "",
             page_numbers: bool = False) -> bytes:
    streams = []
    for k, lines in enumerate(pages, 1):
        body = ([header, ""] if header else []) + list(lines)
        tail = ([""] + [footer] if footer else []) + ([f"Page {k} of {len(pages)}"]
                                                      if page_numbers else [])
        streams.append(_text_stream(body + tail))
    return _build(streams)

def image_only_pdf(n_pages: int = 2) -> bytes:
    """Pages with only drawing operators (what a scan looks like to a text
    extractor: no text layer)."""
    return _build([b"0.5 g 50 50 500 700 re f 0 G 60 60 m 540 740 l S" for _ in range(n_pages)])

def with_extras(pdf: bytes, *, javascript: str = "", attachment: tuple = (),
                password: str = "") -> bytes:
    import pypdf
    writer = pypdf.PdfWriter(clone_from=pypdf.PdfReader(io.BytesIO(pdf)))
    if javascript:      # an OpenAction that runs JavaScript in a PDF viewer
        from pypdf.generic import DictionaryObject, NameObject, TextStringObject
        writer._root_object[NameObject("/OpenAction")] = DictionaryObject({
            NameObject("/S"): NameObject("/JavaScript"),
            NameObject("/JS"): TextStringObject(javascript)})
    if attachment:
        writer.add_attachment(attachment[0], attachment[1])
    if password:
        writer.encrypt(user_password=password, owner_password=password + "-owner",
                       algorithm="AES-128")
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()

def text_to_pdf(text: str, *, width: int = 80, lines_per_page: int = 45,
                header: str = "Threat Report - TLP:CLEAR", footer: str = "Example Lab") -> bytes:
    lines = []
    for raw in text.splitlines():
        if not raw.strip():
            lines.append("")
            continue
        lines += textwrap.wrap(raw, width=width, break_long_words=True,
                               break_on_hyphens=True) or [""]
    pages = [lines[i:i + lines_per_page] for i in range(0, len(lines), lines_per_page)] or [[]]
    return make_pdf(pages, header=header, footer=footer, page_numbers=True)
