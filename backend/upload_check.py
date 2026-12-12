"""Content check for uploads: SmartYARA takes text and PDF reports, never samples.

detect_binary_type() looks at the bytes, so renaming malware.exe to report.txt
(or report.pdf) doesn't help. It returns a short type name for the audit log,
or None. A .pdf upload must start with the %PDF- header (is_pdf); its text is
then extracted in an isolated child process (pdf_text/), never in the app.
"""
import io, zipfile
from typing import Optional

REJECT_MESSAGE = ("Text reports (.txt, .log, .json, .csv, .xml, .md) and PDF reports are accepted. "
                  "Don't upload malware samples or executables.")
NOT_A_PDF_MESSAGE = ("This file is named .pdf but is not a PDF (no %PDF header). "
                     + REJECT_MESSAGE)
PDF_MAGIC = b"%PDF-"

_MAGIC = [
    (b"\x7fELF", "ELF executable"),
    (b"\xfe\xed\xfa\xce", "Mach-O executable"), (b"\xce\xfa\xed\xfe", "Mach-O executable"),
    (b"\xfe\xed\xfa\xcf", "Mach-O executable"), (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary or Java class"),
    (b"\xbe\xba\xfe\xca", "Mach-O universal binary"),
    (b"\xca\xfe\xba\xbf", "Mach-O universal binary"),
    (b"PK\x03\x04", "ZIP archive (or docx/jar/apk)"),
    (b"PK\x05\x06", "ZIP archive (or docx/jar/apk)"),
    (b"PK\x07\x08", "ZIP archive (or docx/jar/apk)"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"\x1f\x8b", "gzip archive"),
    (b"MSCF\x00\x00\x00\x00", "CAB archive"),
    (b"\xd0\xcf\x11\xe0", "OLE/MSI file"),
    (b"%PDF-", "PDF file"),
]
_LEADING = b"\xef\xbb\xbf \t\r\n"      # BOM and blank space put in front of a file

def _is_mz(data: bytes) -> bool:
    """A DOS/PE header. A text report may begin with the letters "MZ", so a
    header that is plain printable text doesn't count: a real one can't be,
    because its fields (e.g. the PE offset) contain control bytes."""
    head = data[:64]
    return head[:2] in (b"MZ", b"ZM") and any(
        (b < 32 and b not in (9, 10, 13)) for b in head)

def is_pdf(content: bytes) -> bool:
    """Strict: the %PDF- header at byte 0 (readers accept junk in front of
    it, which is how polyglot files hide; we don't)."""
    return content.startswith(PDF_MAGIC)

def detect_binary_type(content: bytes) -> Optional[str]:
    for data in (content, content[:4096].lstrip(_LEADING)):
        if _is_mz(data):
            return "MZ/PE executable"
        for magic, name in _MAGIC:
            if data.startswith(magic):
                return name
    # a ZIP stays a valid ZIP with text in front of it
    if b"PK\x05\x06" in content and zipfile.is_zipfile(io.BytesIO(content)):
        return "ZIP archive (or docx/jar/apk)"
    return None
