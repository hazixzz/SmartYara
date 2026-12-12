"""PDF threat reports: text extraction in an isolated, resource-limited
child process ("Isolated Sandbox" in the FYP1 architecture).

PDFs are a common malware carrier, so an uploaded PDF is treated as
untrusted: the app process never parses it. extract() starts
pdf_text/worker.py as a separate Python process (empty temporary working
folder, -E -B: no PYTHON* environment, no bytecode writes), sends the bytes
on stdin and gets back plain page texts as JSON. The worker uses pypdf
(pure Python, BSD-3) and only calls page.extract_text(): no rendering, no
JavaScript, no embedded files.

What is enforced:
  everywhere   wall-clock timeout (PDF_TIMEOUT, default 20 s), then killed;
               page limit (PDF_MAX_PAGES, default 50); extracted text capped
               (PDF_MAX_CHARS, default 500,000); output size checked;
               the upload size limit (MAX_UPLOAD_MB) applies before this
  Windows      a Job Object: memory per process (PDF_MEMORY_MB, default
               512), CPU time (= the timeout), one process only (no child
               processes), killed when the job closes
  Linux/macOS  resource limits set by the worker on itself: address space
               (PDF_MEMORY_MB), CPU time, no file writes, 32 open files
If a limit can't be set, extraction still has the timeout and the result
says which limits were in force (audited with the upload).

Refused, each with its own message: encrypted PDFs, more pages than
PDF_MAX_PAGES, PDFs without a text layer (scans; no OCR), unreadable PDFs,
timeouts and resource-limit stops.
"""
import json, os, shutil, subprocess, sys, tempfile
from dataclasses import dataclass, field
from typing import Optional

from pdf_text.clean import clean_pages   # noqa: F401  (re-exported)

WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.py")

def _int(name: str, default: int) -> int:
    try:
        return int(float(os.getenv(name, default)))
    except ValueError:
        return default

def settings() -> dict:
    return {"max_pages": _int("PDF_MAX_PAGES", 50), "timeout": _int("PDF_TIMEOUT", 20),
            "max_chars": _int("PDF_MAX_CHARS", 500_000), "memory_mb": _int("PDF_MEMORY_MB", 512)}

NO_TEXT_MESSAGE = "This PDF has no text layer (scanned). OCR isn't supported."

class PdfRejected(ValueError):
    """A PDF we won't use. code: encrypted | too_many_pages | no_text |
    invalid | timeout | resource_limit."""
    def __init__(self, code: str, message: str, limits: Optional[list] = None):
        super().__init__(message)
        self.code, self.message, self.limits = code, message, limits or []

@dataclass
class PdfText:
    pages: list[str]                      # raw page texts from the worker
    n_pages: int
    limits: list[str] = field(default_factory=list)   # what was enforced
    truncated: bool = False

    @property
    def text(self) -> str:
        """The cleaned text the NLP stage, RAG and the model see."""
        return clean_pages(self.pages)

# ── Windows Job Object (ctypes; no extra package) ────────────────────────────
def _windows_job(memory_mb: int, cpu_seconds: int):
    """A job handle with the limits, or (None, reason)."""
    try:
        import ctypes
        from ctypes import wintypes

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class BASIC(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class EXTENDED(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", BASIC), ("IoInfo", IO_COUNTERS),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                wintypes.DWORD]
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None, f"CreateJobObject failed ({ctypes.get_last_error()})"
        info = EXTENDED()
        info.BasicLimitInformation.LimitFlags = (0x100      # PROCESS_MEMORY
                                                 | 0x2      # PROCESS_TIME
                                                 | 0x8      # ACTIVE_PROCESS
                                                 | 0x2000)  # KILL_ON_JOB_CLOSE
        info.BasicLimitInformation.ActiveProcessLimit = 1
        info.BasicLimitInformation.PerProcessUserTimeLimit = cpu_seconds * 10_000_000
        info.ProcessMemoryLimit = memory_mb * 1024 * 1024
        if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
            k32.CloseHandle(job)
            return None, f"SetInformationJobObject failed ({ctypes.get_last_error()})"
        return (k32, job), None
    except (OSError, AttributeError) as e:
        return None, f"no Job Object ({e})"

# ── run the worker ───────────────────────────────────────────────────────────
def extract(data: bytes, *, max_pages: Optional[int] = None, timeout: Optional[float] = None,
            max_chars: Optional[int] = None, memory_mb: Optional[int] = None,
            worker: Optional[str] = None) -> PdfText:
    """Plain page texts of a PDF, or PdfRejected. `worker` replaces the
    worker script (tests use it to simulate a hang)."""
    s = settings()
    max_pages = s["max_pages"] if max_pages is None else max_pages
    timeout = s["timeout"] if timeout is None else timeout
    max_chars = s["max_chars"] if max_chars is None else max_chars
    memory_mb = s["memory_mb"] if memory_mb is None else memory_mb
    limits = [f"timeout {timeout:g} s", f"max {max_pages} pages", f"max {max_chars} characters"]
    cmd = [sys.executable, "-E", "-B", worker or WORKER, str(max_pages), str(max_chars),
           str(memory_mb), str(max(1, int(timeout)))]
    workdir = tempfile.mkdtemp(prefix="smartyara_pdf_")
    job = None
    flags = 0
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, cwd=workdir, creationflags=flags)
        if os.name == "nt":
            # before the PDF is sent: the worker waits on stdin until then
            job, why = _windows_job(memory_mb, max(1, int(timeout)))
            if job:
                k32, handle = job
                if k32.AssignProcessToJobObject(handle, int(proc._handle)):
                    limits.append(f"Windows Job Object: memory {memory_mb} MB, CPU "
                                  f"{max(1, int(timeout))} s, 1 process, killed with the job")
                else:
                    limits.append("Windows Job Object could not be assigned (timeout only)")
            else:
                limits.append(f"{why} (timeout only)")
        try:
            out, err = proc.communicate(input=data, timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise PdfRejected("timeout", f"Reading this PDF took longer than {timeout:g} s; it "
                                         f"was stopped. Upload a smaller or simpler PDF.", limits)
    finally:
        if job:
            job[0].CloseHandle(job[1])            # kills anything still in the job
        shutil.rmtree(workdir, ignore_errors=True)
    if len(out) > max_chars * 8 + 65536:
        raise PdfRejected("invalid", "The PDF reader returned too much output.", limits)
    try:
        result = json.loads(out.decode("utf-8") or "null")
    except ValueError:
        result = None
    if not isinstance(result, dict):
        raise PdfRejected("resource_limit", "The PDF reader stopped (resource limit reached or "
                                            "the file is malformed); the PDF was not used.",
                          limits)
    limits += result.get("limits") or []
    if not result.get("ok"):
        code = result.get("error", "invalid")
        message = {
            "encrypted": "This PDF is encrypted (password-protected). Remove the protection "
                         "and upload it again.",
            "too_many_pages": f"This PDF has {result.get('n_pages')} pages; the limit is "
                              f"{max_pages} (PDF_MAX_PAGES).",
            "resource_limit": "The PDF reader ran out of memory; the PDF was not used.",
        }.get(code, "This file could not be read as a PDF.")
        raise PdfRejected(code, message, limits)
    pages = [p if isinstance(p, str) else "" for p in result.get("pages") or []]
    letters = sum(ch.isalpha() for p in pages for ch in p)
    if letters < max(40, 15 * len(pages)):
        raise PdfRejected("no_text", NO_TEXT_MESSAGE, limits)
    return PdfText(pages=pages, n_pages=int(result.get("n_pages") or len(pages)), limits=limits,
                   truncated=bool(result.get("truncated")))
