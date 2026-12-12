"""PDF text extraction, run as an ISOLATED CHILD PROCESS (never imported by
the app). PDF bytes on stdin -> one JSON object on stdout:

  {"ok": true, "pages": ["page 1 text", ...], "n_pages": N, "limits": [...]}
  {"ok": false, "error": "encrypted" | "too_many_pages" | "invalid", "n_pages": N}

Text only: pypdf reads the page content streams. Nothing is rendered, no
JavaScript runs (pypdf has no JavaScript engine) and embedded files /
attachments are never opened (only page.extract_text() is called).

argv: max_pages max_chars memory_mb cpu_seconds. On Linux / macOS the worker
limits itself with resource.setrlimit before touching the PDF: address space
(memory), CPU time, no file writes, few open files. On Windows the parent
puts this process in a Job Object instead (see pdf_text/__init__.py).
"""
import io, json, logging, sys

def _limit_self(memory_mb: int, cpu_seconds: int) -> list[str]:
    try:
        import resource
    except ImportError:          # Windows: the parent's Job Object limits us
        return []
    done = []
    for name, value, label in (("RLIMIT_AS", memory_mb * 1024 * 1024, f"memory {memory_mb} MB"),
                               ("RLIMIT_CPU", cpu_seconds, f"CPU {cpu_seconds} s"),
                               ("RLIMIT_FSIZE", 0, "no file writes"),
                               ("RLIMIT_NOFILE", 32, "32 open files")):
        limit = getattr(resource, name, None)
        if limit is None:
            continue
        try:
            resource.setrlimit(limit, (value, value))
            done.append(f"rlimit {label}")
        except (ValueError, OSError):
            pass
    return done

def main() -> int:
    max_pages, max_chars, memory_mb, cpu_seconds = (int(a) for a in sys.argv[1:5])
    data = sys.stdin.buffer.read()
    import pypdf                      # imported before the limits (needs files)
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    limits = _limit_self(memory_mb, cpu_seconds)

    def reply(obj) -> int:
        sys.stdout.write(json.dumps(obj, ensure_ascii=True))
        sys.stdout.flush()
        return 0

    try:
        reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            return reply({"ok": False, "error": "encrypted", "n_pages": None})
        n = len(reader.pages)
        if n > max_pages:
            return reply({"ok": False, "error": "too_many_pages", "n_pages": n})
        pages, total = [], 0
        for page in reader.pages:
            text = page.extract_text() or ""
            text = text[:max(0, max_chars - total)]
            total += len(text)
            pages.append(text)
        return reply({"ok": True, "pages": pages, "n_pages": n, "limits": limits,
                      "truncated": total >= max_chars})
    except MemoryError:
        return reply({"ok": False, "error": "resource_limit", "n_pages": None})
    except Exception as e:            # malformed PDF: pypdf raises many types
        return reply({"ok": False, "error": "invalid", "n_pages": None,
                      "detail": type(e).__name__})

if __name__ == "__main__":
    sys.exit(main())
