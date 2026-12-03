"""Build a corpus of clean files for false-positive testing.

Run from backend/:  python eval/make_benign_corpus.py
Copies a random sample (default 300) of clean Windows files, at most 20 MB
each, into backend/benign_corpus/ (git-ignored) with a manifest.json
recording each file's source path, size and SHA-256:
  - mostly executables and libraries from C:\\Windows\\System32 (what a
    rule for a Windows binary must NOT match),
  - plus text files (.inf, .xml, .ini, .log, .txt, .ps1, .bat) so rules for
    ransom notes and scripts are tested too,
  - optionally files from Program Files (--program-files).
The same --seed gives the same sample, so results are repeatable.
"""
import argparse, hashlib, json, os, random, shutil, time

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(BACKEND, "benign_corpus")
MAX_BYTES = 20 * 1024 * 1024
BINARY_EXT = (".exe", ".dll", ".sys", ".cpl", ".ocx", ".scr", ".drv")
TEXT_EXT = (".inf", ".xml", ".ini", ".log", ".txt", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
            ".js", ".htm", ".html", ".json", ".man")

def candidates(roots: list[str], extensions: tuple, depth: int) -> list[str]:
    found = []
    for root in roots:
        base_depth = root.rstrip("\\/").count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root):
            if dirpath.count(os.sep) - base_depth >= depth:
                dirnames[:] = []
            for name in filenames:
                if name.lower().endswith(extensions):
                    path = os.path.join(dirpath, name)
                    try:
                        size = os.path.getsize(path)
                    except OSError:
                        continue
                    if 0 < size <= MAX_BYTES:
                        found.append(path)
    return sorted(found)

def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default=DEFAULT_OUT)
    p.add_argument("--count", type=int, default=300, help="total files (default 300)")
    p.add_argument("--text-share", type=float, default=0.2, help="share of text files")
    p.add_argument("--program-files", action="store_true", help="also sample Program Files")
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args(argv)

    windir = os.environ.get("WINDIR", r"C:\Windows")
    binary_roots = [os.path.join(windir, "System32")]
    text_roots = [os.path.join(windir, "INF"), os.path.join(windir, "System32"),
                  os.path.join(windir, "Logs")]
    if args.program_files:
        binary_roots += [os.environ.get("ProgramFiles", r"C:\Program Files")]
        text_roots += [os.environ.get("ProgramFiles", r"C:\Program Files")]

    rng = random.Random(args.seed)
    n_text = int(args.count * args.text_share)
    binaries = candidates(binary_roots, BINARY_EXT, depth=2)
    texts = candidates(text_roots, TEXT_EXT, depth=3)
    picks = rng.sample(binaries, min(len(binaries), args.count - n_text)) + \
        rng.sample(texts, min(len(texts), n_text))

    os.makedirs(args.out, exist_ok=True)
    manifest, used = [], set()
    started = time.time()
    for path in picks:
        name = os.path.basename(path)
        if name.lower() in used:   # same file name from two folders
            stem, ext = os.path.splitext(name)
            name = f"{stem}_{len(used)}{ext}"
        try:
            shutil.copyfile(path, os.path.join(args.out, name))
        except OSError:
            continue    # locked or protected file
        used.add(name.lower())
        manifest.append({"name": name, "source": path, "size": os.path.getsize(path),
                         "sha256": sha256(os.path.join(args.out, name))})
    with open(os.path.join(args.out, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump({"created": time.strftime("%Y-%m-%d %H:%M:%S"), "seed": args.seed,
                   "files": manifest}, f, indent=1)
    total_mb = sum(m["size"] for m in manifest) / 1024 / 1024
    print(f"[benign] {len(manifest)} files ({sum(1 for m in manifest if m['name'].lower().endswith(TEXT_EXT))} "
          f"text), {total_mb:.0f} MB in {time.time() - started:.0f}s -> {args.out}")

if __name__ == "__main__":
    main()
