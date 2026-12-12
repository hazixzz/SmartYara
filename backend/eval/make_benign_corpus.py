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

.NET assemblies (Phase 3D follow-up): `--add-dotnet 150` ADDS that many clean
.NET assemblies (PE files with a CLR header) from the .NET Framework folders
and the GAC to the existing corpus, so static validation's clean scan also sees
.NET boilerplate (System.*, CompilerServices attributes, 4.0.0.0 versions).
`--exclude-hashes eval/dataset/cache/clean_manifest.csv` skips every file
whose SHA-256 is in the labelled dataset's evaluation clean set, so the two
never overlap (get the file with build_dataset.py --clean-hashes).
"""
import argparse, csv, hashlib, json, os, random, shutil, time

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

def is_dotnet(path: str) -> bool:
    """A PE file whose CLR (COM descriptor) data directory is set."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    if len(head) < 0x40 or head[:2] != b"MZ":
        return False
    pe = int.from_bytes(head[0x3C:0x40], "little")
    if head[pe:pe + 4] != b"PE\x00\x00":
        return False
    opt = pe + 24
    magic = int.from_bytes(head[opt:opt + 2], "little")
    dirs = opt + (96 if magic == 0x10B else 112 if magic == 0x20B else -1)
    if dirs < opt or len(head) < dirs + 15 * 8:
        return False
    clr = dirs + 14 * 8
    return int.from_bytes(head[clr:clr + 4], "little") != 0

def dotnet_roots(windir: str) -> list[str]:
    return [os.path.join(windir, "Microsoft.NET", "Framework64"),
            os.path.join(windir, "Microsoft.NET", "Framework"),
            os.path.join(windir, "Microsoft.NET", "assembly"),
            os.path.join(windir, "assembly")]

def load_hashes(path: str) -> set:
    """SHA-256 values from a CSV with a sha256 column (or one hash per line)."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if "sha256" in text.splitlines()[0]:
        return {r["sha256"].lower() for r in csv.DictReader(text.splitlines()) if r.get("sha256")}
    return {line.strip().lower() for line in text.splitlines() if len(line.strip()) == 64}

def add_dotnet(out: str, count: int, exclude: set, seed: int, windir: str) -> dict:
    """Add `count` clean .NET assemblies to the corpus in `out`, skipping files
    already in it and files whose hash is in `exclude`."""
    manifest_path = os.path.join(out, "manifest.json")
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    have = {m["sha256"] for m in manifest["files"]}
    names = {m["name"].lower() for m in manifest["files"]}
    cands = candidates([r for r in dotnet_roots(windir) if os.path.isdir(r)],
                       (".dll", ".exe"), depth=6)
    random.Random(seed).shuffle(cands)
    added, skipped_eval = [], 0
    for path in cands:
        if len(added) >= count:
            break
        if not is_dotnet(path):
            continue
        try:
            digest = sha256(path)
        except OSError:
            continue
        if digest in exclude:
            skipped_eval += 1
            continue
        if digest in have:
            continue
        name = os.path.basename(path)
        if name.lower() in names:
            stem, ext = os.path.splitext(name)
            name = f"{stem}_{digest[:8]}{ext}"
        try:
            shutil.copyfile(path, os.path.join(out, name))
        except OSError:
            continue
        have.add(digest)
        names.add(name.lower())
        added.append({"name": name, "source": path, "size": os.path.getsize(path),
                      "sha256": digest, "kind": "dotnet"})
    manifest["files"] += added
    manifest["dotnet_added"] = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=1)
    return {"added": len(added), "candidates": len(cands), "skipped_in_eval_set": skipped_eval,
            "total": len(manifest["files"])}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", default=DEFAULT_OUT)
    p.add_argument("--count", type=int, default=300, help="total files (default 300)")
    p.add_argument("--text-share", type=float, default=0.2, help="share of text files")
    p.add_argument("--program-files", action="store_true", help="also sample Program Files")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--add-dotnet", type=int, default=0, metavar="N",
                   help="add N clean .NET assemblies to the EXISTING corpus and stop")
    p.add_argument("--exclude-hashes", default=None,
                   help="CSV (sha256 column) of files that must not enter the corpus")
    args = p.parse_args(argv)

    windir = os.environ.get("WINDIR", r"C:\Windows")
    if args.add_dotnet:
        exclude = load_hashes(args.exclude_hashes) if args.exclude_hashes else set()
        r = add_dotnet(args.out, args.add_dotnet, exclude, args.seed, windir)
        print(f"[benign] added {r['added']} .NET assemblies ({r['candidates']} candidates, "
              f"{r['skipped_in_eval_set']} skipped because they are in the evaluation clean "
              f"set); corpus now {r['total']} files")
        return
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
