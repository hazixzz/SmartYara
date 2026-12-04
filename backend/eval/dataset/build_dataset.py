"""Build the labelled dataset in the Kali lab VM (Phase 3D). Run from backend/:

  python eval/dataset/build_dataset.py --status
  python eval/dataset/build_dataset.py --download --dry-run
  python eval/dataset/build_dataset.py --download            # NAT on, see README
  python eval/dataset/build_dataset.py --label-check
  python eval/dataset/build_dataset.py --clean-windows --clean-linux
  python eval/dataset/build_dataset.py --split --artifacts

Everything that touches samples runs ON KALI through validation/kali.py
(which refuses any host outside LAB_SUBNET). This laptop only receives
manifests, YARA results and extracted strings. Clean Windows files are copied
from this laptop TO Kali, so all scanning happens in one place.

Settings (backend/.env): KALI_HOST, KALI_USER, KALI_SSH_KEY, LAB_SUBNET,
ABUSECH_AUTH_KEY (download only), optional DATASET_FAMILIES (comma list).
"""
import argparse, hashlib, io, os, random, subprocess, sys, tarfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BACKEND)
sys.path.insert(0, HERE)
from dotenv import load_dotenv   # noqa: E402
load_dotenv(os.path.join(BACKEND, ".env"))
from validation import kali   # noqa: E402
import dataset_lib as dl   # noqa: E402

YARA_FORGE_LOCAL = os.path.join(BACKEND, "rag", "downloads", "yaraforge-core", "packages", "core",
                                "yara-rules-core.yar")
WINDOWS_ROOTS = [(r"C:\Windows\System32", 1), (r"C:\Windows\SysWOW64", 1),
                 (r"C:\Program Files", 4), (r"C:\Program Files (x86)", 4)]
PE_EXTENSIONS = (".exe", ".dll", ".ocx", ".cpl", ".sys")
MAX_CLEAN_SIZE = 20 * 1024 * 1024

def cfg() -> kali.LabConfig:
    c = kali.LabConfig.from_env()
    kali.check_target(c.host, c.subnet)
    return c

# ── status / download ────────────────────────────────────────────────────────
def status():
    s = kali.tool(cfg(), "selfcheck", timeout=120)
    print(f"[status] Kali addresses {s['addresses']}; internet: "
          f"{'YES' if s['internet'] else 'no'}; free {s['free_gb']} GB; {s['yara']}")
    print(f"[status] tools: {s['tools']}")
    print(f"[status] samples per family: {s['samples'] or 'none yet'}")
    print(f"[status] clean/index files: {s['clean']}")
    return s

def download(families, per_family, dry_run):
    payload = {"families": families, "per_family": per_family, "dry_run": dry_run}
    if not dry_run:
        key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
        if not key:
            sys.exit("ABUSECH_AUTH_KEY is not set in backend/.env")
        payload["auth_key"] = key          # sent on stdin only, never printed
    r = kali.tool(cfg(), "download", payload, timeout=6 * 3600)
    print(f"[download] {'DRY RUN, ' if dry_run else ''}Kali internet: "
          f"{'yes' if r['internet'] else 'no'}; free {r.get('free_gb')} GB")
    for fam, info in r["families"].items():
        line = (f"  {fam:16} have {info['already_downloaded']:3}  planned {info['planned']}  "
                f"downloaded {info['downloaded']}  failed {info['failed']}")
        if info.get("available") is not None:
            line += f"  (MalwareBazaar has {info['available']})"
        if info.get("file_type"):
            line += f"  type {info['file_type']}, {info.get('distinct_dates')} dates " \
                    f"{info.get('first_seen_range')}"
        if dry_run and info.get("to_download") is not None:
            line += f"  to download {info['to_download']}"
        print(line)
        for note in [info.get("note")] + info.get("errors", []):
            if note:
                print(f"      - {note}")
    if not dry_run:
        print(f"[download] total samples on Kali: {r.get('total_samples')}")
    return r

def manifest() -> list[dict]:
    rows = kali.tool(cfg(), "manifest", timeout=120)["rows"]
    dl.save_json("manifest.json", rows)
    return rows

# ── label check with the YARA-Forge reference rules ──────────────────────────
def push_reference_rules(c) -> str:
    if not os.path.exists(YARA_FORGE_LOCAL):
        sys.exit(f"YARA-Forge rules not found at {YARA_FORGE_LOCAL}; run rag/build_kb.py first")
    with open(YARA_FORGE_LOCAL, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    remote = f"{c.dataset_dir}/{dl.REFERENCE_RULES_REMOTE}"
    have = kali.run(c, f"sha256sum {remote} 2>/dev/null | cut -d' ' -f1", timeout=60)
    if have.stdout.decode().strip() != digest:
        kali.run(c, f"mkdir -p {c.dataset_dir}/rules && cat > {remote}", stdin=data, timeout=600)
    return remote

def label_check():
    c = cfg()
    rows = manifest()
    if not rows:
        sys.exit("no samples on Kali yet; run --download first")
    remote = push_reference_rules(c)
    started = time.time()
    scan = kali.tool(c, "scan", {"rules": [{"ns": dl.REFERENCE_NS, "path": remote}],
                                 "families": "all", "clean": ["clean:windows", "clean:linux"],
                                 "with_strings": False, "threads": 4, "timeout": 60},
                     timeout=6 * 3600)
    if scan["bad_rules"]:
        sys.exit(f"the reference rules don't compile on Kali: {scan['bad_rules'][0]['error']}")
    dl.save_json("reference_scan.json", {"files": scan["files"], "hits": scan["hits"],
                                         "created": time.strftime("%Y-%m-%d %H:%M:%S")})
    labels = dl.label_results(scan["hits"], rows)
    dl.save_json("labels.json", {"samples": labels, "created": time.strftime("%Y-%m-%d %H:%M")})
    print(f"[labels] scanned in {time.time() - started:.0f} s; files {scan['files']}")
    print(f"  {'family':16} {'samples':>7} {'confirmed':>9} {'unconfirmed':>11}  "
          f"also matched by other families' rules")
    for fam in sorted({r["family"] for r in rows}):
        mine = [v for v in labels.values() if v["family"] == fam]
        conf = sum(v["confirmed"] for v in mine)
        cross = sum(1 for v in mine if any(
            not dl.rule_matches_family(x, fam) and any(
                dl.rule_matches_family(x, f2) for f2 in {r["family"] for r in rows} if f2 != fam)
            for x in v["other_rules"]))
        print(f"  {fam:16} {len(mine):7} {conf:9} {len(mine) - conf:11}  {cross}")
    clean_hits = {(h["set"], h["file"]) for h in scan["hits"] if h["set"].startswith("clean:")}
    print(f"[labels] reference rules matched {len(clean_hits)} clean file(s) (any rule)")
    return labels

# ── clean files ──────────────────────────────────────────────────────────────
def _is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = int.from_bytes(data[0x3C:0x40], "little")
    return data[off:off + 4] == b"PE\x00\x00"

def _walk(root: str, depth: int):
    root_depth = root.rstrip("\\").count("\\")
    for dirpath, dirs, names in os.walk(root):
        if dirpath.count("\\") - root_depth >= depth - 1:
            dirs[:] = []
        for n in names:
            if n.lower().endswith(PE_EXTENSIONS):
                yield os.path.join(dirpath, n)

def benign_corpus_files() -> list[str]:
    folder = os.getenv("BENIGN_DIR", os.path.join(BACKEND, "benign_corpus"))
    if not os.path.isdir(folder):
        return []
    return sorted(os.path.join(folder, n) for n in os.listdir(folder)
                  if os.path.isfile(os.path.join(folder, n)) and n != "manifest.json")

def _stream_tar(c, remote_dir: str, files: list[tuple[str, bytes]]):
    """Replace remote_dir on Kali with these files (sent as a tar over SSH)."""
    cmd = kali._ssh_base(c) + [f"rm -rf {remote_dir} && mkdir -p {remote_dir} && "
                               f"tar -x -C {remote_dir} && chmod -R a-x,u+rwX {remote_dir}"]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    with tarfile.open(fileobj=proc.stdin, mode="w|") as tar:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o600, int(time.time())
            tar.addfile(info, io.BytesIO(data))
    proc.stdin.close()
    err = proc.stderr.read().decode("utf-8", "replace")
    if proc.wait() != 0:
        sys.exit(f"copy to Kali failed: {err.strip()[:300]}")

def clean_windows(n: int, seed: int):
    """n random clean PE files from this laptop -> Kali clean/windows (false-
    positive tests); the benign corpus (BENIGN_DIR) -> Kali index/windows
    (string filtering only). The two sets never share a file."""
    c = cfg()
    index_files = benign_corpus_files()
    index_hashes, index_payload = set(), []
    for p in index_files:
        with open(p, "rb") as f:
            data = f.read()
        h = hashlib.sha256(data).hexdigest()
        index_hashes.add(h)
        index_payload.append((f"{h[:12]}_{os.path.basename(p)}", data))
    cands = sorted({p for root, depth in WINDOWS_ROOTS if os.path.isdir(root)
                    for p in _walk(root, depth)})
    random.Random(seed).shuffle(cands)
    chosen, seen, total = [], set(index_hashes), 0
    for p in cands:
        if len(chosen) >= n:
            break
        try:
            size = os.path.getsize(p)
            if not 4096 <= size <= MAX_CLEAN_SIZE:
                continue
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if not _is_pe(data):
            continue
        h = hashlib.sha256(data).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        chosen.append((f"{h[:12]}_{os.path.basename(p)}", data))
        total += size
    print(f"[clean] Windows: {len(chosen)} PE files ({total / 1e6:.0f} MB) from "
          f"{len(cands)} candidates; index: {len(index_payload)} benign-corpus files")
    _stream_tar(c, f"{c.dataset_dir}/clean/windows", chosen)
    _stream_tar(c, f"{c.dataset_dir}/index/windows", index_payload)
    dl.save_json("clean_windows.json", [name for name, _ in chosen])

def clean_linux(n: int, n_index: int, seed: int):
    r = kali.tool(cfg(), "clean_linux", {"n_eval": n, "n_index": n_index, "seed": seed,
                                         "force": True}, timeout=3600)
    print(f"[clean] Linux: {r}")

def clean_manifest():
    r = kali.tool(cfg(), "clean_manifest", timeout=3600)
    print(f"[clean] manifest on Kali: {r['counts']}; duplicate files: {r['duplicate_files']}")
    fetch_clean_hashes()
    return r

CLEAN_HASHES = "clean_manifest.csv"

def fetch_clean_hashes() -> str:
    """Copy Kali's clean/manifest.csv (clean files only: set, name, sha256,
    size) to cache/, so the laptop's benign corpus can be kept disjoint from
    the evaluation clean set."""
    c = cfg()
    proc = kali.run(c, f"cat {c.dataset_dir}/clean/manifest.csv", timeout=120)
    os.makedirs(dl.CACHE, exist_ok=True)
    path = dl.cache_path(CLEAN_HASHES)
    with open(path, "wb") as f:
        f.write(proc.stdout)
    return path

def push_index():
    """Replace Kali's index/windows with the current benign corpus (used only
    to filter strings), refusing if it shares a file with the evaluation set."""
    c = cfg()
    path = fetch_clean_hashes()
    import csv as _csv
    with open(path, encoding="utf-8") as f:
        eval_hashes = {r["sha256"] for r in _csv.DictReader(f) if r["set"].startswith("clean:")}
    payload, overlap = [], []
    for p in benign_corpus_files():
        with open(p, "rb") as f:
            data = f.read()
        h = hashlib.sha256(data).hexdigest()
        if h in eval_hashes:
            overlap.append(os.path.basename(p))
        payload.append((f"{h[:12]}_{os.path.basename(p)}", data))
    if overlap:
        sys.exit(f"benign corpus shares {len(overlap)} file(s) with the evaluation clean set: "
                 f"{overlap[:5]}; rebuild it with --exclude-hashes")
    _stream_tar(c, f"{c.dataset_dir}/index/windows", payload)
    print(f"[index] Kali index/windows <- {len(payload)} benign-corpus files (0 shared with "
          f"the {len(eval_hashes)} evaluation clean files)")
    kali.tool(c, "clean_manifest", timeout=3600)

# ── split and strings artifacts ──────────────────────────────────────────────
def split(k: int, seed: int):
    rows = dl.load_json("manifest.json") or manifest()
    labels = (dl.load_json("labels.json") or {}).get("samples", {})
    confirmed = {s for s, v in labels.items() if v.get("confirmed")}
    parts = dl.split_samples(rows, k=k, seed=seed, confirmed=confirmed if labels else None)
    dl.save_json("split.json", {"k": k, "seed": seed, "families": parts})
    for fam, p in parts.items():
        conf_test = sum(1 for s in p["test"] if s in confirmed)
        print(f"[split] {fam:16} train {len(p['train'])}  test {len(p['test'])} "
              f"({conf_test} label-confirmed)")
    return parts

def cluster_artifacts(c, fam: str, train: list[str], min_samples: int, threshold: float,
                      max_clusters: int) -> list[list[str]]:
    """train-mode clusters: group the training samples by the Jaccard
    similarity of their filtered string sets and write one artifact per
    cluster (<family>_train_c<n>.txt); returns the clusters."""
    sets = kali.tool(c, "string_sets", {"shas": train}, timeout=3600)["sets"]
    groups = dl.cluster_samples(train, [set(s) for s in sets], threshold, max_clusters)
    for old_n, old in dl.cluster_artifacts(fam):
        os.remove(old)
    for n, g in enumerate(groups, 1):
        ms = min(min_samples, len(g))
        info = kali.tool(c, "strings", {"shas": g, "min_samples": ms}, timeout=3600)
        text, stats = dl.build_artifact(fam, info, k=len(g), min_samples=ms)
        path = os.path.join(dl.ARTIFACTS, f"{dl.safe_name(fam)}_train_c{n}.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"[artifact] {fam:16} cluster {n}/{len(groups)} ({len(g)} samples): "
              f"{stats['in_artifact']} strings -> {os.path.relpath(path, BACKEND)}")
    return groups

def artifacts(families, min_samples: int, train_mode: str = "k", threshold: float = 0.25,
              max_clusters: int = 3):
    sp = dl.load_json("split.json")
    if not sp:
        sys.exit("run --split first")
    os.makedirs(dl.ARTIFACTS, exist_ok=True)
    c = cfg()
    for fam in families:
        part = sp["families"].get(fam)
        if not part or not part["train"]:
            print(f"[artifact] {fam}: no training samples, skipped")
            continue
        if train_mode == "clusters":
            cluster_artifacts(c, fam, part["train"], min_samples, threshold, max_clusters)
            continue
        info = kali.tool(c, "strings", {"shas": part["train"], "min_samples": min_samples},
                         timeout=3600)
        text, stats = dl.build_artifact(fam, info, k=len(part["train"]),
                                        min_samples=min(min_samples, len(part["train"])))
        path = os.path.join(dl.ARTIFACTS, f"{dl.safe_name(fam)}_train.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"[artifact] {fam:16} shared {stats['shared_total']}, after clean-index filter "
              f"{stats['candidates']} (dropped {stats['dropped_in_index']}), in artifact "
              f"{stats['in_artifact']} -> {os.path.relpath(path, BACKEND)}")
        time.sleep(0.2)
        if not os.path.exists(path):
            print(f"  !! {path} disappeared right after writing (antivirus?)")

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--download", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--families", default=",".join(dl.families_from_env()))
    ap.add_argument("--per-family", type=int, default=dl.DEFAULT_PER_FAMILY)
    ap.add_argument("--label-check", action="store_true")
    ap.add_argument("--clean-windows", action="store_true")
    ap.add_argument("--n-windows", type=int, default=1000)
    ap.add_argument("--clean-linux", action="store_true")
    ap.add_argument("--n-linux", type=int, default=500)
    ap.add_argument("--n-linux-index", type=int, default=200)
    ap.add_argument("--clean-hashes", action="store_true",
                    help="copy the evaluation clean set's hashes from Kali to cache/")
    ap.add_argument("--push-index", action="store_true",
                    help="replace Kali's index/windows with the current benign corpus")
    ap.add_argument("--split", action="store_true")
    ap.add_argument("--k", type=int, default=None,
                    help="training samples per family (default: DATASET_TRAIN_K, else 5 in "
                         "clusters mode and 3 in k mode)")
    ap.add_argument("--seed", type=int, default=dl.DEFAULT_SEED)
    ap.add_argument("--artifacts", action="store_true")
    ap.add_argument("--min-samples", type=int, default=2)
    ap.add_argument("--train-mode", choices=("k", "clusters"),
                    default=dl.train_mode(),
                    help="clusters (default): one artifact per variant cluster of the "
                         "training samples (Jaccard on string sets); k: one artifact from all "
                         "K training samples")
    ap.add_argument("--cluster-threshold", type=float, default=0.25)
    ap.add_argument("--max-clusters", type=int, default=3)
    args = ap.parse_args(argv)
    families = [f.strip() for f in args.families.split(",") if f.strip()]
    if args.status:
        status()
    if args.download:
        download(families, args.per_family, args.dry_run)
    if args.clean_windows:
        clean_windows(args.n_windows, args.seed)
    if args.clean_linux:
        clean_linux(args.n_linux, args.n_linux_index, args.seed)
    if args.clean_windows or args.clean_linux:
        clean_manifest()
    if args.clean_hashes:
        print(f"[clean] hashes -> {fetch_clean_hashes()}")
    if args.push_index:
        push_index()
    if args.label_check:
        label_check()
    if args.split:
        split(args.k or dl.train_k(args.train_mode), args.seed)
    if args.artifacts:
        artifacts(families, args.min_samples, args.train_mode, args.cluster_threshold,
                  args.max_clusters)

if __name__ == "__main__":
    main()
