#!/usr/bin/env python3
"""SmartYARA dataset tool. Runs ON THE KALI VM ONLY (standard library only).

The laptop copies this file to <dataset_dir>/bin/ and runs
    python3 kali_tool.py <command>
with a JSON payload on stdin; the answer is one JSON line on stdout.

Safety rules (Phase 3D):
- samples stay here as the original password-protected zips (password
  "infected") in <dataset_dir>/zips/; they are extracted only to a private
  folder in /dev/shm (tmpfs) for scanning and deleted right after
- a sample is NEVER executed: only yara, strings, file and sha256 touch it;
  extracted files get mode 600 (no execute bit)
- every command first checks that this VM has an address inside the lab
  subnet given by the laptop, and refuses otherwise

Commands: selfcheck, download, manifest, scan, strings, clean_linux,
clean_manifest, cleanup.
"""
import csv, hashlib, ipaddress, json, os, random, re, shutil, subprocess, sys, tempfile, time
import urllib.parse, urllib.request
from collections import defaultdict

MB_API = "https://mb-api.abuse.ch/api/v1/"
ZIP_PASSWORD = "infected"
SHM = "/dev/shm"
TMP_PREFIX = "smartyara-"
BINARY_TYPES = ("exe", "dll", "elf")
MANIFEST_FIELDS = ["sha256", "family", "file_type", "file_magic", "first_seen", "size"]
MAX_STRING_LEN = 200

# ── helpers ──────────────────────────────────────────────────────────────────
def out(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def log(msg):
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()

def own_addresses() -> list[str]:
    try:
        text = subprocess.run(["ip", "-brief", "addr"], capture_output=True, text=True,
                              timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [tok.split("/")[0] for line in text.splitlines() for tok in line.split()[2:]
            if "/" in tok]

def check_lab(subnet: str) -> None:
    """Refuse unless this VM has an address inside the lab subnet."""
    if not subnet:
        raise SystemExit("no lab subnet given; refusing")
    net = ipaddress.ip_network(subnet, strict=False)
    for a in own_addresses():
        try:
            if ipaddress.ip_address(a) in net:
                return
        except ValueError:
            continue
    raise SystemExit(f"this VM has no address in {subnet}; refusing")

def paths(base: str) -> dict:
    return {"zips": os.path.join(base, "zips"),
            "manifest": os.path.join(base, "zips", "manifest.csv"),
            "plans": os.path.join(base, "zips", "plans"),
            "clean": os.path.join(base, "clean"),
            "index": os.path.join(base, "index"),
            "rules": os.path.join(base, "rules")}

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def file_magic(path: str) -> str:
    try:
        return subprocess.run(["file", "-b", path], capture_output=True, text=True,
                              timeout=30).stdout.strip()[:120]
    except (OSError, subprocess.TimeoutExpired):
        return ""

def free_gb(path: str = "/") -> float:
    return round(shutil.disk_usage(path).free / 1e9, 1)

def has_internet(timeout: float = 5) -> bool:
    try:
        urllib.request.urlopen(MB_API, timeout=timeout)
        return True
    except urllib.error.HTTPError:
        return True        # the server answered
    except Exception:
        return False

def read_manifest(base: str) -> list[dict]:
    p = paths(base)["manifest"]
    if not os.path.exists(p):
        return []
    with open(p, newline="") as f:
        return list(csv.DictReader(f))

def write_manifest(base: str, rows: list[dict]) -> None:
    p = paths(base)["manifest"]
    rows = sorted({r["sha256"]: r for r in rows}.values(), key=lambda r: (r["family"], r["sha256"]))
    with open(p + ".tmp", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=MANIFEST_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    os.replace(p + ".tmp", p)

class Extracted:
    """Extract sample zips into a private tmpfs folder; always deleted."""
    def __init__(self, base: str, shas: list[str]):
        self.base, self.shas = base, shas
        self.dir = None
        self.files: dict[str, str] = {}

    def __enter__(self):
        self.dir = tempfile.mkdtemp(prefix=TMP_PREFIX, dir=SHM)
        os.chmod(self.dir, 0o700)
        zips = paths(self.base)["zips"]
        for sha in self.shas:
            z = os.path.join(zips, sha + ".zip")
            if not os.path.exists(z):
                continue
            sub = os.path.join(self.dir, "x_" + sha)
            proc = subprocess.run(["7z", "x", f"-p{ZIP_PASSWORD}", f"-o{sub}", "-y", "-bd", z],
                                  capture_output=True, timeout=300)
            found = [os.path.join(r, n) for r, _, ns in os.walk(sub) for n in ns]
            if proc.returncode != 0 or not found:
                shutil.rmtree(sub, ignore_errors=True)
                continue
            target = os.path.join(self.dir, sha)
            os.replace(max(found, key=os.path.getsize), target)
            os.chmod(target, 0o600)       # never executable
            shutil.rmtree(sub, ignore_errors=True)
            self.files[sha] = target
        return self

    def __exit__(self, *exc):
        if self.dir:
            shutil.rmtree(self.dir, ignore_errors=True)
        return False

# ── selfcheck ────────────────────────────────────────────────────────────────
def cmd_selfcheck(p: dict) -> dict:
    base = p["dataset_dir"]
    tools = {t: bool(shutil.which(t)) for t in ("yara", "strings", "file", "7z", "sha256sum")}
    rows = read_manifest(base)
    fams = defaultdict(int)
    for r in rows:
        fams[r["family"]] += 1
    clean = {}
    for d in ("clean", "index"):
        for k in ("windows", "linux"):
            folder = os.path.join(paths(base)[d], k)
            clean[f"{d}:{k}"] = len(os.listdir(folder)) if os.path.isdir(folder) else 0
    return {"addresses": own_addresses(), "internet": has_internet(),
            "free_gb": free_gb(), "tools": tools,
            "samples": dict(fams), "clean": clean,
            "yara": subprocess.run(["yara", "--version"], capture_output=True,
                                   text=True).stdout.strip()}

# ── download (MalwareBazaar) ─────────────────────────────────────────────────
def mb_post(data: dict, key: str, timeout: float = 60) -> bytes:
    req = urllib.request.Request(MB_API, data=urllib.parse.urlencode(data).encode(),
                                 headers={"Auth-Key": key, "User-Agent": "smartyara-dataset/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def pick_varied(records: list[dict], n: int) -> list[dict]:
    """Up to n records of the family's dominant binary file type, spread over
    as many different first_seen dates as possible."""
    binaries = [r for r in records if (r.get("file_type") or "").lower() in BINARY_TYPES]
    pool = binaries or records
    if not pool:
        return []
    counts = defaultdict(int)
    for r in pool:
        counts[(r.get("file_type") or "").lower()] += 1
    dominant = max(counts, key=lambda t: (counts[t], t))
    pool = sorted((r for r in pool if (r.get("file_type") or "").lower() == dominant),
                  key=lambda r: (r.get("first_seen") or "", r["sha256_hash"]))
    by_date = defaultdict(list)
    for r in pool:
        by_date[(r.get("first_seen") or "")[:10]].append(r)
    dates = sorted(by_date)
    chosen = []
    # evenly spaced dates first, one sample each; then a second round, etc.
    while len(chosen) < n and any(by_date.values()):
        live = [d for d in dates if by_date[d]]
        need = n - len(chosen)
        step = max(len(live) / need, 1.0) if need < len(live) else 1.0
        picks = [live[int(i * step)] for i in range(min(need, len(live)))]
        for d in dict.fromkeys(picks):
            chosen.append(by_date[d].pop(0))
    return chosen[:n]

def cmd_download(p: dict) -> dict:
    base, key = p["dataset_dir"], p.get("auth_key") or ""
    pa = paths(base)
    os.makedirs(pa["plans"], exist_ok=True)
    families, per_family = p["families"], int(p.get("per_family", 20))
    dry = bool(p.get("dry_run"))
    online = has_internet()
    have = {r["sha256"]: r for r in read_manifest(base)}
    report = {"dry_run": dry, "internet": online, "families": {}}
    if not dry and not online:
        return {"error": "Kali has no internet. Tick Connected on the NAT adapter for the "
                         "download step only."}
    if not dry and not key:
        return {"error": "no MalwareBazaar Auth-Key was passed"}
    report["free_gb"] = free_gb()
    for fam in families:
        plan_path = os.path.join(pa["plans"], re.sub(r"[^A-Za-z0-9_.-]", "_", fam) + ".json")
        existing = sum(1 for r in have.values() if r["family"] == fam)
        info = {"already_downloaded": existing, "planned": None, "downloaded": 0,
                "failed": 0, "file_type": None, "errors": []}
        report["families"][fam] = info
        plan = None
        if os.path.exists(plan_path):
            with open(plan_path) as f:
                plan = json.load(f)
        if plan is None or len(plan) < per_family:
            if not online or not key:
                info["note"] = ("no plan yet; querying MalwareBazaar needs internet and the key "
                                "(this happens in the real download)")
                continue
            try:
                resp = json.loads(mb_post({"query": "get_siginfo", "signature": fam,
                                           "limit": "1000"}, key))
                if resp.get("query_status") != "ok":
                    # the signature may be spelled differently (e.g. with a
                    # "RAT"/"Stealer" suffix): ask by tag, keep records whose
                    # signature starts with the family name
                    time.sleep(1.5)
                    tag = json.loads(mb_post({"query": "get_taginfo", "tag": fam.lower(),
                                              "limit": "1000"}, key))
                    data = [r for r in tag.get("data") or []
                            if (r.get("signature") or "").lower().startswith(fam.lower())]
                    if data:
                        resp = {"query_status": "ok", "data": data}
                        info["note"] = ("found by tag; signature(s) "
                                        + ", ".join(sorted({r["signature"] for r in data})[:3]))
            except Exception as e:
                info["errors"].append(f"query failed: {type(e).__name__}")
                continue
            if resp.get("query_status") != "ok":
                info["errors"].append(f"query_status {resp.get('query_status')}")
                continue
            plan = [{"sha256": r["sha256_hash"], "file_type": r.get("file_type"),
                     "first_seen": r.get("first_seen"), "size": r.get("file_size")}
                    for r in pick_varied(resp.get("data") or [], per_family)]
            info["available"] = len(resp.get("data") or [])
            with open(plan_path, "w") as f:
                json.dump(plan, f)
            time.sleep(1.5)
        plan = plan[:per_family]
        info["planned"] = len(plan)
        info["file_type"] = sorted({x["file_type"] or "" for x in plan})
        info["first_seen_range"] = [min((x["first_seen"] or "") for x in plan)[:10],
                                    max((x["first_seen"] or "") for x in plan)[:10]] if plan else None
        info["distinct_dates"] = len({(x["first_seen"] or "")[:10] for x in plan})
        if dry:
            info["to_download"] = sum(1 for x in plan if x["sha256"] not in have)
            continue
        for x in plan:
            sha = x["sha256"]
            zpath = os.path.join(pa["zips"], sha + ".zip")
            if sha in have and os.path.exists(zpath):
                continue
            try:
                data = mb_post({"query": "get_file", "sha256_hash": sha}, key, timeout=120)
            except Exception as e:
                info["failed"] += 1
                info["errors"].append(f"download failed: {type(e).__name__}")
                time.sleep(2)
                continue
            time.sleep(1.5)                     # rate limit
            if not data.startswith(b"PK"):
                info["failed"] += 1
                info["errors"].append("not a zip (" + data[:60].decode("utf-8", "replace") + ")")
                continue
            with open(zpath + ".part", "wb") as f:
                f.write(data)
            os.replace(zpath + ".part", zpath)
            os.chmod(zpath, 0o600)
            with Extracted(base, [sha]) as ex:      # verify the hash; never executed
                path = ex.files.get(sha)
                ok = bool(path) and sha256_file(path) == sha
                magic = file_magic(path) if path else ""
                size = os.path.getsize(path) if path else 0
            if not ok:
                os.remove(zpath)
                info["failed"] += 1
                info["errors"].append("hash mismatch or unreadable zip")
                continue
            have[sha] = {"sha256": sha, "family": fam, "file_type": x["file_type"] or "",
                         "file_magic": magic, "first_seen": x["first_seen"] or "", "size": size}
            write_manifest(base, list(have.values()))      # resumable
            info["downloaded"] += 1
        info["errors"] = info["errors"][:10]
    if not dry:
        write_manifest(base, list(have.values()))
    report["total_samples"] = len(have)
    return report

def cmd_manifest(p: dict) -> dict:
    return {"rows": read_manifest(p["dataset_dir"])}

# ── YARA scans ───────────────────────────────────────────────────────────────
def parse_yara_output(lines, with_strings: bool) -> dict:
    """yara -e [-s] output -> {(path, "ns:rule"): set(string ids)}."""
    hits, current = {}, None
    for raw in lines:
        line = raw.rstrip("\n")
        if not line:
            continue
        if line.startswith("0x") and current is not None:
            parts = line.split(":", 2)
            if len(parts) >= 2 and parts[1].startswith("$"):
                hits[current].add(parts[1][1:])
            continue
        head, _, path = line.partition(" ")
        if ":" not in head or not path:
            current = None
            continue
        current = (path, head)
        hits.setdefault(current, set())
    return hits

# the yara command line follows include "file" lines and can't be told not to
_INCLUDE = re.compile(r'^\s*include\s*"', re.M)

def _check_rules(rules: list[dict]) -> tuple[list[dict], list[dict]]:
    good, bad = [], []
    with tempfile.NamedTemporaryFile(dir=SHM, prefix=TMP_PREFIX) as empty:
        for r in rules:
            with open(r["path"], encoding="utf-8", errors="replace") as f:
                if _INCLUDE.search(f.read()):
                    bad.append({"ns": r["ns"], "error": "include directives are not allowed"})
                    continue
            proc = subprocess.run(["yara", "-w", r["path"], empty.name], capture_output=True,
                                  text=True, timeout=300)
            if proc.returncode == 0:
                good.append(r)
            else:
                bad.append({"ns": r["ns"], "error": (proc.stderr or proc.stdout).strip()[:300]})
    return good, bad

def _run_yara(rules: list[dict], target: str, with_strings: bool, threads: int,
              timeout: int) -> dict:
    args = ["yara", "-e", "-w", "-r", "-p", str(threads), "-a", str(timeout)]
    if with_strings:
        args.append("-s")
    args += [f"{r['ns']}:{r['path']}" for r in rules] + [target]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, errors="replace")
    hits = parse_yara_output(proc.stdout, with_strings)
    proc.wait()
    return hits

def cmd_scan(p: dict) -> dict:
    """payload: rules [{"ns", "path"}], families ("all" or [names]), clean
    (["clean:windows", "clean:linux", ...]), only (optional sha list),
    with_strings, threads, timeout."""
    base = p["dataset_dir"]
    pa = paths(base)
    rules, bad = _check_rules(p["rules"])
    result = {"bad_rules": bad, "files": {}, "hits": []}
    if not rules:
        return result
    with_strings = bool(p.get("with_strings", True))
    threads, timeout = int(p.get("threads", 4)), int(p.get("timeout", 60))
    rows = read_manifest(base)
    fams = p.get("families", "all")
    only = set(p.get("only") or [])
    by_family = defaultdict(list)
    for r in rows:
        if (fams == "all" or r["family"] in fams) and (not only or r["sha256"] in only):
            by_family[r["family"]].append(r["sha256"])
    for fam, shas in sorted(by_family.items()):
        with Extracted(base, shas) as ex:
            result["files"][f"family:{fam}"] = len(ex.files)
            for (path, head), ids in _run_yara(rules, ex.dir, with_strings, threads,
                                               timeout).items():
                ns, _, rule = head.partition(":")
                result["hits"].append({"set": f"family:{fam}", "file": os.path.basename(path),
                                       "ns": ns, "rule": rule, "strings": sorted(ids)})
    for cs in p.get("clean") or []:
        kind, _, sub = cs.partition(":")
        folder = os.path.join(pa[kind], sub)
        if kind not in ("clean", "index") or not os.path.isdir(folder):
            result["files"][cs] = 0
            continue
        result["files"][cs] = sum(1 for n in os.listdir(folder)
                                  if os.path.isfile(os.path.join(folder, n)))
        for (path, head), ids in _run_yara(rules, folder, with_strings, threads, timeout).items():
            ns, _, rule = head.partition(":")
            result["hits"].append({"set": cs, "file": os.path.basename(path), "ns": ns,
                                   "rule": rule, "strings": sorted(ids)})
    return result

# ── strings of training samples ──────────────────────────────────────────────
_WORDY = re.compile(r"[A-Za-z0-9 ._\-:/\\%@{}()\[\],=+#&'\"!?*$<>|;~^`]")
_SAME_RUN = re.compile(r"(.)\1{4,}")
_WORD = re.compile(r"[A-Za-z0-9]{3,}")      # at least one "word" (byte tables have none)
_PLAIN_TOKEN = re.compile(r"^(?:[A-Z]?[a-z]+(?:[A-Z][a-z]+)*\d*|[A-Z]+\d*|[a-z]+\d*)$")
_STRUCTURE = re.compile(r"[ ._\-:/\\@{%]")

def is_useful_string(s: str) -> bool:
    """Drop the random-looking noise `strings` finds in binary data. Family-
    neutral: only the shape of the string matters."""
    s = s.strip()
    if len(s) < 6 or len(s) > MAX_STRING_LEN:
        return False
    letters = sum(c.isalpha() for c in s)
    if letters < 4 or _SAME_RUN.search(s) or not _WORD.search(s):
        return False
    if sum(1 for c in s if _WORDY.match(c)) / len(s) < 0.95:
        return False
    symbols = sum(1 for c in s if not (c.isalnum() or c in " ._-:/\\"))
    if symbols / len(s) > 0.2:
        return False
    if not _STRUCTURE.search(s):
        # a single token: must look like a word, CamelCase, or an all-caps name
        if not _PLAIN_TOKEN.match(s) or not re.search(r"[aeiouyAEIOUY]", s):
            return False
    return True

def string_rank(value: str, count: int) -> tuple:
    structured = bool(_STRUCTURE.search(value))
    return (-count, not structured, -min(len(value), 60), value)

def shared_strings(per_sample: list[dict[str, set]], min_samples: int) -> dict[str, dict]:
    """per_sample: one {value: {"ascii"|"wide"}} per training sample. Returns
    {value: {"count": n samples, "enc": [...]}} for values in >= min_samples."""
    counts, encs = defaultdict(int), defaultdict(set)
    for strings in per_sample:
        for v, e in strings.items():
            counts[v] += 1
            encs[v] |= set(e)
    return {v: {"count": n, "enc": sorted(encs[v])} for v, n in counts.items()
            if n >= min_samples}

def _strings_of(path: str, min_len: int) -> dict[str, set]:
    found = defaultdict(set)
    for enc, extra in (("ascii", []), ("wide", ["-el"])):
        proc = subprocess.run(["strings", "-a", "-n", str(min_len)] + extra + [path],
                              capture_output=True, timeout=300)
        for line in proc.stdout.decode("latin-1").splitlines():
            v = line.strip()
            if is_useful_string(v):
                found[v].add(enc)
    return found

def yara_escape(s: str) -> str:
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.extend(f"\\x{b:02x}" for b in ch.encode("utf-8"))
    return "".join(out)

def index_rules(values: list[str]) -> str:
    """One YARA rule per string (c0, c1, ...), ascii + wide, case-insensitive."""
    return "".join(f'rule c{i} {{ strings: $a = "{yara_escape(v)}" ascii wide nocase '
                   f"condition: $a }}\n" for i, v in enumerate(values))

def index_filter(values: list[str], scan) -> tuple[list[str], int]:
    """Drop the strings that occur in any clean index file. scan(rule_source)
    returns the names of the rules (c<i>) that matched some index file."""
    if not values:
        return [], 0
    seen = {int(name[1:]) for name in scan(index_rules(values))}
    return [v for i, v in enumerate(values) if i not in seen], len(seen)

def _yara_cli_scanner(folders: list[str]):
    def scan(source: str) -> set:
        with tempfile.NamedTemporaryFile("w", dir=SHM, prefix=TMP_PREFIX, suffix=".yar",
                                         delete=False) as f:
            f.write(source)
            rule_file = f.name
        try:
            names = set()
            for folder in folders:
                hits = _run_yara([{"ns": "c", "path": rule_file}], folder, False, 4, 60)
                names |= {head.split(":", 1)[1] for (_, head) in hits}
            return names
        finally:
            os.remove(rule_file)
    return scan

def cmd_strings(p: dict) -> dict:
    base = p["dataset_dir"]
    pa = paths(base)
    shas, min_samples = p["shas"], int(p.get("min_samples", 2))
    min_len, cap = int(p.get("min_len", 6)), int(p.get("max_candidates", 4000))
    info = {"samples": [], "candidates": [], "dropped_in_index": 0}
    per_sample = []
    with Extracted(base, shas) as ex:
        for sha in shas:
            path = ex.files.get(sha)
            if not path:
                continue
            info["samples"].append({"file_magic": file_magic(path),
                                    "size": os.path.getsize(path)})
            per_sample.append(_strings_of(path, min_len))
    shared = shared_strings(per_sample, min(min_samples, max(len(per_sample), 1)))
    info["shared_total"] = len(shared)
    ranked = sorted(shared, key=lambda v: string_rank(v, shared[v]["count"]))[:cap]
    # drop strings that occur in the clean INDEX files (kept apart from the
    # clean files used to measure false positives)
    folders = [os.path.join(pa[k], s) for k, _, s in
               (x.partition(":") for x in p.get("index_sets", ["index:windows", "index:linux"]))
               if k in ("clean", "index")]
    folders = [f for f in folders if os.path.isdir(f) and os.listdir(f)]
    if not folders:
        return {"error": "no clean index files on Kali; run build_dataset.py --clean-windows "
                         "--clean-linux first"}
    kept, dropped = index_filter(ranked, _yara_cli_scanner(folders))
    info["dropped_in_index"] = dropped
    info["index_files"] = sum(len(os.listdir(f)) for f in folders)
    info["candidates"] = [{"value": v, **shared[v]} for v in kept]
    return info

def cmd_string_sets(p: dict) -> dict:
    """Per training sample: its useful strings minus the clean index (for
    clustering variants). Returns {"sets": [[...], ...]} in the order of
    p["shas"]; strings only, never sample bytes."""
    base = p["dataset_dir"]
    pa = paths(base)
    shas, min_len = p["shas"], int(p.get("min_len", 6))
    cap = int(p.get("max_per_sample", 3000))
    per = []
    with Extracted(base, shas) as ex:
        for sha in shas:
            path = ex.files.get(sha)
            found = _strings_of(path, min_len) if path else {}
            per.append(sorted(found, key=lambda v: string_rank(v, 1))[:cap])
    union = sorted({v for s in per for v in s})
    folders = [os.path.join(pa["index"], s) for s in ("windows", "linux")]
    folders = [f for f in folders if os.path.isdir(f) and os.listdir(f)]
    kept, dropped = index_filter(union, _yara_cli_scanner(folders)) if folders else (union, 0)
    keep = set(kept)
    return {"sets": [[v for v in s if v in keep] for s in per], "dropped_in_index": dropped}

# ── clean files ──────────────────────────────────────────────────────────────
def cmd_clean_linux(p: dict) -> dict:
    """Copy n_eval random ELF files to clean/linux (false-positive tests) and
    n_index OTHER ones to index/linux (string filtering only)."""
    base = p["dataset_dir"]
    pa = paths(base)
    n_eval, n_index = int(p.get("n_eval", 500)), int(p.get("n_index", 200))
    max_size = int(p.get("max_size", 20 * 1024 * 1024))
    roots = p.get("roots", ["/usr/bin", "/usr/lib"])
    ev, ix = os.path.join(pa["clean"], "linux"), os.path.join(pa["index"], "linux")
    if os.path.isdir(ev) and len(os.listdir(ev)) >= n_eval and not p.get("force"):
        return {"skipped": "already built", "eval": len(os.listdir(ev)),
                "index": len(os.listdir(ix)) if os.path.isdir(ix) else 0}
    cands = []
    for root in roots:
        for dirpath, _, names in os.walk(root):
            for n in names:
                fp = os.path.join(dirpath, n)
                try:
                    if os.path.islink(fp) or not os.path.isfile(fp):
                        continue
                    size = os.path.getsize(fp)
                    if not 1024 <= size <= max_size:
                        continue
                    with open(fp, "rb") as f:
                        if f.read(4) != b"\x7fELF":
                            continue
                    cands.append(fp)
                except OSError:
                    continue
    cands.sort()
    random.Random(int(p.get("seed", 1))).shuffle(cands)
    for d in (ev, ix):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    seen, rows = set(), []
    for fp in cands:
        if len(rows) >= n_eval + n_index:
            break
        try:
            digest = sha256_file(fp)
        except OSError:
            continue
        if digest in seen:
            continue
        seen.add(digest)
        dest_dir = ev if len(rows) < n_eval else ix
        name = f"{digest[:12]}_{os.path.basename(fp)}"
        shutil.copyfile(fp, os.path.join(dest_dir, name))
        os.chmod(os.path.join(dest_dir, name), 0o600)
        rows.append({"set": "clean:linux" if dest_dir == ev else "index:linux", "name": name,
                     "sha256": digest, "source": fp, "size": os.path.getsize(fp)})
    with open(os.path.join(pa["clean"], "manifest_linux.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["set", "name", "sha256", "source", "size"])
        w.writeheader()
        w.writerows(rows)
    return {"candidates": len(cands), "eval": sum(r["set"] == "clean:linux" for r in rows),
            "index": sum(r["set"] == "index:linux" for r in rows)}

def cmd_clean_manifest(p: dict) -> dict:
    """Hash every file in clean/* and index/* (manifest.csv) and return counts."""
    base = p["dataset_dir"]
    pa = paths(base)
    rows = []
    for kind in ("clean", "index"):
        for sub in ("windows", "linux"):
            folder = os.path.join(pa[kind], sub)
            if not os.path.isdir(folder):
                continue
            for n in sorted(os.listdir(folder)):
                fp = os.path.join(folder, n)
                if os.path.isfile(fp):
                    rows.append({"set": f"{kind}:{sub}", "name": n, "sha256": sha256_file(fp),
                                 "size": os.path.getsize(fp)})
    with open(os.path.join(pa["clean"], "manifest.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["set", "name", "sha256", "size"])
        w.writeheader()
        w.writerows(rows)
    counts = defaultdict(int)
    for r in rows:
        counts[r["set"]] += 1
    dupes = len(rows) - len({r["sha256"] for r in rows})
    return {"counts": dict(counts), "duplicate_files": dupes}

def cmd_cleanup(p: dict) -> dict:
    removed = 0
    for n in os.listdir(SHM):
        if n.startswith(TMP_PREFIX):
            fp = os.path.join(SHM, n)
            shutil.rmtree(fp, ignore_errors=True) if os.path.isdir(fp) else os.remove(fp)
            removed += 1
    return {"removed": removed}

COMMANDS = {"selfcheck": cmd_selfcheck, "download": cmd_download, "manifest": cmd_manifest,
            "scan": cmd_scan, "strings": cmd_strings, "string_sets": cmd_string_sets,
            "clean_linux": cmd_clean_linux,
            "clean_manifest": cmd_clean_manifest, "cleanup": cmd_cleanup}

def main():
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        out({"error": f"usage: kali_tool.py {'|'.join(COMMANDS)}"})
        return
    payload = json.loads(sys.stdin.read() or "{}")
    try:
        check_lab(payload.get("lab_subnet", ""))
        out(COMMANDS[sys.argv[1]](payload))
    except SystemExit as e:
        out({"error": str(e)})
    except Exception as e:      # report, don't print a traceback with paths
        out({"error": f"{type(e).__name__}: {e}"[:500]})

if __name__ == "__main__":
    main()
