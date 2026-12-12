"""Shared helpers for the labelled-dataset evaluation (Phase 3D).

Pure functions (tested in test_phase3d.py) plus the local cache layout. The
samples themselves never come to this laptop: only manifests, YARA results
and extracted *strings* do (see kali_tool.py).

Local, git-ignored folders under backend/eval/dataset/:
  cache/      manifest.json, labels.json, split.json, reference_scan.json
  artifacts/  <family>_train.txt   strings-based artifacts (no sample bytes)
  reports/    <family>.txt         real report artifacts you add (Option A)
  out/        <timestamp>/         evaluation results
"""
import json, os, random, re
from collections import defaultdict
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(os.path.dirname(HERE))
CACHE = os.path.join(HERE, "cache")
ARTIFACTS = os.path.join(HERE, "artifacts")
REPORTS = os.path.join(HERE, "reports")
OUT = os.path.join(HERE, "out")

DEFAULT_FAMILIES = ["LockBit", "AgentTesla", "RedLineStealer", "Remcos", "AsyncRAT",
                    "Formbook", "Mirai"]
DEFAULT_PER_FAMILY = 20
DEFAULT_TRAIN_K = 3
# Dataset evaluation default (final 3D comparison, 3 runs: clusters beat K=3
# in every run with 0 FP): one rule per variant cluster of a 5-sample pool.
# Only the dataset evaluation uses this; normal uploads are unchanged.
DEFAULT_TRAIN_MODE = "clusters"
CLUSTER_TRAIN_K = 5

def train_mode() -> str:
    mode = os.getenv("DATASET_TRAIN_MODE", DEFAULT_TRAIN_MODE).strip().lower()
    return mode if mode in ("k", "clusters") else DEFAULT_TRAIN_MODE

def train_k(mode: Optional[str] = None) -> int:
    """Training samples per family: DATASET_TRAIN_K, else 5 for clusters
    (the pool the comparison clustered) and 3 for k."""
    raw = os.getenv("DATASET_TRAIN_K", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return CLUSTER_TRAIN_K if (mode or train_mode()) == "clusters" else DEFAULT_TRAIN_K
DEFAULT_SEED = 1337
REFERENCE_NS = "ref"
REFERENCE_RULES_REMOTE = "rules/yara-forge-core.yar"

def families_from_env() -> list[str]:
    raw = os.getenv("DATASET_FAMILIES", "")
    return [f.strip() for f in raw.split(",") if f.strip()] or list(DEFAULT_FAMILIES)

# ── cache ────────────────────────────────────────────────────────────────────
def cache_path(name: str) -> str:
    return os.path.join(CACHE, name)

def load_json(name: str, default=None):
    try:
        with open(cache_path(name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default

# result columns before the rename (Environment 1 used to mean the static
# checks) -> today's names; old results.csv files still load
OLD_COLUMNS = {"env1_status": "static_status", "env1_fails": "static_fails",
               "env1_status_before": "static_status_before", "env1": "static"}

def upgrade_row(row: dict) -> dict:
    """A saved result row with today's column names."""
    out = dict(row)
    for old, new in OLD_COLUMNS.items():
        if old in out:
            value = out.pop(old)
            out.setdefault(new, value)
    return out

def save_json(name: str, data) -> str:
    os.makedirs(CACHE, exist_ok=True)
    path = cache_path(name)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(path + ".tmp", path)
    return path

def safe_name(family: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", family)

# ── train/test split ─────────────────────────────────────────────────────────
def seeded_order(ids: list[str], family: str, seed: int = DEFAULT_SEED,
                 confirmed: Optional[set] = None) -> list[str]:
    """The family's samples in a seeded order: label-confirmed ones first."""
    ids = sorted(set(ids))
    rng = random.Random(f"{seed}:{family}")
    conf = [i for i in ids if confirmed is not None and i in confirmed]
    rest = [i for i in ids if i not in set(conf)]
    rng.shuffle(conf)
    rng.shuffle(rest)
    return conf + rest

def split_samples(manifest: list[dict], k: int = DEFAULT_TRAIN_K, seed: int = DEFAULT_SEED,
                  confirmed: Optional[set] = None) -> dict[str, dict]:
    """{family: {"train": [ids], "test": [ids]}}. Deterministic for the same
    manifest, k, seed and label results. Label-confirmed samples are
    preferred for training (strings from a mislabelled sample would teach the
    rule the wrong family). At least one sample is always left for testing;
    a training sample is never in the test set."""
    by_family = defaultdict(list)
    for r in manifest:
        by_family[r["family"]].append(r["sha256"])
    out = {}
    for fam, ids in sorted(by_family.items()):
        order = seeded_order(ids, fam, seed, confirmed)
        n_train = min(k, max(len(order) - 1, 0))
        out[fam] = {"train": sorted(order[:n_train]), "test": sorted(order[n_train:])}
    return out

def experiment_split(manifest: list[dict], family: str, k_max: int, seed: int = DEFAULT_SEED,
                     confirmed: Optional[set] = None) -> dict:
    """For a fair K comparison: the first k_max samples of the family's
    seeded order are the training pool and the rest is ONE test set used by
    every variant. Training with K < k_max uses the first K of the pool, so
    the K=3 set is the same as split_samples(k=3)."""
    order = seeded_order([r["sha256"] for r in manifest if r["family"] == family], family,
                         seed, confirmed)
    n = min(k_max, max(len(order) - 1, 0))
    return {"pool": order[:n], "test": sorted(order[n:])}

def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if (a or b) else 0.0

def cluster_samples(ids: list[str], sets: list[set], threshold: float = 0.25,
                    max_clusters: int = 3) -> list[list[str]]:
    """Average-linkage clustering of training samples by the Jaccard
    similarity of their string sets. Merges the most similar pair while it is
    at least `threshold` similar, and keeps merging while there are more than
    max_clusters clusters. Deterministic: ties go to the lexically smallest
    pair. Returns clusters (sorted ids), largest first."""
    clusters = [[i] for i in sorted(ids)]
    s = dict(zip(ids, sets))

    def sim(a, b):
        return sum(jaccard(s[x], s[y]) for x in a for y in b) / (len(a) * len(b))

    while len(clusters) > 1:
        clusters.sort()
        best = None          # strictly greater only: ties keep the first (smallest) pair
        for i in range(len(clusters)):
            for j in range(i + 1, len(clusters)):
                v = sim(clusters[i], clusters[j])
                if best is None or v > best[2]:
                    best = (i, j, v)
        i, j, v = best
        if v < threshold and len(clusters) <= max_clusters:
            break
        clusters[i] = sorted(clusters[i] + clusters[j])
        del clusters[j]
    return sorted(clusters, key=lambda c: (-len(c), c))

# ── reference (YARA-Forge) rules for a family ────────────────────────────────
def rule_matches_family(rule_name: str, family: str) -> bool:
    """Does a reference rule's NAME refer to the family? Generic: compares
    the family key with the rule name's tokens and adjacent token pairs
    (Agent_Tesla -> agenttesla), ignoring version digits."""
    from intel.ti import family_key
    fk = family_key(family)
    if not fk:
        return False
    toks = [t for t in re.split(r"[^a-z0-9]+", (rule_name or "").lower()) if t]
    # single generic words (agent, win, trojan, stealer...) never match alone
    singles = [t for t in toks if family_key(t)]
    for t in singles + [a + b for a, b in zip(toks, toks[1:])]:
        t = re.sub(r"\d+$", "", t)
        if len(t) < 4:
            continue
        if t == fk:
            return True
        short = min(t, fk, key=len)
        if len(short) >= 5 and (t.startswith(fk) or fk.startswith(t)):
            return True
    return False

def label_results(hits: list[dict], manifest: list[dict]) -> dict:
    """From a reference scan over all samples: {sha: {"family", "confirmed",
    "family_rules", "other_rules"}}. Confirmed = at least one reference rule
    named after the sample's own family matched it."""
    by_file = defaultdict(set)
    for h in hits:
        if h["set"].startswith("family:"):
            by_file[h["file"]].add(h["rule"])
    out = {}
    for r in manifest:
        rules = by_file.get(r["sha256"], set())
        own = sorted(x for x in rules if rule_matches_family(x, r["family"]))
        out[r["sha256"]] = {"family": r["family"], "confirmed": bool(own),
                            "family_rules": own[:10],
                            "other_rules": sorted(rules - set(own))[:10]}
    return out

# ── strings-based artifact ───────────────────────────────────────────────────
GROUPS = [  # (title, kinds, max lines)
    ("Network indicators", ("url", "domain", "ip", "email"), 40),
    ("File names and paths", ("file_path", "file_name", "file_extension"), 40),
    ("Registry keys", ("registry_key",), 30),
    ("Mutexes and GUIDs", ("mutex", "guid"), 20),
    ("Commands", ("command_line",), 30),
    ("Ransom-note / message text", ("ransom_note_text",), 30),
    ("API names", ("api_name",), 40),
    ("Other distinctive strings", ("generic_text",), 120),
]

def string_kind(value: str) -> str:
    """classify_string, with "onion" as its own kind (as rule_builder does)."""
    from intel.classify import classify_string
    return "onion" if ".onion" in (value or "").lower() else classify_string(value)

def build_artifact(family: str, info: dict, k: int, min_samples: int = 2) -> tuple[str, dict]:
    """Report-like text from the strings shared by the training samples
    (kali_tool.py strings output). Returns (text, stats). Only strings, never
    sample bytes or hashes; the family appears only as "suspected family"."""
    magics = defaultdict(int)
    for s in info.get("samples") or []:
        magics[(s.get("file_magic") or "unknown").split(",")[0]] += 1
    sizes = [s["size"] for s in info.get("samples") or [] if s.get("size")]
    grouped = defaultdict(list)
    for c in info.get("candidates") or []:
        kind = string_kind(c["value"])
        if kind == "hash":
            continue
        kind = "url" if kind == "onion" else kind
        grouped[kind].append(c)
    lines = [
        "Malware analysis report (static strings of several samples)",
        f"Suspected family: {family}",
        f"Samples analysed: {len(info.get('samples') or [])}",
        "File type: " + "; ".join(f"{m} ({n})" for m, n in sorted(magics.items())),
    ]
    if sizes:
        lines.append(f"File sizes: {min(sizes) // 1024} KB to {max(sizes) // 1024} KB")
    lines += ["",
              f"The strings below were found in at least {min_samples} of the {k} samples "
              "(ASCII and UTF-16) and in none of the clean reference files.", ""]
    kept, per_group = 0, {}
    for title, kinds, cap in GROUPS:
        items = [c for kd in kinds for c in grouped.get(kd, [])]
        items.sort(key=lambda c: (-c.get("count", 0), -len(c["value"]), c["value"]))
        items = items[:cap]
        per_group[title] = len(items)
        if not items:
            continue
        lines.append(f"{title}:")
        for c in items:
            enc = "/".join(c.get("enc") or [])
            lines.append(f"  {c['value']}    [{c.get('count')} of {k} samples, {enc}]")
        lines.append("")
        kept += len(items)
    stats = {"shared_total": info.get("shared_total"), "candidates": len(info.get("candidates")
                                                                         or []),
             "dropped_in_index": info.get("dropped_in_index"), "in_artifact": kept,
             "groups": per_group}
    return "\n".join(lines).rstrip() + "\n", stats

def cluster_artifacts(family: str) -> list[tuple[int, str]]:
    """[(n, path)] of artifacts/<family>_train_c<n>.txt (train-mode clusters)."""
    if not os.path.isdir(ARTIFACTS):
        return []
    found = []
    for name in os.listdir(ARTIFACTS):
        m = re.fullmatch(re.escape(safe_name(family)) + r"_train_c(\d+)\.txt", name)
        if m:
            found.append((int(m.group(1)), os.path.join(ARTIFACTS, name)))
    return sorted(found)

def report_artifact(family: str) -> Optional[str]:
    """eval/dataset/reports/<family>.txt (any case / separators), if present."""
    from intel.ti import same_family
    if not os.path.isdir(REPORTS):
        return None
    for name in sorted(os.listdir(REPORTS)):
        stem, ext = os.path.splitext(name)
        if ext.lower() in (".txt", ".log", ".md") and (
                stem.lower() == family.lower() or same_family(stem, family)):
            return os.path.join(REPORTS, name)
    return None
