"""Test a rule against labelled malware samples (Phase 3D).

Two ways:
  scan_samples(rule_text, folder)    a local folder of files + manifest.json
                                     (kept for small tests; no real samples)
  dataset_test(rule_text, family)    the labelled dataset in the Kali lab VM:
                                     the family's samples, every other
                                     family's samples and the clean set
                                     (Windows + Linux), scanned over SSH by
                                     eval/dataset/kali_tool.py

Samples never leave the Kali VM and are never executed. compute_metrics()
and dataset_status() are shared with eval/dataset/run_dataset_eval.py.

Environment 1: Kali analysis lab (environment key 'kali-lab').
Checklist row "Tested in Environment 1: Kali analysis lab":
  pass  recall >= DATASET_MIN_RECALL (default 0.7), 0 FP on clean files and
        0 FP on other families
  warn  not run, no samples for the family, recall below the threshold, or
        matches on other families' samples
  fail  any match on a clean file
"""
import json, os, re, time, uuid
from collections import defaultdict
from typing import Optional

import yara

from yara_safe import INCLUDE_MESSAGE, has_include, safe_compile

SCAN_TIMEOUT = 10
DATASET_MIN_RECALL = float(os.getenv("DATASET_MIN_RECALL", "0.7"))
CLEAN_SETS = ["clean:windows", "clean:linux"]
LABELS_CACHE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "eval", "dataset", "cache", "labels.json")

# ── local folder (small tests) ───────────────────────────────────────────────
def load_manifest(folder: str) -> list[dict]:
    path = os.path.join(folder, "manifest.json")
    if not os.path.exists(path):
        return [{"name": n, "family": None} for n in sorted(os.listdir(folder))
                if os.path.isfile(os.path.join(folder, n))]
    with open(path, encoding="utf-8") as f:
        return json.load(f).get("files", [])

def scan_samples(rule_text: str, folder: str, target_family: Optional[str] = None) -> dict:
    """{"files_scanned", "by_family": {family: {"total", "detected"}},
    "detected": [...], "missed": [...], "target_family_recall"}"""
    from intel.ti import same_family
    rules = safe_compile(source=rule_text)
    by_family = defaultdict(lambda: {"total": 0, "detected": 0})
    detected, missed, scanned = [], [], 0
    for entry in load_manifest(folder):
        path = os.path.join(folder, entry["name"])
        if not os.path.exists(path):
            continue
        try:
            hit = bool(rules.match(filepath=path, timeout=SCAN_TIMEOUT))
        except yara.Error:
            continue
        scanned += 1
        family = entry.get("family") or "unlabelled"
        by_family[family]["total"] += 1
        if hit:
            by_family[family]["detected"] += 1
            detected.append(entry["name"])
        else:
            missed.append(entry["name"])
    recall = None
    if target_family:
        fams = [f for f in by_family if same_family(f, target_family)]
        total = sum(by_family[f]["total"] for f in fams)
        recall = (sum(by_family[f]["detected"] for f in fams) / total) if total else None
    return {"files_scanned": scanned, "by_family": dict(by_family), "detected": detected,
            "missed": missed, "target_family_recall": recall}

# ── metrics (shared with the dataset evaluation) ─────────────────────────────
def rule_names(rule_text: str) -> list[str]:
    return re.findall(r"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)", rule_text or "",
                      re.M)

def compute_metrics(hits: list[dict], *, positives: list[str], others: list[str],
                    n_clean: int, ns: Optional[str] = None,
                    detect_rules: Optional[list[str]] = None) -> dict:
    """hits: scan hits [{"set", "file", "ns", "rule", "strings"}].
    positives: sample ids of the target family that should match (e.g. the
    test samples). others: sample ids of OTHER families. n_clean: clean files
    scanned. detect_rules: the rule names whose match counts as a detection
    (e.g. only the main rule); None = any rule in the namespace. Any rule in
    the namespace matching a clean file or another family is a false positive."""
    pos, oth = set(positives), set(others)
    mine = [h for h in hits if ns is None or h["ns"] == ns]
    det = [h for h in mine if detect_rules is None or h["rule"] in detect_rules]
    tp_files = {h["file"] for h in det if h["file"] in pos}
    fp_other_files = {h["file"] for h in mine if h["file"] in oth}
    fp_clean_files = sorted({h["file"] for h in mine if h["set"].startswith("clean:")})
    strings_tp = defaultdict(set)
    for h in det:
        if h["file"] in pos:
            for s in h.get("strings") or []:
                strings_tp[f"{h['rule']}:{s}"].add(h["file"])
    strings_fp = defaultdict(int)
    for h in mine:
        if h["file"] in oth or h["set"].startswith("clean:"):
            for s in h.get("strings") or []:
                strings_fp[f"{h['rule']}:{s}"] += 1
    tp, fp = len(tp_files), len(fp_other_files) + len(fp_clean_files)
    return {"n_positive": len(pos), "n_other": len(oth), "n_clean": n_clean,
            "tp": tp, "fn": len(pos) - tp,
            "recall": round(tp / len(pos), 4) if pos else None,
            "fp_other": len(fp_other_files), "fp_clean": len(fp_clean_files),
            "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
            # false-positive RATES: share of the clean files / other-family samples matched
            "fpr_clean": round(len(fp_clean_files) / n_clean, 5) if n_clean else None,
            "fpr_other": round(len(fp_other_files) / len(oth), 5) if oth else None,
            "fp_clean_files": fp_clean_files[:10],
            "strings_tp": {k: len(v) for k, v in strings_tp.items()},
            "strings_fp": dict(strings_fp)}

def dataset_status(m: dict, family: Optional[str], min_recall: float = DATASET_MIN_RECALL
                   ) -> tuple[str, str]:
    """(pass|warn|fail, reason) for the checklist row."""
    if not m or not m.get("n_positive"):
        return "warn", f"no samples for {family or 'this family'} in the labelled dataset"
    recall = m["recall"] or 0.0
    prec = f"precision {m['precision']:.0%}, " if m.get("precision") is not None else ""
    fpr = (f" (FPR {100 * m['fpr_clean']:.2f}% clean, {100 * m['fpr_other']:.2f}% other)"
           if m.get("fpr_clean") is not None and m.get("fpr_other") is not None else "")
    summary = (f"recall {recall:.0%} ({m['tp']}/{m['n_positive']} {family} samples), {prec}"
               f"{m['fp_clean']} of {m['n_clean']} clean files, "
               f"{m['fp_other']} of {m['n_other']} other-family samples{fpr}")
    if m["fp_clean"]:
        return "fail", "matches clean files: " + summary
    if recall >= min_recall and not m["fp_other"]:
        return "pass", summary
    if recall < min_recall:
        return "warn", f"recall below {min_recall:.0%}: " + summary
    return "warn", "matches other families' samples: " + summary

MIN_CLEAN_FOR_LOW = 1000     # clean files a "low (tested)" FP risk needs

def measured_fp_risk(m: dict) -> tuple[str, str]:
    """FP risk from a MEASURED false-positive rate (dataset or lab test):
      low     0 clean-file matches over >= 1,000 clean files and 0 other-family matches
      medium  0 clean-file matches, but fewer clean files or some other-family matches
      high    any clean-file match"""
    n_clean, fp_clean, fp_other = m.get("n_clean") or 0, m.get("fp_clean") or 0, m.get("fp_other") or 0
    rate = (f"{fp_clean} of {n_clean} clean files ({100 * (m.get('fpr_clean') or 0):.2f}%), "
            f"{fp_other} of {m.get('n_other') or 0} other-family samples "
            f"({100 * (m.get('fpr_other') or 0):.2f}%)")
    if fp_clean:
        return "high", f"tested: matches {rate}"
    if n_clean >= MIN_CLEAN_FOR_LOW and not fp_other:
        return "low", f"tested: matches {rate}"
    why = (f"fewer than {MIN_CLEAN_FOR_LOW} clean files tested" if n_clean < MIN_CLEAN_FOR_LOW
           else "matches other families' samples")
    return "medium", f"tested ({why}): matches {rate}"

def fp_risk_label(level: Optional[str], basis: Optional[str]) -> str:
    """e.g. "low (estimated)" / "low (tested)"."""
    return f"{level} ({basis or 'estimated'})" if level else ""

# ── the labelled dataset on Kali ─────────────────────────────────────────────
def dataset_families(manifest: list[dict]) -> dict[str, list[str]]:
    fams = defaultdict(list)
    for r in manifest:
        fams[r["family"]].append(r["sha256"])
    return dict(fams)

def match_family(family: Optional[str], families: list[str]) -> Optional[str]:
    from intel.ti import same_family
    if not family:
        return None
    for f in families:
        if f.lower() == family.lower():
            return f
    return next((f for f in families if same_family(f, family)), None)

def load_labels(path: str = LABELS_CACHE) -> dict:
    """{sha256: {"family", "confirmed"}} from build_dataset.py --label-check."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f).get("samples", {})
    except (OSError, ValueError):
        return {}

def dataset_test(rule_text: str, family: Optional[str], cfg=None,
                 min_recall: float = DATASET_MIN_RECALL) -> dict:
    """Scan a rule on Kali against the family's samples, every other family's
    samples and the clean set. The main (first) rule counts as detection;
    any rule matching a clean file or another family counts as a false
    positive. Raises kali.LabError (e.g. KaliUnreachable) on lab problems."""
    from validation import kali
    from validation.environments import KALI_LAB
    if has_include(rule_text):
        # the yara command line on Kali has no switch to turn includes off
        raise ValueError(INCLUDE_MESSAGE)
    cfg = cfg or kali.LabConfig.from_env()
    started = time.time()
    manifest = kali.tool(cfg, "manifest", timeout=120)["rows"]
    fams = dataset_families(manifest)
    target = match_family(family, list(fams))
    names = rule_names(rule_text)
    report = {"environment": KALI_LAB, "family": family, "dataset_family": target,
              "families": {f: len(v) for f, v in fams.items()}, "main_rule": names[:1],
              "min_recall": min_recall}
    if not target:
        status, reason = dataset_status({}, family, min_recall)
        return {**report, "status": status, "reason": reason, "metrics": None,
                "seconds": round(time.time() - started, 1)}
    remote = f"{cfg.dataset_dir}/rules/app/{uuid.uuid4().hex}.yar"
    kali.put_text(cfg, remote, rule_text)
    try:
        scan = kali.tool(cfg, "scan", {"rules": [{"ns": "r", "path": remote}],
                                       "families": "all", "clean": CLEAN_SETS,
                                       "with_strings": True}, timeout=3600)
    finally:
        try:
            kali.run(cfg, f"rm -f {remote}", timeout=60)
        except kali.LabError:
            pass
    if scan.get("bad_rules"):
        return {**report, "status": "fail", "metrics": None,
                "reason": "the rule does not compile with YARA on Kali: "
                          + scan["bad_rules"][0]["error"][:200],
                "seconds": round(time.time() - started, 1)}
    n_clean = sum(n for s, n in scan["files"].items() if s.startswith("clean:"))
    others = [s for f, v in fams.items() if f != target for s in v]
    m = compute_metrics(scan["hits"], positives=fams[target], others=others, n_clean=n_clean,
                        ns="r", detect_rules=names[:1])
    labels = load_labels()
    if labels:
        conf = [s for s in fams[target] if (labels.get(s) or {}).get("confirmed")]
        if conf:
            mc = compute_metrics(scan["hits"], positives=conf, others=others, n_clean=n_clean,
                                 ns="r", detect_rules=names[:1])
            report["confirmed_only"] = {"n_positive": mc["n_positive"], "tp": mc["tp"],
                                        "recall": mc["recall"]}
    status, reason = dataset_status(m, target, min_recall)
    return {**report, "status": status, "reason": reason, "metrics": m,
            "seconds": round(time.time() - started, 1)}
