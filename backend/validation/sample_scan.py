"""Test a rule against labelled malware samples (used from Phase 3B).

Same interface as benign_scan: a folder plus a manifest.json:
  {"files": [{"name": "abc.bin", "family": "LockBit", "sha256": "..."}, ...]}
scan_samples() returns per-family detection results. Samples are never
executed, only read by YARA.
"""
import json, os
from collections import defaultdict
from typing import Optional

import yara

SCAN_TIMEOUT = 10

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
    rules = yara.compile(source=rule_text)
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
