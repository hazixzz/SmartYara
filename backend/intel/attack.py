"""Evidence-based MITRE ATT&CK mapping for rule strings.

map_techniques() suggests techniques ONLY from the rule's own strings (APIs,
commands, registry keys, ransom-note text ...), each with the strings that
support it and a reason. validate() then checks every ID against the
official ATT&CK Enterprise data (downloaded by update_attack.py): unknown,
revoked or deprecated IDs are dropped and the current name and tactics are
used. family_profile() marks which of the techniques ATT&CK also lists for
the target family's Software entry; it never adds techniques.
"""
import json, os, re
from typing import Optional

INTEL_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(INTEL_DIR, "data")
STIX_PATH = os.path.join(DATA_DIR, "enterprise-attack.json")
INDEX_PATH = os.path.join(DATA_DIR, "attack_index.json")
ATTACK_MAP_PATH = os.path.join(os.path.dirname(INTEL_DIR), "rag", "attack_map.json")

# string kinds that are evidence on their own (besides the API/pattern map)
KIND_EVIDENCE = {
    "ransom_note_text": ("T1486", "the rule contains ransom-note text, so files are encrypted "
                                  "and held for ransom"),
    "mutex": None,
}

# ── The STIX index ───────────────────────────────────────────────────────────
def build_index(bundle: dict) -> dict:
    """Compact index of an ATT&CK STIX bundle: techniques by ID and software
    (malware/tools) by lower-case name and alias, with their technique IDs."""
    objects = bundle.get("objects", [])
    by_stix, techniques, software = {}, {}, {}
    for o in objects:
        ext = next((r for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        if o.get("type") == "attack-pattern":
            techniques[ext["external_id"]] = {
                "name": o.get("name"),
                "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])
                            if p.get("kill_chain_name") == "mitre-attack"],
                "revoked": bool(o.get("revoked")),
                "deprecated": bool(o.get("x_mitre_deprecated")),
                "url": ext.get("url"),
            }
            by_stix[o["id"]] = ext["external_id"]
        elif o.get("type") in ("malware", "tool"):
            if o.get("revoked") or o.get("x_mitre_deprecated"):
                continue
            software[o["id"]] = {"id": ext["external_id"], "name": o.get("name"),
                                 "aliases": o.get("x_mitre_aliases") or [],
                                 "techniques": set(), "url": ext.get("url")}
    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses" \
                and o.get("source_ref") in software and o.get("target_ref") in by_stix \
                and not o.get("revoked"):
            software[o["source_ref"]]["techniques"].add(by_stix[o["target_ref"]])
    names = {}
    for s in software.values():
        entry = dict(s, techniques=sorted(s["techniques"]))
        for n in [s["name"]] + s["aliases"]:
            names.setdefault(n.lower(), entry)
    return {"techniques": techniques, "software": names,
            "attack_version": next((o.get("x_mitre_version") for o in objects
                                    if o.get("type") == "x-mitre-collection"), None)}

_index_cache: dict[str, dict] = {}

INSTALL_COMMAND = "python intel/update_attack.py"
UNVERIFIED = "unverified (ATT&CK data not installed)"
MISSING_NOTE = (f"ATT&CK data not installed: technique IDs kept {UNVERIFIED.split(' ')[0]}, "
                f"not checked (install it with: {INSTALL_COMMAND})")
_missing_logged = [False]

def load_index(path: str = INDEX_PATH) -> Optional[dict]:
    """The index, or None if update_attack.py hasn't been run yet (or the
    file can't be read: a half-finished download counts as not installed)."""
    if path in _index_cache:
        return _index_cache[path]
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            _index_cache[path] = json.load(f)
    except (OSError, ValueError):
        return None
    return _index_cache[path]

def data_installed(index: Optional[dict]) -> bool:
    """Real ATT&CK data: an index with techniques. Missing, unreadable or
    empty data is "not installed": IDs are then kept, never dropped."""
    return bool(index) and bool(index.get("techniques"))

def _log_missing_once():
    if not _missing_logged[0]:
        _missing_logged[0] = True
        print(f"[attack] {MISSING_NOTE}", flush=True)

# ── Mapping from evidence ────────────────────────────────────────────────────
_attack_map = None

def _load_map() -> dict:
    global _attack_map
    if _attack_map is None:
        with open(ATTACK_MAP_PATH, encoding="utf-8") as f:
            _attack_map = json.load(f)
    return _attack_map

def map_techniques(strings: list[dict]) -> list[dict]:
    """Techniques supported by the given rule strings. Each string is
    {"id", "value", "kind"}. Returns [{"id", "name", "evidence": [{"string_id",
    "value"}], "reason"}]: every technique has at least one supporting string."""
    amap = _load_map()
    found: dict[str, dict] = {}

    def add(tid, name, s, reason):
        t = found.setdefault(tid, {"id": tid, "name": name, "evidence": [], "reasons": []})
        if s["id"] not in [e["string_id"] for e in t["evidence"]]:
            t["evidence"].append({"string_id": s["id"], "value": s["value"]})
        if reason not in t["reasons"]:
            t["reasons"].append(reason)

    for s in strings:
        value = str(s.get("value", ""))
        for api, (tid, name) in amap["apis"].items():
            if re.search(rf"\b{re.escape(api)}(?:A|W)?\b", value, re.I):
                add(tid, name, s, f"uses the API {api}")
        for entry in amap["strings"]:
            if re.search(entry["pattern"], value, re.I):
                add(entry["id"], entry["name"], s, f"contains {value[:60]!r}")
        rule = KIND_EVIDENCE.get(s.get("kind"))
        if rule:
            add(rule[0], None, s, rule[1])
    return [{"id": t["id"], "name": t["name"], "evidence": t["evidence"],
             "reason": "; ".join(t["reasons"])} for t in sorted(found.values(),
                                                               key=lambda t: t["id"])]

def validate(techniques: list[dict], index: Optional[dict]) -> tuple[list[dict], list[str]]:
    """Keep only current ATT&CK techniques; use the official name and tactics.
    Without ATT&CK data (missing, unreadable or empty index) every
    evidence-backed technique is KEPT, marked validated=False and
    verification="unverified (ATT&CK data not installed)"; IDs are dropped
    only when the data is present and the ID is unknown, revoked or
    deprecated."""
    notes, kept = [], []
    if not data_installed(index):
        _log_missing_once()
        notes.append(MISSING_NOTE)
        return [dict(t, tactics=[], validated=False, verification=UNVERIFIED)
                for t in techniques], notes
    for t in techniques:
        entry = index["techniques"].get(t["id"])
        if not entry:
            notes.append(f"dropped {t['id']}: not an ATT&CK Enterprise technique")
            continue
        if entry["revoked"] or entry["deprecated"]:
            notes.append(f"dropped {t['id']}: {'revoked' if entry['revoked'] else 'deprecated'} "
                         f"in ATT&CK")
            continue
        kept.append(dict(t, name=entry["name"], tactics=entry["tactics"], url=entry.get("url"),
                         validated=True,
                         verification=f"ATT&CK {index.get('attack_version') or ''}".strip()))
    return kept, notes

def find_software(index: Optional[dict], family: Optional[str]) -> Optional[dict]:
    """The ATT&CK Software entry for a family name ("LockBit 2.0" -> S...)."""
    if not index or not family:
        return None
    from intel.ti import family_key, same_family
    exact = index["software"].get(family.lower())
    if exact:
        return exact
    candidates = [s for n, s in index["software"].items() if same_family(n, family)]
    if not candidates:
        return None
    key = family_key(family)
    # prefer the closest name, e.g. "LockBit 2.0" over "LockBit 3.0" for "lockbit 2.0"
    candidates.sort(key=lambda s: (family.lower() not in s["name"].lower(),
                                   s["name"].lower() != key, len(s["name"])))
    return candidates[0]

def family_profile(techniques: list[dict], index: Optional[dict],
                   family: Optional[str]) -> tuple[list[dict], Optional[dict]]:
    """Mark in_family_profile on each technique (it or its parent technique is
    listed for the family in ATT&CK). Never adds techniques."""
    software = find_software(index, family)
    listed = set(software["techniques"]) if software else set()
    marked = []
    for t in techniques:
        parent = t["id"].split(".")[0]
        marked.append(dict(t, in_family_profile=bool(software) and (
            t["id"] in listed or parent in listed or
            any(x.split(".")[0] == parent for x in listed))))
    info = {"id": software["id"], "name": software["name"], "url": software.get("url"),
            "techniques_listed": len(listed)} if software else None
    return marked, info

def mitre_mapping(strings: list[dict], *, family: Optional[str] = None,
                  index: Optional[dict] = None, index_path: str = INDEX_PATH) -> dict:
    """The whole pipeline: map -> validate -> mark the family profile.
    These are the DETECTED techniques: their evidence is in the rule."""
    index = index if index is not None else load_index(index_path)
    techniques, notes = validate(map_techniques(strings), index)
    techniques, software = family_profile(techniques, index, family)
    return {"techniques": techniques, "family_software": software, "notes": notes,
            "attack_version": index.get("attack_version") if index else None}

MAX_EVIDENCE_LINE = 100

def observed_behaviours(artifact_text: str, indicators: Optional[list[dict]] = None, *,
                        exclude_ids=(), family: Optional[str] = None,
                        index: Optional[dict] = None, index_path: str = INDEX_PATH) -> dict:
    """Techniques whose evidence is in the artifact (its lines and extracted
    indicators) but NOT in the rule, e.g. API calls that were dropped because
    clean software uses them too. Shown to the analyst and in the rationale,
    never written into the rule's meta. Same mapping and STIX validation as
    the detected techniques."""
    from intel.classify import NOTE_WORDS, classify_string
    pseudo = []
    for n, line in enumerate((artifact_text or "").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        kind = classify_string(line)
        if kind == "ransom_note_text" and \
                sum(1 for w in NOTE_WORDS if w in line.lower()) < 2:
            # "Tags: lockbit, ransomware" is the analyst's prose, not note text
            kind = "generic_text"
        pseudo.append({"id": f"line {n}", "value": line[:MAX_EVIDENCE_LINE * 3], "kind": kind})
    for ind in indicators or []:
        value = str(ind.get("value", ""))
        pseudo.append({"id": "indicator", "value": value, "kind": classify_string(value)})
    index = index if index is not None else load_index(index_path)
    excluded = set(exclude_ids)
    found = [t for t in map_techniques(pseudo) if t["id"] not in excluded]
    for t in found:   # evidence lines can be long: keep them readable
        t["evidence"] = [dict(e, value=e["value"][:MAX_EVIDENCE_LINE]) for e in t["evidence"][:5]]
    techniques, notes = validate(found, index)
    techniques, _ = family_profile(techniques, index, family)
    return {"techniques": techniques, "notes": notes}
