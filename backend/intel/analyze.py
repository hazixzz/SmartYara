"""Strength analysis of any YARA rule text (generated, edited, template).

analyze_rule() is the one entry point reused by the app (after generation,
after an analyst's edit, on "refresh intel"), the evaluation and later the
automated checklist (3A). For every string it reports the kind, tier,
threat-intel verdict (with sources) and benign hits; for the rule the target
family (with evidence), target type, evidence-based ATT&CK mapping,
confidence, FP risk and the benign-scan result.

resolve_family() decides the target family from the model, RAG and threat
intel, and says when they disagree.
"""
from collections import Counter
from typing import Optional

import rule_builder as rb
from intel import attack
from intel.classify import classify_string, tier_for
from intel.filetype import detect_target_type, guard_in_condition
from intel.ti import TIConfig, family_key, lookup_strings, same_family
from validation.benign_scan import BenignCorpus

def resolve_family(llm_family: Optional[str], rag_sources: Optional[list[dict]] = None,
                   ti_verdicts: Optional[dict] = None) -> dict:
    """{"name", "evidence": [{"source", "family", "detail"}], "conflict"}.
    The model's suggestion wins if given; otherwise the most common family
    named by threat intel (then RAG). Disagreement is reported, not hidden."""
    evidence = []
    if llm_family and not family_key(llm_family):
        # "Infostealer", "RAT": a category, not a family to verify against
        evidence.append({"source": "llm", "family": llm_family,
                         "detail": "a malware category, not a specific family"})
        llm_family = None
    elif llm_family:
        evidence.append({"source": "llm", "family": llm_family,
                         "detail": "named by the model from the artifact"})
    for s in rag_sources or []:
        if s.get("family"):
            evidence.append({"source": "rag", "family": s["family"],
                             "detail": f"knowledge-base rule {s.get('name')}"})
    for value, v in (ti_verdicts or {}).items():
        if v.get("verdict") == "known_benign":   # abused legitimate service
            continue
        for src in v.get("sources", []):
            for fam in src.get("families", []):
                if family_key(fam):
                    evidence.append({"source": src["provider"], "family": fam,
                                     "detail": f"{value[:60]} ({src.get('reference') or ''})"})
    name = llm_family
    named = [e for e in evidence if family_key(e["family"])]
    if not name:
        ti = [e["family"] for e in named if e["source"] not in ("llm", "rag")]
        votes = Counter(family_key(f) for f in ti) or Counter(
            family_key(e["family"]) for e in named)
        if votes:
            top = votes.most_common(1)[0][0]
            name = next(e["family"] for e in named if family_key(e["family"]) == top)
    keys = {family_key(e["family"]) for e in named}
    conflict = None
    if name and any(not same_family(e["family"], name) for e in named):
        others = sorted({e["family"] for e in named if not same_family(e["family"], name)})
        conflict = f"sources disagree: {name} vs {', '.join(others[:4])}"
    elif len(keys) > 1 and not name:
        conflict = "sources name different families"
    return {"name": name, "evidence": evidence, "conflict": conflict}

def parse_rules(rule_text: str) -> list[dict]:
    """[{"name", "condition", "strings": [{"id", "value", "type"}]}] via plyara."""
    import plyara
    out = []
    for r in plyara.Plyara().parse_string(rule_text):
        strings = []
        for s in r.get("strings") or []:
            value = s.get("value", "")
            if s.get("type") == "text" and "\\" in value:
                value = value.encode("utf-8").decode("unicode_escape", "ignore")
            strings.append({"id": s["name"].lstrip("$"), "value": value,
                            "type": {"byte": "hex", "regex": "regex"}.get(s.get("type"), "text")})
        condition = " ".join(r.get("condition_terms") or [])
        out.append({"name": r["rule_name"], "condition": condition, "strings": strings})
    return out

async def analyze_rule(rule_text: str, *, artifact_text: str = "",
                       target_family: Optional[str] = None,
                       family_evidence: Optional[list] = None,
                       ti_config: Optional[TIConfig] = None, ti_mode: str = "cache",
                       ti_budget: Optional[float] = None,
                       corpus: Optional[BenignCorpus] = None,
                       attack_index: Optional[dict] = None,
                       benign_scan: bool = True) -> dict:
    """ti_mode: "cache" (cached results only, no network), "network"
    (cache, then providers), "refresh" (ignore the cache), "off"."""
    rules = parse_rules(rule_text)
    values = [s["value"] for r in rules for s in r["strings"] if s["type"] == "text"]
    kinds = {v: classify_string(v) for v in values}

    verdicts = {}
    if ti_config and ti_mode != "off":
        verdicts = await lookup_strings(values, ti_config, target_family=target_family,
                                        use_cache=ti_mode != "refresh", kinds=kinds,
                                        budget=ti_budget, cache_only=ti_mode == "cache")
    hits = corpus.string_hits(values) if corpus and corpus.available else {}

    strings, blocks, ti_pending = [], [], False
    for r in rules:
        block = []
        for s in r["strings"]:
            kind = kinds.get(s["value"], "generic_text") if s["type"] == "text" else "generic_text"
            v = verdicts.get(s["value"])
            ti_pending = ti_pending or bool(v and v.get("pending"))
            tier, why = tier_for(s["value"], kind, ti_verdict=(v or {}).get("verdict", "unknown"),
                                 benign_hits=hits.get(s["value"], 0))
            block.append({"rule": r["name"], "id": s["id"], "value": s["value"],
                          "string_type": s["type"], "kind": kind, "tier": tier,
                          "tier_reason": why, "benign_hits": hits.get(s["value"], 0),
                          "ti": v})
        ids = [s["id"] for s in block]
        guard_type = guard_in_condition(r["condition"])
        detected = detect_target_type(block, artifact_text)
        ttype = guard_type if guard_type != "unknown" else (
            "ransom_note" if detected["type"] == "ransom_note" else detected["type"])
        counts = Counter(s["tier"] for s in block)
        confidence = ("high" if counts["strong"] else "medium" if counts["medium"] else "low")
        has_guard = guard_type != "unknown" or "filesize" in r["condition"]
        fp, fp_reason = rb.fp_risk_for(block, confidence, "guard" if has_guard else "",
                                       r["condition"])
        weak_ids = [s["id"] for s in block if s["tier"] == "weak"]
        if weak_ids and rb.fires_with_only(r["condition"], ids, weak_ids):
            fp, fp_reason = "high", "the condition can match on weak strings alone"
        check = rb.analyze_condition(r["condition"], ids)
        blocks.append({"name": r["name"], "target_type": ttype,
                       "target_type_reason": (f"{ttype}: from the condition's magic-byte check"
                                              if guard_type != "unknown" else detected["reason"]),
                       "condition": r["condition"], "confidence": confidence,
                       "fp_risk": fp, "fp_risk_reason": fp_reason,
                       "n_required": check["n_required"],
                       "counts": {t: counts.get(t, 0) for t in ("strong", "medium", "weak")}})
        strings += block

    mitre = attack.mitre_mapping([{"id": f"{s['rule']}:{s['id']}", "value": s["value"],
                                   "kind": s["kind"]} for s in strings],
                                 family=target_family, index=attack_index)
    scan = corpus.scan_rule(rule_text) if (benign_scan and corpus and corpus.available) else \
        {"available": False, "files_scanned": 0, "hits": []}
    worst = max(blocks, key=lambda b: rb.FP_ORDER[b["fp_risk"]]) if blocks else None
    fp, fp_reason = (worst["fp_risk"], worst["fp_risk_reason"]) if worst else ("high", "no rule")
    if scan.get("hits"):
        fp, fp_reason = "high", f"matches {len(scan['hits'])} clean file(s)"
    elif not scan.get("available"):
        fp_reason += "; not tested on clean files (no benign corpus)"
    return {
        "strings": strings,
        "blocks": blocks,
        "target_family": {"name": target_family, "evidence": family_evidence or []},
        "target_type": " + ".join(b["target_type"] for b in blocks),
        "target_type_reason": "; ".join(b["target_type_reason"] for b in blocks),
        "confidence": blocks[0]["confidence"] if blocks else "low",
        "fp_risk": fp, "fp_risk_reason": fp_reason,
        "mitre": mitre["techniques"], "mitre_notes": mitre["notes"],
        "family_software": mitre["family_software"],
        "benign_scan": scan,
        "ti_pending": ti_pending,
        "ti_mode": ti_mode,
    }
