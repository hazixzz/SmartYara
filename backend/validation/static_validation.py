"""Static validation (inside SmartYARA). Not an environment: the
environments are test VMs (see validation/environments.py).

run_static() checks one rule version (all the YARA rules in it, e.g. a binary
rule and its companion ransom-note rule) and returns a structured report:

  {"environment": "static", "overall": "pass" | "warn" | "fail",
   "checks": [{"id", "name", "status", "reason", "details"}],
   "rules":  [{"name", "label", "target_type", "status", "checks": [...]}],
   "confidence": {"level", "reason"}, "checklist": [...]}

Statuses: pass / warn / fail, and info (shown, never counted). It reuses
the Phase 2C analysis (intel.analyze.analyze_rule output: tiers, threat
intel, benign scan, ATT&CK) instead of recomputing it.

checklist_rows() turns a report into the analyst's automated review
checklist. Two rows come from the test environments:
  "Tested in Environment 1: Kali analysis lab"   the latest labelled-dataset
      test of this exact rule text (environment 'kali-lab'), passed in as
      `kali_lab`
  "Tested in Environment 2: Ubuntu SIEM (Wazuh)" the latest deploy-and-alert
      test of this exact rule text (environment 'ubuntu-siem',
      validation.ubuntu_siem.test_rule), passed in as `siem`
Both also feed the confidence.
"""
import re
from typing import Optional

import rule_builder as rb
from intel.classify import brittle_reason
from intel.confidence import calibrate
from intel.filetype import TYPE_GUARDS, guard_in_condition, type_label
from validation.environments import (ROW_KALI_LAB, ROW_LABELS, ROW_UBUNTU_SIEM, STATIC)
from yara_safe import INCLUDE_MESSAGE, clean_error, has_include, safe_compile, yara_x_compiler

REQUIRED_META = ("description", "author", "date", "generated_by", "threat_level",
                 "target_type", "confidence")
STATUS_ORDER = {"pass": 0, "info": 0, "warn": 1, "fail": 2}
YARA_X_VERSION = "1.23.0"   # pinned in requirements.txt

def worst(statuses) -> str:
    statuses = [s for s in statuses if s != "info"] or ["pass"]
    return max(statuses, key=lambda s: STATUS_ORDER[s])

def _check(cid, name, status, reason, details=None) -> dict:
    return {"id": cid, "name": name, "status": status, "reason": reason,
            "details": details or {}}

# ── Reading the rule text ────────────────────────────────────────────────────
_RULE_START = re.compile(r"(?m)^[ \t]*(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)")
_IMPORT = re.compile(r'(?m)^[ \t]*import\s+"[^"]+"\s*$')

def split_rules(rule_text: str) -> list[tuple[str, str]]:
    """[(name, standalone text)] for each rule, imports repeated in each."""
    imports = "\n".join(m.group(0).strip() for m in _IMPORT.finditer(rule_text or ""))
    starts = list(_RULE_START.finditer(rule_text or ""))
    out = []
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(rule_text)
        body = rule_text[m.start():end].strip()
        out.append((m.group(1), (imports + "\n\n" + body).strip() if imports else body))
    return out

def rule_meta(text: str) -> dict:
    meta = {}
    m = re.search(r"(?s)\bmeta\s*:(.*?)(?:\bstrings\s*:|\bcondition\s*:)", text)
    for k, v in re.findall(r'(?m)^\s*(\w+)\s*=\s*"((?:\\.|[^"\\])*)"', m.group(1) if m else ""):
        meta[k] = v
    for k, v in re.findall(r"(?m)^\s*(\w+)\s*=\s*(\d+|true|false)\s*$", m.group(1) if m else ""):
        meta[k] = v
    return meta

def strip_type_guards(rule_text: str) -> str:
    """The rule without its magic-byte/file-size checks, so it can be tried on
    the text report (the real target is the malware file, not the report)."""
    text = rule_text
    for guard in sorted(TYPE_GUARDS.values(), key=len, reverse=True):
        if guard:
            text = text.replace(f"{guard} and ", "")
    text = re.sub(r"\bfilesize\s*<\s*\d+\s*[KM]B\s+and\s+", "", text)
    return text

# ── Compiling ────────────────────────────────────────────────────────────────
def compile_yara_python(text: str) -> tuple[str, str]:
    try:
        import yara
    except ImportError:
        return "warn", "yara-python is not installed"
    try:
        safe_compile(source=text)
        return "pass", "compiles with yara-python"
    except Exception as e:
        return "fail", f"yara-python: {clean_error(e)}"

def compile_yara_x(text: str) -> tuple[str, str, list]:
    try:
        import yara_x
    except ImportError:
        return "warn", (f"YARA-X is not installed (pip install yara-x=={YARA_X_VERSION}); "
                        f"compatibility with YARA-X not checked"), []
    try:
        if has_include(text):
            raise ValueError(INCLUDE_MESSAGE)
        compiler = yara_x_compiler()       # includes switched off
        compiler.add_source(text)
        compiler.build()
        warnings = [str(w.get("title") if isinstance(w, dict) else w)
                    for w in (compiler.warnings() or [])]
    except Exception as e:
        return "fail", f"YARA-X: {str(e).splitlines()[0]}", []
    if warnings:
        return "warn", f"compiles with YARA-X, with {len(warnings)} warning(s)", warnings
    return "pass", "compiles with YARA-X", []

# ── One rule ─────────────────────────────────────────────────────────────────
def _condition_check(block: dict, strings: list[dict]) -> dict:
    ids = [s["id"] for s in strings]
    tiers = {s["id"]: s["tier"] for s in strings}
    weak = [i for i in ids if tiers[i] == "weak"]
    medium = [i for i in ids if tiers[i] == "medium"]
    cond = block["condition"]
    check = rb.analyze_condition(cond, ids)
    problems, warns = [], []
    if not check["parsed"]:
        warns.append(f"the condition could not be analysed ({check['error']})")
    else:
        if check["has_true"]:
            problems.append("uses `true`, so it always matches")
        if check["n_required"] == 0:
            problems.append("can match with no strings (e.g. a lone file-type check)")
        if weak and rb.fires_with_only(cond, ids, weak):
            problems.append("can match on weak strings alone")
        elif any(rb.fires_with_only(cond, ids, weak + [m]) for m in medium) \
                and not any(tiers[i] == "strong" for i in ids):
            problems.append("can match with only weak strings and 1 medium string "
                            "(the policy needs 1 strong or 2 medium)")
        if len(ids) >= 2 and (check["n_required"] or 0) < 2:
            problems.append(f"can match with only {check['n_required']} string")
        if len(ids) == 1:
            warns.append("the rule has a single string")
        if rb.is_over_strict(check["n_required"], len(ids)):
            warns.append(f"needs {check['n_required']} of {len(ids)} strings: small variants "
                         f"will be missed")
    status = "fail" if problems else "warn" if warns else "pass"
    reason = "; ".join(problems + warns) or (
        f"needs {check['n_required']} string(s) to match; common (weak) strings can't "
        f"match on their own")
    return _check("condition", "Condition strength", status, reason,
                  {"condition": cond, "n_required": check["n_required"],
                   "tiers": {t: sum(1 for i in ids if tiers[i] == t)
                             for t in ("strong", "medium", "weak")}})

def _file_type_check(block: dict, meta: dict) -> dict:
    ttype = block.get("target_type") or "unknown"
    guard_type = guard_in_condition(block["condition"])
    reason = block.get("target_type_reason") or ""
    expected_magic = ttype in ("windows_pe", "linux_elf")
    if meta.get("target_type") and meta["target_type"] != ttype \
            and guard_type != "unknown" and meta["target_type"] != guard_type:
        return _check("file_type", "File-type targeting", "fail",
                      f"meta says {meta['target_type']} but the condition checks for "
                      f"{guard_type}", {"target_type": ttype})
    if expected_magic and guard_type != ttype:
        stated = meta.get("target_type") == ttype
        # the rule's own meta claims the type: the missing check is an error;
        # SmartYARA only guessed it (e.g. a hand-written rule): a warning
        return _check("file_type", "File-type targeting", "fail" if stated else "warn",
                      f"target is {type_label(ttype)}"
                      + (" (from the rule's meta)" if stated else " (guessed from the strings)")
                      + " but the condition doesn't check the file's type (its first bytes)",
                      {"target_type": ttype})
    if not expected_magic and guard_type != "unknown":
        return _check("file_type", "File-type targeting", "fail",
                      f"target is {type_label(ttype)}, which has no fixed first bytes, but "
                      f"the condition checks for {type_label(guard_type)}",
                      {"target_type": ttype})
    if ttype == "unknown":
        return _check("file_type", "File-type targeting", "warn",
                      "no file type decided, so the rule has no file-type check and can "
                      "match any file", {"target_type": ttype, "reason": reason})
    if not expected_magic and "filesize" not in block["condition"]:
        return _check("file_type", "File-type targeting", "warn",
                      f"target is {type_label(ttype)} but the condition has no file-size limit",
                      {"target_type": ttype})
    return _check("file_type", "File-type targeting", "pass",
                  f"{type_label(ttype)}, and the condition checks for it"
                  + (f" ({reason})" if reason else ""), {"target_type": ttype})

def _robustness_check(block: dict, strings: list[dict]) -> dict:
    ids = [s["id"] for s in strings]
    n_sm = sum(1 for s in strings if s["tier"] in ("strong", "medium"))
    mandatory = []
    try:
        tree = rb._Parser(block["condition"]).parse()
        everything = set(ids)
        mandatory = [i for i in ids if not rb._evaluate(tree, everything - {i}, ids)]
    except rb.ConditionError:
        pass
    warns = []
    if n_sm < 3:
        warns.append(f"only {n_sm} strong/medium string(s) (3 or more make the rule robust)")
    if mandatory and len(ids) > 1:
        names = ", ".join("$" + i for i in mandatory)
        warns.append(f"{names} must always match: a variant that changes "
                     f"{'that IOC' if len(mandatory) == 1 else 'any of them'} is missed")
    return _check("robustness", "Robustness to variants", "warn" if warns else "pass",
                  "; ".join(warns) or f"{n_sm} strong/medium strings and no single required "
                                      f"IOC", {"n_strong_medium": n_sm,
                                               "required_alone": mandatory})

def _lint_items(name: str, text: str, meta: dict, block: dict, strings: list[dict],
                family: Optional[str], artifact_text: str) -> list[dict]:
    items = []
    generic = re.sub(r"[_0-9]", "", name).lower() in rb.GENERIC_RULE_NAMES or len(name) < 3
    items.append(_check("name", "Descriptive rule name", "warn" if generic else "pass",
                        f"{name!r} is generic" if generic else f"{name!r}"))
    required = list(REQUIRED_META) + (["malware_family"] if family else [])
    missing = [k for k in required if not str(meta.get(k, "")).strip()]
    items.append(_check("meta", "Required meta", "warn" if missing else "pass",
                        f"the rule's meta section is missing: {', '.join(missing)}" if missing
                        else "all required meta present",
                        {"missing": missing}))
    literals = re.findall(r'(?m)^\s*\$(\w*)\s*=\s*(.+?)\s*$', text)
    seen, dupes = {}, []
    for sid, lit in literals:
        if lit in seen:
            dupes.append(f"${sid} repeats ${seen[lit]}")
        seen.setdefault(lit, sid)
    ids = [s["id"] for s in strings]
    check = rb.analyze_condition(block["condition"], ids)
    referenced = set()
    try:
        tree = rb._Parser(block["condition"]).parse()
        for node in rb._walk(tree):
            if node[0] == "str":
                referenced.add(node[1])
            elif node[0] == "quant":
                referenced.update(rb._expand(node[3], ids))
    except rb.ConditionError:
        referenced = set(ids)
    unused = [i for i in ids if i not in referenced]
    items.append(_check("duplicates", "No duplicate or unused strings",
                        "warn" if dupes or unused else "pass",
                        "; ".join(dupes + [f"${u} is not used" for u in unused])
                        or "no duplicates, every string is used"))
    items.append(_check("or_true", "Condition can't match every file",
                        "fail" if check["has_true"] else "pass",
                        "the condition contains `true`, so it matches every file"
                        if check["has_true"] else "it can't match every file"))
    lone = check["parsed"] and check["n_required"] == 0
    items.append(_check("filetype_and", "File-type check never matches on its own",
                        "fail" if lone else "pass",
                        "a file-type check can match on its own" if lone
                        else "file-type checks are combined with AND"))
    strict = rb.is_over_strict(check["n_required"], len(ids))
    items.append(_check("ratio", "Condition not over-strict", "warn" if strict else "pass",
                        f"needs {check['n_required']} of {len(ids)} strings" if strict
                        else "a small variant still matches"))
    short = [s["id"] for s in strings if s["string_type"] == "text"
             and len(s["value"].encode()) < 4]
    items.append(_check("short_strings", "No string under 4 bytes", "warn" if short else "pass",
                        f"too short: {', '.join('$' + i for i in short)}" if short
                        else "all strings are 4 bytes or longer"))
    brittle = [f"${s['id']}: {brittle_reason(s['value'], s['kind'], artifact_text=artifact_text)}"
               for s in strings
               if s["string_type"] == "text"
               and brittle_reason(s["value"], s["kind"], artifact_text=artifact_text)]
    items.append(_check("brittle", "No brittle strings", "warn" if brittle else "pass",
                        "; ".join(brittle) or "no log lines, timestamps or sandbox names"))
    if block.get("target_type") in ("windows_pe", "ransom_note"):
        no_wide = [s["id"] for s in strings if s["string_type"] == "text"
                   and not re.search(rf'(?m)^\s*\${re.escape(s["id"])}\s*=.*\bwide\b', text)
                   and not rb.encoding_hint(s["value"], artifact_text)]
        items.append(_check("encoding", "Windows text also matched as UTF-16",
                            "warn" if no_wide else "pass",
                            f"{', '.join('$' + i for i in no_wide)} not marked `wide`: Windows "
                            f"programs often store text as UTF-16 (2 bytes per letter); add "
                            f"`ascii wide` to match both forms" if no_wide
                            else "text strings match ASCII and UTF-16"))
    else:
        items.append(_check("encoding", "Encoding", "pass",
                            f"{block.get('target_type') or 'unknown'} target: ASCII is enough"))
    return items

def _grounding(strings: list[dict], artifact_text: str, indicators: list[dict]) -> dict:
    hay = rb._haystack(indicators or [], artifact_text)
    hay_lower, data = hay.lower(), hay.encode("utf-8", "ignore")
    ungrounded = []
    for s in strings:
        if s["string_type"] == "hex":
            body = rb._normalise_hex(s["value"])
            ok = bool(body and rb._hex_grounded(body, data))
        elif s["string_type"] == "regex":
            ok = rb._regex_grounded(s["value"], True, hay)
        else:
            ok = rb._ground_text(s["value"], hay_lower) is not None
        if not ok:
            ungrounded.append(f"{s['rule']}: ${s['id']} = {s['value'][:60]!r}")
    n = len(strings)
    ratio = round((n - len(ungrounded)) / n, 3) if n else 0.0
    status = "pass" if not ungrounded else "warn" if ratio >= 0.5 else "fail"
    return _check("grounding", "Strings grounded in the artifact", status,
                  f"{n - len(ungrounded)} of {n} strings appear in the artifact or its "
                  f"indicators" + (f"; not found: {len(ungrounded)}" if ungrounded else ""),
                  {"ratio": ratio, "ungrounded": ungrounded})

def _threat_intel(strings: list[dict], family: Optional[str], ti_providers: dict) -> dict:
    from intel.classify import TI_KINDS
    unchecked_iocs = [s for s in strings if s.get("ti") is None and s.get("kind") in TI_KINDS]
    iocs = [s for s in strings if (s.get("ti") or {}).get("verdict") != "not_applicable"
            and s.get("ti") is not None]
    if unchecked_iocs and not iocs:
        return _check("threat_intel", "IOCs verified by threat intel", "warn",
                      f"threat-intel lookups were not run for {len(unchecked_iocs)} IOC(s) "
                      f"(turned off on this server, or the analysis ran without threat intel)",
                      {"iocs": len(unchecked_iocs), "checked": 0})
    conflict = [s for s in iocs if s["ti"]["verdict"] == "verified_other_family"]
    verified = [s for s in iocs if s["ti"]["verdict"] == "verified_family"]
    malicious = [s for s in iocs if s["ti"]["verdict"] == "malicious_unattributed"]
    benign = [s for s in iocs if s["ti"]["verdict"] == "known_benign"]
    checked = [s for s in iocs if s["ti"].get("checked")]
    links = [src.get("reference") for s in verified + malicious + conflict
             for src in s["ti"].get("sources") or [] if src.get("reference")]
    details = {"iocs": len(iocs), "checked": len(checked), "verified_family": len(verified),
               "malicious": len(malicious), "known_benign": [s["value"] for s in benign],
               "conflicts": [f"{s['value']}: {', '.join(s['ti'].get('families') or [])}"
                             for s in conflict], "references": list(dict.fromkeys(links))}
    if conflict and family:
        return _check("threat_intel", "IOCs verified by threat intel", "fail",
                      f"{len(conflict)} string(s) are linked to another family than "
                      f"{family}: " + "; ".join(details["conflicts"][:3]), details)
    if verified or malicious:
        what = []
        if verified:
            what.append(f"{len(verified)} verified for {family}")
        if malicious:
            what.append(f"{len(malicious)} known malicious (no family given)")
        status = "warn" if benign else "pass"
        extra = (f"; {len(benign)} are well-known legitimate indicators" if benign else "")
        return _check("threat_intel", "IOCs verified by threat intel", status,
                      ", ".join(what) + extra, details)
    if not iocs:
        why = "the rule has no IOC strings a feed can check (domains, IPs, URLs, hashes, " \
              "file names, mutexes)"
    elif not checked:
        notes = [n for s in iocs for n in (s["ti"].get("notes") or [])]
        if any("TI_ENABLED=false" in n or "turned off on this server" in n for n in notes):
            why = "threat-intel lookups are turned off on this server"
        elif any("no ABUSECH_AUTH_KEY" in n or "no OTX_API_KEY" in n for n in notes) and \
                not any(v == "ready" for v in (ti_providers or {}).values()):
            why = "no threat-intel API keys are set"
        elif any(s["ti"].get("pending") for s in iocs):
            why = "lookups are still running; re-validate later"
        else:
            why = "no provider could check the IOCs (errors or not in the cache yet)"
    else:
        why = f"{len(checked)} IOC(s) checked, but no feed knows them"
    if benign:
        why += f"; {len(benign)} are well-known legitimate indicators"
    return _check("threat_intel", "IOCs verified by threat intel", "warn", why, details)

def _attack_mapping(intel: dict) -> dict:
    detected = intel.get("mitre") or []
    observed = intel.get("observed") or []
    details = {"detected": [{"id": t["id"], "name": t.get("name"),
                             "evidence": [e.get("value") for e in t.get("evidence", [])][:3]}
                            for t in detected],
               "observed": [{"id": t["id"], "name": t.get("name"),
                             "evidence": [e.get("value") for e in t.get("evidence", [])][:3]}
                            for t in observed]}
    if any(not t.get("evidence") for t in detected):
        return _check("attack_mapping", "MITRE mapping backed by evidence", "fail",
                      "a detected technique has no evidence string", details)
    # without ATT&CK data the evidence-backed techniques are kept, unverified
    unvalidated = [t["id"] for t in detected + [o for o in observed if o.get("evidence")]
                   if not t.get("validated", False)]
    if unvalidated:
        return _check("attack_mapping", "MITRE mapping backed by evidence", "warn",
                      f"ATT&CK data not installed: {', '.join(dict.fromkeys(unvalidated))} kept "
                      f"but unverified; install it with: python intel/update_attack.py", details)
    if not detected:
        # meta.mitre_attack stays detected-only (empty here); the mapping is
        # still backed by evidence when the artifact shows behaviours
        backed = [t for t in observed if t.get("evidence")]
        if backed:
            seen = ", ".join(t["id"] for t in backed[:6])
            return _check("attack_mapping", "MITRE mapping backed by evidence", "pass",
                          f"no technique proved by the rule's own strings; {len(backed)} "
                          f"behaviour(s) observed in the artifact with evidence ({seen})",
                          details)
        return _check("attack_mapping", "MITRE mapping backed by evidence", "warn",
                      "no ATT&CK technique has evidence in the rule or the artifact", details)
    return _check("attack_mapping", "MITRE mapping backed by evidence", "pass",
                  f"{len(detected)} technique(s), each with evidence in the rule and a valid "
                  f"ATT&CK ID" + (f"; {len(observed)} more observed in the artifact"
                                  if observed else ""), details)

def _self_check(rule_text: str, artifact_text: str) -> dict:
    try:
        import yara
        hits = safe_compile(source=strip_type_guards(rule_text)).match(
            data=(artifact_text or "").encode("utf-8", "ignore"))
        matched = [m.rule for m in hits]
    except Exception as e:
        return _check("self_check", "Strings match the report", "info",
                      f"could not run: {type(e).__name__}")
    return _check("self_check", "Strings match the report", "info",
                  (f"with the file-type check removed, {', '.join(matched)} match(es) the "
                   f"report text" if matched else "the strings don't match the report text "
                   "even without the file-type check")
                  + ". The real target is the malware file, not the report.",
                  {"matched": matched})

# ── The whole report ─────────────────────────────────────────────────────────
def run_static(rule_text: str, *, intel: dict, artifact_text: str = "",
               indicators: Optional[list[dict]] = None, siem: Optional[dict] = None,
               ti_providers: Optional[dict] = None, kali_lab: Optional[dict] = None) -> dict:
    """intel: intel.analyze.analyze_rule() output for this rule text.
    siem: the latest Environment 2 (Ubuntu SIEM) test of this exact rule text
    {"status": "pass"|"warn"|"fail", "reason", ...} or None.
    kali_lab: the latest Environment 1 (Kali analysis lab) labelled-dataset
    test of this exact rule text (validation.sample_scan.dataset_test) or None."""
    family = (intel.get("target_family") or {}).get("name")
    checks = []
    py_status, py_reason = compile_yara_python(rule_text)
    checks.append(_check("compile_yara_python", "Compiles with yara-python", py_status, py_reason))
    x_status, x_reason, x_warnings = compile_yara_x(rule_text)
    checks.append(_check("compile_yara_x", "Compiles with YARA-X", x_status, x_reason,
                         {"warnings": x_warnings}))

    blocks = {b["name"]: b for b in intel.get("blocks") or []}
    by_rule = {}
    for s in intel.get("strings") or []:
        by_rule.setdefault(s["rule"], []).append(s)
    scan = intel.get("benign_scan") or {}
    rules, lint_items = [], []
    for i, (name, text) in enumerate(split_rules(rule_text)):
        block = blocks.get(name) or {"condition": "", "target_type": "unknown"}
        strings = by_rule.get(name, [])
        meta = rule_meta(text)
        items = _lint_items(name, text, meta, block, strings, family, artifact_text)
        lint_items += [dict(it, rule=name) for it in items]
        hits = [h for h in scan.get("hits") or [] if name in h.get("rules", [])]
        per = [
            _check("compile", "Compiles on its own", *compile_yara_python(text)),
            _condition_check(block, strings),
            _file_type_check(block, meta),
            _robustness_check(block, strings),
            _check("benign_scan", "No clean-file matches",
                   "fail" if hits else ("pass" if scan.get("available") else "warn"),
                   f"matches {len(hits)} clean file(s)" if hits else
                   ("no clean-file matches" if scan.get("available") else "not scanned"),
                   {"files": [h["file"] for h in hits]}),
            _check("lint", "Name, meta and strings", worst(it["status"] for it in items),
                   "; ".join(f"{it['name']}: {it['reason']}" for it in items
                             if it["status"] != "pass") or "no problems",
                   {"items": items}),
        ]
        label = "note" if block.get("target_type") == "ransom_note" and i > 0 else \
            ("main" if i == 0 else f"rule {i + 1}")
        rules.append({"name": name, "label": label, "target_type": block.get("target_type"),
                      "status": worst(c["status"] for c in per), "checks": per,
                      "confidence": block.get("confidence"),
                      "confidence_reason": block.get("confidence_reason")})

    def merged(cid, name):
        """One check over all rules: the worst, with each rule's reason."""
        parts = [(r["name"], next(c for c in r["checks"] if c["id"] == cid)) for r in rules]
        if not parts:
            return _check(cid, name, "fail", "no rule found")
        status = worst(c["status"] for _, c in parts)
        reason = "; ".join(f"{n}: {c['reason']}" if len(parts) > 1 else c["reason"]
                           for n, c in parts)
        return _check(cid, name, status, reason, {"rules": {n: c["details"] for n, c in parts}})

    checks.append(_check("lint", "Lint (name, meta, strings, condition form)",
                         worst(it["status"] for it in lint_items) if lint_items else "fail",
                         "; ".join(f"{it['rule']}: {it['name']}: {it['reason']}"
                                   for it in lint_items if it["status"] != "pass")
                         or "no problems", {"items": lint_items}))
    checks.append(merged("condition", "Condition strength"))
    checks.append(_grounding(intel.get("strings") or [], artifact_text, indicators or []))
    hits = scan.get("hits") or []
    checks.append(_check(
        "benign_scan", "No false positives on clean files",
        "fail" if hits else ("pass" if scan.get("available") else "warn"),
        (f"matches {len(hits)} clean file(s): " + ", ".join(h["file"] for h in hits[:5])) if hits
        else (f"no match in {scan.get('files_scanned')} clean files" if scan.get("available")
              else "no collection of clean files on this server, so not scanned"),
        {"files_scanned": scan.get("files_scanned"), "hits": hits[:20],
         "tightening": scan.get("tightening")}))
    checks.append(_threat_intel(intel.get("strings") or [], family, ti_providers or {}))
    checks.append(_attack_mapping(intel))
    checks.append(merged("file_type", "File-type targeting"))
    checks.append(merged("robustness", "Robustness to variants"))

    # confidence, from everything above and the environment tests
    failed = [c["name"] for c in checks if c["status"] == "fail"]
    main_strings = by_rule.get(rules[0]["name"], []) if rules else []
    level, reason = calibrate(
        n_strong_medium=sum(1 for s in main_strings if s["tier"] in ("strong", "medium")),
        ti_verified=sum(1 for s in main_strings
                        if (s.get("ti") or {}).get("verdict") == "verified_family"),
        benign_hits=len(hits) if scan.get("available") else None,
        static_ok=not failed, static_problems=failed,
        siem_passed={"pass": True, "fail": False}.get((siem or {}).get("status")),
        kali_lab_status=(kali_lab or {}).get("status"))
    checks.append(_check("confidence", "Calibrated confidence", "info", reason,
                         {"level": level}))
    checks.append(_self_check(rule_text, artifact_text))
    overall = worst(c["status"] for c in checks)
    report = {"environment": STATIC, "overall": overall, "checks": checks, "rules": rules,
              "confidence": {"level": level, "reason": reason},
              "detected_techniques": (intel.get("mitre") or []),
              "observed_behaviours": (intel.get("observed") or [])}
    if kali_lab:
        report["kali_lab"] = {k: kali_lab.get(k) for k in ("status", "reason", "dataset_family",
                                                           "validation_id", "created")}
    report["checklist"] = checklist_rows(report, siem=siem, kali_lab=kali_lab)
    return report

# ── The automated review checklist ───────────────────────────────────────────
CHECKLIST = [
    ("compiles", "Rule compiles (yara-python + YARA-X)",
     [("compile_yara_python", None), ("compile_yara_x", None)]),
    ("name_meta", "Name & meta complete", [("lint", ("name", "meta"))]),
    ("strings", "Strings relevant, grounded & robust",
     [("grounding", None), ("lint", ("duplicates", "short_strings", "brittle")),
      ("robustness", None)]),
    ("condition", "Condition strength (needs specific strings, not only common ones)",
     [("condition", None), ("lint", ("or_true", "filetype_and", "ratio"))]),
    ("no_fp", "No false positives on clean files", [("benign_scan", None)]),
    ("threat_intel", "IOCs verified by threat intel", [("threat_intel", None)]),
    ("mitre", "MITRE mapping backed by evidence", [("attack_mapping", None)]),
    ("file_type", "Correct file-type targeting & encoding",
     [("file_type", None), ("lint", ("encoding",))]),
]
SIEM_ROW = (ROW_UBUNTU_SIEM, ROW_LABELS[ROW_UBUNTU_SIEM])
KALI_LAB_ROW = (ROW_KALI_LAB, ROW_LABELS[ROW_KALI_LAB])
KALI_LAB_NOT_RUN = "not run yet (Test in Kali analysis lab)"
SIEM_NOT_RUN = "not run yet (approve the rule, then Deploy to Ubuntu SIEM)"

def kali_lab_row(dataset: Optional[dict]) -> dict:
    """The "Tested in Environment 1: Kali analysis lab" row from a
    sample_scan.dataset_test() result (pass / warn / fail), or warn when it
    was never run."""
    if not dataset:
        return {"id": KALI_LAB_ROW[0], "label": KALI_LAB_ROW[1], "status": "warn",
                "reason": KALI_LAB_NOT_RUN, "details": []}
    m = dataset.get("metrics") or {}
    details = [{"status": dataset.get("status"), "check": "labelled dataset",
                "reason": dataset.get("reason", "")}]
    if dataset.get("confirmed_only"):
        c = dataset["confirmed_only"]
        details.append({"status": "info", "check": "label-confirmed samples only",
                        "reason": f"recall {c['recall']:.0%} ({c['tp']}/{c['n_positive']})"
                        if c.get("recall") is not None else "no confirmed samples"})
    return {"id": KALI_LAB_ROW[0], "label": KALI_LAB_ROW[1],
            "status": dataset.get("status") or "warn",
            "reason": (dataset.get("reason") or "")[:600], "details": details,
            "metrics": {k: m.get(k) for k in ("tp", "fn", "recall", "precision", "fp_clean",
                                              "fp_other", "n_positive", "n_other", "n_clean")}}

def checklist_rows(report: dict, siem: Optional[dict] = None,
                   kali_lab: Optional[dict] = None) -> list[dict]:
    """[{"id", "label", "status", "reason", "details"}] for the analyst."""
    checks = {c["id"]: c for c in report["checks"]}
    rows = []
    for rid, label, sources in CHECKLIST:
        parts = []
        for cid, items in sources:
            check = checks.get(cid)
            if not check:
                continue
            if items is None:
                parts.append((check["status"], check["reason"], check["name"]))
            else:
                for it in check["details"].get("items", []):
                    if it["id"] in items:
                        who = f"{it['rule']}: " if it.get("rule") else ""
                        parts.append((it["status"], f"{who}{it['reason']}", it["name"]))
        status = worst(p[0] for p in parts) if parts else "warn"
        shown = [p for p in parts if p[0] == status] if status != "pass" else parts[:2]
        rows.append({"id": rid, "label": label, "status": status,
                     "reason": "; ".join(p[1] for p in shown)[:600],
                     "details": [{"status": p[0], "check": p[2], "reason": p[1]}
                                 for p in parts]})
    rows.append(kali_lab_row(kali_lab))
    if siem:
        status = siem.get("status") if siem.get("status") in ("pass", "warn", "fail") else "warn"
        rows.append({"id": SIEM_ROW[0], "label": SIEM_ROW[1], "status": status,
                     "reason": (siem.get("reason") or f"SIEM result: {status}")[:600],
                     "details": [{"status": "info" if f.get("agree") else "fail",
                                  "check": f"{f.get('kind')} file",
                                  "reason": ("alert" if f.get("alerted") else "no alert")
                                  + (f" after {f['latency_s']} s" if f.get("latency_s") else "")
                                  + f"; direct yara scan: "
                                  + ("match" if f.get("direct_match") else "no match")}
                                 for f in siem.get("files") or []]})
    else:
        rows.append({"id": SIEM_ROW[0], "label": SIEM_ROW[1], "status": "warn",
                     "reason": SIEM_NOT_RUN, "details": []})
    return rows

def checklist_status(rows: list[dict]) -> str:
    return worst(r["status"] for r in rows)
