"""Evaluate generated rules on the labelled dataset in Environment 1: Kali
analysis lab (Phase 3D).

Run from backend/ after build_dataset.py (download, label check, clean set,
split, artifacts):
  python eval/dataset/run_dataset_eval.py
  python eval/dataset/run_dataset_eval.py --configs gemini:structured:rag --repeat 3
  python eval/dataset/run_dataset_eval.py --from eval/dataset/out/final [--recheck-static]

For each family x input x config (x run):
  1. generate the rule with the normal pipeline (threat intel, tiers,
     diversity, static validation) via eval/run_eval.py:run_one, at temperature 0
  2. scan it ON KALI with `yara -s` over the family's TEST samples, every
     other family's samples and the clean set (Windows + Linux)
  3. TP / FN / recall, FP on other families / clean files, precision, FP
     rates, and which strings matched; the main rule and the companion
     (ransom-note) rule are counted separately
  4. baseline: the family's YARA-Forge reference rules on the same samples
Inputs: "train" = eval/dataset/artifacts/<family>_train.txt (strings shared by
the training samples), "report" = eval/dataset/reports/<family>.txt if you
added a real report (Option A).

Honest metrics: "raw" numbers count every generated rule. "Effective"
numbers count a rule that static validation FAILs (or that doesn't compile) as
0 detections and 0 false positives, because the app cannot approve it.
Macro averages always use the SAME families for every config and the
reference; a family without a rule (or without a matching reference rule)
counts as recall 0.

--from DIR rebuilds DIR's results from its saved rules (rules/ + results.csv)
with a fresh scan on Kali (no new rule generation). --recheck-static also
re-runs static validation on every rule with the current benign corpus (the
artifact text comes from DIR/artifacts_used/). --recheck-env1 is a deprecated
alias. Results saved before the rename (env1_* columns) still load.

Outputs in eval/dataset/out/<timestamp>/ (git-ignored): results.csv,
per_string_hits.csv, summary.md, rules/, artifacts_used/ and scan.json (scan
hits; it names samples by hash, so it stays in the git-ignored out folder).
"""
import argparse, asyncio, csv, json, os, shutil, statistics, sys, time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(BACKEND, "eval"))
sys.path.insert(0, HERE)
import run_eval   # noqa: E402  (sets a temporary DB, then imports main)
import dataset_lib as dl   # noqa: E402
from validation import kali, sample_scan, static_validation   # noqa: E402
from intel.analyze import parse_rules   # noqa: E402

main = run_eval.main
DEFAULT_CONFIGS = ["gemini:structured:rag", "gemini:structured:norag",
                   "ollama:structured:rag", "template"]
CLEAN_SETS = ["clean:windows", "clean:linux"]

RESULT_COLUMNS = [
    "family", "input", "config", "run", "artifact", "generated_by", "compiled", "static_status",
    "static_fails", "static_status_before", "blocked", "confidence", "target_type", "target_family",
    "n_strong", "n_medium", "n_weak", "companion_rule", "n_test", "tp", "fn", "recall",
    "precision", "fp_other", "fp_clean", "n_other", "n_clean", "fpr_clean", "fpr_other",
    "eff_tp", "eff_recall", "eff_precision", "eff_fp_clean", "eff_fp_other",
    "n_test_confirmed", "tp_confirmed", "recall_confirmed", "fp_other_confirmed",
    "precision_confirmed", "any_rule_tp", "companion_tp", "companion_fp", "fp_clean_files",
    "latency_s", "rule_file", "scan_error"]
STRING_COLUMNS = ["family", "input", "config", "run", "rule", "role", "string_id", "tier",
                  "kind", "value", "tp_samples", "fp_matches"]

# ── per-rule numbers from one scan ───────────────────────────────────────────
def rule_strings(rule_text: str) -> list[dict]:
    """[{"rule", "role" (main|companion), "id", "value", "tier", "kind"}]."""
    out = []
    try:
        blocks = parse_rules(rule_text)
    except Exception:
        return out
    for i, b in enumerate(blocks):
        for s in b["strings"]:
            sid = s["id"]
            tier = ("strong" if sid.startswith("s_strong") else "medium" if sid.startswith("s_med")
                    else "weak" if sid.startswith("s_weak") else "untiered")
            value = str(s["value"])
            out.append({"rule": b["name"], "role": "main" if i == 0 else "companion", "id": sid,
                        "value": value, "tier": tier,
                        "kind": "hex" if s.get("type") == "byte" else dl.string_kind(value)})
    return out

def is_blocked(row: dict) -> bool:
    """The app cannot approve this rule: it doesn't compile or static
    validation FAILs it."""
    compiled = row.get("compiled")
    if isinstance(compiled, str):
        compiled = compiled == "True"
    status = row.get("static_status", row.get("env1_status"))   # old rows: env1_status
    return (not compiled) or status == "fail"

def effective(row: dict) -> dict:
    """Effective numbers: a blocked rule detects nothing and causes no false
    positives (it is never deployed); otherwise the raw numbers."""
    if is_blocked(row):
        return {"blocked": True, "eff_tp": 0, "eff_recall": 0.0 if row.get("n_test") else None,
                "eff_precision": None, "eff_fp_clean": 0, "eff_fp_other": 0}
    return {"blocked": False, "eff_tp": row.get("tp"), "eff_recall": row.get("recall"),
            "eff_precision": row.get("precision"), "eff_fp_clean": row.get("fp_clean"),
            "eff_fp_other": row.get("fp_other")}

def evaluate_rule(hits: list[dict], ns: str, rule_text: str, *, test: list[str],
                  others: list[str], confirmed: set, n_clean: int) -> dict:
    """All numbers for one generated rule (hits = the batch scan's hits)."""
    names = sample_scan.rule_names(rule_text)
    main_rule, companions = names[:1], names[1:]
    mine = [h for h in hits if h["ns"] == ns]
    m = sample_scan.compute_metrics(mine, positives=test, others=others, n_clean=n_clean,
                                    ns=ns, detect_rules=main_rule)
    tc = [s for s in test if s in confirmed]
    oc = [s for s in others if s in confirmed]
    mc = sample_scan.compute_metrics(mine, positives=tc, others=oc, n_clean=n_clean, ns=ns,
                                     detect_rules=main_rule)
    any_m = sample_scan.compute_metrics(mine, positives=test, others=others, n_clean=n_clean,
                                        ns=ns, detect_rules=None)
    comp_tp = comp_fp = ""
    if companions:
        comp_hits = [h for h in mine if h["rule"] in companions]
        cm = sample_scan.compute_metrics(comp_hits, positives=test, others=others,
                                         n_clean=n_clean, ns=ns, detect_rules=companions)
        comp_tp, comp_fp = cm["tp"], cm["fp_other"] + cm["fp_clean"]
    return {"n_test": m["n_positive"], "tp": m["tp"], "fn": m["fn"], "recall": m["recall"],
            "precision": m["precision"], "fp_other": m["fp_other"], "fp_clean": m["fp_clean"],
            "n_other": m["n_other"], "n_clean": m["n_clean"], "fpr_clean": m["fpr_clean"],
            "fpr_other": m["fpr_other"],
            "n_test_confirmed": mc["n_positive"], "tp_confirmed": mc["tp"],
            "recall_confirmed": mc["recall"], "fp_other_confirmed": mc["fp_other"],
            "precision_confirmed": mc["precision"], "any_rule_tp": any_m["tp"],
            "companion_tp": comp_tp, "companion_fp": comp_fp,
            "fp_clean_files": "; ".join(m["fp_clean_files"]),
            "_strings_tp": m["strings_tp"], "_strings_fp": any_m["strings_fp"],
            "_main": main_rule[0] if main_rule else ""}

def kind_contribution(hits: list[dict], rows: list[dict], string_rows: list[dict],
                      tests: dict[str, list[str]]) -> list[dict]:
    """Per string kind: how many rule strings, the share of them that matched
    at least one test sample, the share of true detections (main rule x test
    sample) in which a string of this kind matched, and FP matches."""
    kinds = defaultdict(lambda: {"strings": 0, "strings_hit": 0, "detections": 0,
                                 "fp_matches": 0})
    for s in string_rows:
        if s["role"] != "main":
            continue
        k = kinds[s["kind"]]
        k["strings"] += 1
        k["strings_hit"] += 1 if s["tp_samples"] else 0
        k["fp_matches"] += s["fp_matches"]
    by_id = defaultdict(dict)
    for s in string_rows:
        by_id[s["_ns"]][(s["rule"], s["string_id"])] = s["kind"]
    total = 0
    for r in rows:
        if not r.get("_ns"):
            continue
        test = set(tests.get(r["family"], []))
        for h in hits:
            if h["ns"] != r["_ns"] or h["rule"] != r["_main"] or h["file"] not in test:
                continue
            total += 1
            for kind in {by_id[r["_ns"]].get((h["rule"], sid)) for sid in h["strings"]} - {None}:
                kinds[kind]["detections"] += 1
    out = []
    for kind, k in sorted(kinds.items(), key=lambda kv: -kv[1]["detections"]):
        out.append({"kind": kind, **k,
                    "hit_rate": k["strings_hit"] / k["strings"] if k["strings"] else 0,
                    "detection_share": k["detections"] / total if total else 0})
    return out

def reference_baseline(ref: dict, family: str, split: dict, others: list[str],
                       confirmed: set) -> dict:
    """The family's YARA-Forge rules on the same test samples: all of them
    together, and the single rule that is best on the TRAINING samples. A
    family with no matching reference rule gets recall 0 (rules == 0)."""
    hits = [h for h in ref.get("hits") or [] if dl.rule_matches_family(h["rule"], family)]
    n_clean = sum(n for s, n in (ref.get("files") or {}).items() if s.startswith("clean:"))
    test, train = split["test"], set(split["train"])
    union = sample_scan.compute_metrics(hits, positives=test, others=others, n_clean=n_clean)
    union_c = sample_scan.compute_metrics(hits, positives=[s for s in test if s in confirmed],
                                          others=[s for s in others if s in confirmed],
                                          n_clean=n_clean)
    names = sorted({h["rule"] for h in hits})
    def train_score(name):
        tp = len({h["file"] for h in hits if h["rule"] == name and h["file"] in train})
        fp = len({h["file"] for h in hits if h["rule"] == name and
                  (h["file"] in set(others) or h["set"].startswith("clean:"))})
        return (tp, -fp, name)
    best = max(names, key=train_score) if names else None
    best_m = (sample_scan.compute_metrics([h for h in hits if h["rule"] == best], positives=test,
                                          others=others, n_clean=n_clean) if best else union)
    return {"rules": len(names), "union": union, "union_confirmed": union_c, "best": best,
            "best_metrics": best_m}

def group_metrics(hits: list[dict], rows: list[dict], *, test, others, n_clean) -> dict:
    """Several rules scored as ONE detector (e.g. one rule per variant
    cluster): a test sample is detected if ANY rule's main rule matches it;
    any rule matching a clean file or another family is a false positive."""
    keyed, mains = [], []
    for r in rows:
        mains.append(f"{r['_ns']}:{r['_main']}")
        keyed += [dict(h, rule=f"{h['ns']}:{h['rule']}") for h in hits if h["ns"] == r["_ns"]]
    return sample_scan.compute_metrics(keyed, positives=test, others=others, n_clean=n_clean,
                                       detect_rules=mains)

def merge_clusters(rows: list[dict], hits: list[dict], tests: dict, others_of, n_clean: int
                   ) -> list[dict]:
    """Rows with a "cluster" number (train-mode clusters) become ONE row per
    family x input x config x run, scored with group_metrics; effective
    numbers use only the cluster rules static validation lets through."""
    out, groups = [], defaultdict(list)
    for r in rows:
        if r.get("cluster"):
            groups[(r["family"], r["input"], r["config"], r["run"])].append(r)
        else:
            out.append(r)
    for (fam, inp, cfg_name, run), rs in groups.items():
        live = [r for r in rs if r.get("_ns")]
        allowed = [r for r in live if not is_blocked(r)]
        kw = dict(test=tests.get(fam, []), others=others_of(fam), n_clean=n_clean)
        raw, eff = group_metrics(hits, live, **kw), group_metrics(hits, allowed, **kw)
        statuses = [r.get("static_status") for r in rs]
        out.append({
            "family": fam, "input": inp, "config": cfg_name, "run": run,
            "artifact": "; ".join(r["artifact"] for r in rs),
            "generated_by": "; ".join(sorted({r["generated_by"] for r in rs})),
            "compiled": any(r["compiled"] for r in rs),
            "static_status": ("fail" if all(is_blocked(r) for r in rs) else
                              "pass" if all(s == "pass" for s in statuses) else "warn"),
            "static_fails": f"{sum(1 for r in rs if is_blocked(r))} of {len(rs)} cluster rules blocked",
            "confidence": "; ".join(str(r.get("confidence")) for r in rs),
            "target_family": rs[0].get("target_family"), "target_type": rs[0].get("target_type"),
            "n_test": raw["n_positive"], "tp": raw["tp"], "fn": raw["fn"],
            "recall": raw["recall"], "precision": raw["precision"],
            "fp_clean": raw["fp_clean"], "fp_other": raw["fp_other"], "n_other": raw["n_other"],
            "n_clean": raw["n_clean"], "fpr_clean": raw["fpr_clean"],
            "fpr_other": raw["fpr_other"], "blocked": all(is_blocked(r) for r in rs),
            "eff_tp": eff["tp"], "eff_recall": eff["recall"], "eff_precision": eff["precision"],
            "eff_fp_clean": eff["fp_clean"], "eff_fp_other": eff["fp_other"],
            "rule_file": "; ".join(r["rule_file"] for r in rs),
            "rule_text": "\n".join(r["rule_text"] for r in rs), "_merged": True})
    return out

# ── macro averages over a fixed family set ───────────────────────────────────
def _num(v):
    if v in (None, ""):
        return None
    return float(v)

def family_means(rows: list[dict], families: list[str], key: str,
                 missing: float | None = 0.0) -> dict[str, float | None]:
    """{family: mean of key over that family's runs}. A family with no row
    gets `missing` (0 for recall: no rule = nothing detected)."""
    out = {}
    for fam in families:
        vals = [_num(r.get(key)) for r in rows if r["family"] == fam]
        vals = [v for v in vals if v is not None]
        out[fam] = statistics.mean(vals) if vals else (
            missing if not any(r["family"] == fam for r in rows) else None)
    return out

def macro(rows: list[dict], families: list[str], key: str,
          missing: float | None = 0.0) -> tuple[float | None, int]:
    """Macro average of key over EXACTLY these families (missing ones count
    as `missing`; families where the value is undefined, e.g. precision with
    no match, are left out). Returns (mean, number of families used)."""
    vals = [v for v in family_means(rows, families, key, missing).values() if v is not None]
    return (statistics.mean(vals) if vals else None), len(vals)

# ── generation + scan ────────────────────────────────────────────────────────
async def generate(jobs: list[dict], out_dir: str) -> list[dict]:
    rows = []
    used = os.path.join(out_dir, "artifacts_used")
    os.makedirs(used, exist_ok=True)
    for j in jobs:
        tag = f"{j['family']} [{j['input']}] :: {j['config']['name']}" + (
            f" (run {j['run']})" if j["repeat"] > 1 else "")
        print(f"[gen] {tag}", flush=True)
        cl = f"_c{j['cluster']}" if j.get("cluster") else ""
        art_name = f"{dl.safe_name(j['family'])}_{j['input']}{cl}.txt"
        with open(os.path.join(used, art_name), "wb") as f:
            f.write(j["data"])
        r = await run_eval.run_one(j["artifact"], j["data"], j["config"], use_nlp=False)
        rule_file = (f"{dl.safe_name(j['family'])}__{j['input']}{cl}__"
                     f"{j['config']['name'].replace(':', '_')}"
                     f"{'__run' + str(j['run']) if j['repeat'] > 1 else ''}.yar")
        with open(os.path.join(out_dir, "rules", rule_file), "w", encoding="utf-8") as f:
            f.write(r["rule_text"] + "\n")
        print(f"      -> {r['generated_by']}, compiled={r['compiled']}, static="
              f"{r.get('static_status')}, confidence={r.get('confidence')}, "
              f"{r['latency_s']}s", flush=True)
        rows.append({"family": j["family"], "input": j["input"], "config": j["config"]["name"],
                     "run": j["run"], "artifact": art_name, "rule_file": rule_file,
                     "cluster": j.get("cluster") or 0, **r})
    return rows

def scan_on_kali(c, rows: list[dict], stamp: str) -> dict:
    """Upload every compiled rule (one namespace each) and scan once."""
    remote_dir = f"{c.dataset_dir}/rules/eval-{stamp}"
    rules = []
    for i, r in enumerate(rows):
        if not r["compiled"] or r["compiled"] == "False":
            continue
        r["_ns"] = f"g{i:03d}"
        path = f"{remote_dir}/{r['_ns']}.yar"
        kali.put_text(c, path, r["rule_text"])
        rules.append({"ns": r["_ns"], "path": path})
    if not rules:
        return {"files": {}, "hits": [], "bad_rules": []}
    print(f"[scan] {len(rules)} rules on Kali over all samples + clean files ...", flush=True)
    started = time.time()
    try:
        scan = kali.tool(c, "scan", {"rules": rules, "families": "all", "clean": CLEAN_SETS,
                                     "with_strings": True, "threads": 4, "timeout": 60},
                         timeout=6 * 3600)
    finally:
        try:
            kali.run(c, f"rm -rf {remote_dir}", timeout=60)
        except kali.LabError:
            pass
    print(f"[scan] done in {time.time() - started:.0f} s; files {scan['files']}", flush=True)
    return scan

async def static_for(row: dict, artifact_text: str) -> dict:
    """Static validation again for a saved rule (current benign corpus,
    threat intel from the providers), as the app runs it."""
    indicators = main.extract_indicators_regex(artifact_text)
    intel = await main.analyze_rule(row["rule_text"], artifact_text=artifact_text,
                                    target_family=row.get("target_family") or None,
                                    ti_config=main.TI_CONFIG, ti_mode="network", ti_budget=30,
                                    corpus=main.BENIGN, benign_scan=True, indicators=indicators)
    report = static_validation.run_static(row["rule_text"], intel=intel,
                                          artifact_text=artifact_text, indicators=indicators,
                                          ti_providers=main.providers_status(main.TI_CONFIG))
    return {"static_status": report["overall"], "confidence": report["confidence"]["level"],
            "static_fails": "; ".join(c["id"] for c in report["checks"] if c["status"] == "fail"),
            "benign_hits": len((intel.get("benign_scan") or {}).get("hits") or [])}

# ── summary ──────────────────────────────────────────────────────────────────
def _f(v, pct=True):
    if v in (None, ""):
        return "-"
    return f"{100 * float(v):.0f}%" if pct else f"{float(v):.1f}"

def _rate(v):
    return "-" if v in (None, "") else f"{100 * float(v):.2f}%"

def _mean(vals):
    vals = [float(v) for v in vals if v not in (None, "")]
    return statistics.mean(vals) if vals else None

def _ints(rows, key):
    return sum(int(float(r.get(key) or 0)) for r in rows)

def static_gate_lines(rows: list[dict], configs: list[str], inputs: list[str]) -> list[str]:
    """Rules static validation FAILs can't be approved in the app. This table
    shows the numbers for the rules an analyst could actually approve, next
    to the ones static validation blocks."""
    L = ["## Effect of the static validation gate (FAIL = approval blocked in the app)", "",
         "| Input | Config | Rules static validation lets through | Their macro recall | "
         "Their FP clean + other | Rules static validation blocks | Their FP clean + other |", "|---|---|---|---|---|---|---|"]
    for inp in inputs:
        for cfg_name in configs:
            rs = [r for r in rows if r["input"] == inp and r["config"] == cfg_name]
            if not rs:
                continue
            ok = [r for r in rs if not is_blocked(r)]
            bad = [r for r in rs if is_blocked(r)]
            fp = lambda xs: f"{_ints(xs, 'fp_clean')} + {_ints(xs, 'fp_other')}"
            L.append(f"| {inp} | {cfg_name} | {len(ok)}/{len(rs)} | "
                     f"{_f(_mean(r['recall'] for r in ok))} | {fp(ok)} | {len(bad)} | {fp(bad)} |")
    return L + [""]

def overall_lines(rows, refs, families_by_input, configs, inputs, min_recall) -> list[str]:
    """Macro averages over the SAME families for every config and for the
    reference, raw and effective."""
    L = ["## Overall (macro average over the same families for every row)", "",
         "Raw = every generated rule. Effective = a rule static validation FAILs counts as 0 "
         "detections and 0 FP (the app cannot approve it). A family without a rule, or without "
         "a matching reference rule, counts as recall 0. Precision is averaged over the "
         "families where it is defined (at least one match). FPR = false-positive rate.", "",
         "| Input | Config | Families | Macro recall (raw) | Macro recall (effective) | "
         f"Families with eff. recall >= {min_recall:.0%} | Macro precision (raw) | "
         "Macro precision (effective) | FP clean (raw / eff.) | FP other families (raw / eff.) | "
         "Mean FPR clean (raw) | Mean FPR other (raw) | Rules blocked by static validation | "
         "Families counted as 0 |", "|" + "---|" * 14]
    for inp in inputs:
        fams = families_by_input[inp]
        for cfg_name in configs:
            rs = [r for r in rows if r["input"] == inp and r["config"] == cfg_name]
            if not rs:
                continue
            rec, _ = macro(rs, fams, "recall")
            erec, _ = macro(rs, fams, "eff_recall")
            pre, npre = macro(rs, fams, "precision", missing=None)
            epre, nepre = macro(rs, fams, "eff_precision", missing=None)
            eff_by_fam = family_means(rs, fams, "eff_recall")
            good = sum(1 for v in eff_by_fam.values() if (v or 0) >= min_recall)
            zero = [f for f in fams if not any(r["family"] == f for r in rs)]
            L.append(
                f"| {inp} | {cfg_name} | {len(fams)} | {_f(rec)} | {_f(erec)} | {good}/{len(fams)} | "
                f"{_f(pre)} (n={npre}) | {_f(epre)} (n={nepre}) | "
                f"{_ints(rs, 'fp_clean')} / {_ints(rs, 'eff_fp_clean')} | "
                f"{_ints(rs, 'fp_other')} / {_ints(rs, 'eff_fp_other')} | "
                f"{_rate(_mean(r.get('fpr_clean') for r in rs))} | "
                f"{_rate(_mean(r.get('fpr_other') for r in rs))} | "
                f"{sum(1 for r in rs if is_blocked(r))}/{len(rs)} | "
                f"{', '.join(zero) or '-'} |")
        for kind, label in (("union", "reference (all family rules)"),
                            ("best_metrics", "reference (best single rule)")):
            ref_rows = [{"family": f, **refs[f][kind]} for f in fams if f in refs]
            missing = [f for f in fams if f not in refs or not refs[f]["rules"]]
            rec, _ = macro(ref_rows, fams, "recall")
            pre, npre = macro(ref_rows, fams, "precision", missing=None)
            good = sum(1 for v in family_means(ref_rows, fams, "recall").values()
                       if (v or 0) >= min_recall)
            L.append(
                f"| {inp} | {label} | {len(fams)} | {_f(rec)} | {_f(rec)} | {good}/{len(fams)} | "
                f"{_f(pre)} (n={npre}) | {_f(pre)} (n={npre}) | "
                f"{_ints(ref_rows, 'fp_clean')} / {_ints(ref_rows, 'fp_clean')} | "
                f"{_ints(ref_rows, 'fp_other')} / {_ints(ref_rows, 'fp_other')} | "
                f"{_rate(_mean(r.get('fpr_clean') for r in ref_rows))} | "
                f"{_rate(_mean(r.get('fpr_other') for r in ref_rows))} | - | "
                f"{', '.join(missing) + ' (no matching reference rule)' if missing else '-'} |")
    return L + [""]

def summarise(rows, refs, kinds, dataset_info, configs, inputs, args_text, min_recall) -> str:
    families_by_input = {inp: [f for f in dataset_info["families"]
                               if any(r["input"] == inp and r["family"] == f for r in rows)]
                         if inp != "train" else list(dataset_info["families"])
                         for inp in inputs}
    L = [f"# Labelled-dataset evaluation ({time.strftime('%Y-%m-%d %H:%M')})", "",
         f"Command: `{args_text}`  ", f"Models: Gemini `{main.GEMINI_MODEL}` (fallback "
         f"`{main.GEMINI_FALLBACK_MODEL}`), Ollama `{main.OLLAMA_MODEL}`; temperature "
         f"{main.LLM_TEMPERATURE}. Detection = the main rule matches; FP = any rule of the "
         "file matches a clean file or another family's sample.", "", "## Dataset", "",
         "| Family | Samples | Label-confirmed | Train | Test (confirmed) |", "|---|---|---|---|---|"]
    for fam, d in dataset_info["families"].items():
        L.append(f"| {fam} | {d['samples']} | {d['confirmed']} | {d['train']} | "
                 f"{d['test']} ({d['test_confirmed']}) |")
    L += ["", f"Clean files: {dataset_info['clean']}", ""]
    L += overall_lines(rows, refs, families_by_input, configs, inputs, min_recall)
    for inp in inputs:
        sub = [r for r in rows if r["input"] == inp]
        if not sub:
            continue
        L += [f"## Per family: input `{inp}`", "",
              "Each cell: recall raw (effective) / precision / FP clean+other / FPR clean. "
              "**blocked** = static validation FAIL.", "",
              "| Family | " + " | ".join(c for c in configs) +
              " | Reference (all family rules) | Reference (best single rule) |",
              "|---|" + "---|" * (len(configs) + 2)]
        for fam in families_by_input[inp]:
            cells = []
            for cfg_name in configs:
                rs = [r for r in sub if r["family"] == fam and r["config"] == cfg_name]
                if not rs:
                    cells.append("no rule (0%)")
                    continue
                blocked = sum(1 for r in rs if is_blocked(r))
                cells.append(f"{_f(_mean(r['recall'] for r in rs))} "
                             f"({_f(_mean(r['eff_recall'] for r in rs))}) / "
                             f"{_f(_mean(r['precision'] for r in rs))} / "
                             f"{_ints(rs, 'fp_clean')}+{_ints(rs, 'fp_other')} / "
                             f"{_rate(_mean(r.get('fpr_clean') for r in rs))}"
                             + (f" **blocked**" if blocked == len(rs) else
                                f" ({blocked}/{len(rs)} blocked)" if blocked else ""))
            ref = refs.get(fam)
            if ref and ref["rules"]:
                u, b = ref["union"], ref["best_metrics"]
                cells.append(f"{_f(u['recall'])} / {_f(u['precision'])} / "
                             f"{u['fp_clean']}+{u['fp_other']} ({ref['rules']} rules)")
                cells.append(f"{_f(b['recall'])} / {_f(b['precision'])} / "
                             f"{b['fp_clean']}+{b['fp_other']}")
            else:
                cells += ["0% (no reference rule matched)", "0%"]
            L.append(f"| {fam} | " + " | ".join(cells) + " |")
        L.append("")
    L += static_gate_lines(rows, configs, inputs)
    L += ["## Label-unconfirmed samples: included vs excluded", "",
          "| Input | Config | Macro recall (all test samples) | Macro recall (label-confirmed "
          "only) | FP other families (all / confirmed only) |", "|---|---|---|---|---|"]
    for inp in inputs:
        for cfg_name in configs:
            rs = [r for r in rows if r["input"] == inp and r["config"] == cfg_name]
            if rs:
                L.append(f"| {inp} | {cfg_name} | {_f(_mean(r['recall'] for r in rs))} | "
                         f"{_f(_mean(r['recall_confirmed'] for r in rs))} | "
                         f"{_ints(rs, 'fp_other')} / {_ints(rs, 'fp_other_confirmed')} |")
    ref_rows = [v for v in refs.values() if v["rules"]]
    if ref_rows:
        L.append(f"| - | reference (all family rules) | "
                 f"{_f(_mean(v['union']['recall'] for v in ref_rows))} | "
                 f"{_f(_mean(v['union_confirmed']['recall'] for v in ref_rows))} (100% by "
                 f"construction: the label check uses these rules) | "
                 f"{sum(v['union']['fp_other'] for v in ref_rows)} / "
                 f"{sum(v['union_confirmed']['fp_other'] for v in ref_rows)} |")
    comp = [r for r in rows if str(r.get("companion_rule")) == "True"]
    L += ["", "## Main rule vs companion (ransom-note) rule", "",
          f"{len(comp)} of {len(rows)} generated files had a companion ransom-note rule. "
          "Companion rules target the note file, not the binary, so they are expected to "
          "match few or no samples.", ""]
    if comp:
        L += ["| Family | Input | Config | Main rule TP | Companion TP | Companion FP |",
              "|---|---|---|---|---|---|"]
        for r in comp:
            L.append(f"| {r['family']} | {r['input']} | {r['config']} | {r['tp']}/{r['n_test']} | "
                     f"{r['companion_tp']}/{r['n_test']} | {r['companion_fp']} |")
    if kinds:
        L += ["", "## Which string kinds carry detection (main rules)", "",
              "| Kind | Strings in rules | Matched >= 1 test sample | Share of true detections "
              "where this kind matched | FP matches |", "|---|---|---|---|---|"]
        for k in kinds:
            L.append(f"| {k['kind']} | {k['strings']} | {_f(k['hit_rate'])} | "
                     f"{_f(k['detection_share'])} | {k['fp_matches']} |")
    stab = run_eval.stability_table(
        [dict(r, artifact=f"{r['family']} [{r['input']}]", run=int(r["run"])) for r in rows],
        [run_eval.parse_config(c) for c in configs])
    if stab:
        L += ["", "## Stability"] + stab
        L += ["", "| Config | Family [input] | Recall per run (effective) |", "|---|---|---|"]
        for cfg_name in configs:
            per = defaultdict(list)
            for r in rows:
                if r["config"] == cfg_name:
                    per[f"{r['family']} [{r['input']}]"].append(r)
            for name, rs in per.items():
                rs = sorted(rs, key=lambda x: int(x["run"]))
                L.append(f"| {cfg_name} | {name} | "
                         + ", ".join(f"{_f(r['recall'])} ({_f(r['eff_recall'])})" for r in rs)
                         + " |")
    L += ["", "## Notes", "",
          "- The train/test split is per family and seeded; strings come only from the "
          "training samples and no training sample is ever scanned as a test sample.",
          "- Strings were filtered against separate clean INDEX files (the benign corpus and "
          "a Linux index set). The clean files used to count false positives were never used "
          "for filtering.",
          "- A label is confirmed when a YARA-Forge rule named after the family matches the "
          "sample. That is why the reference's recall on confirmed samples is 100% by "
          "construction; the recall over all test samples is the fair comparison.",
          "- Rules generated from threat-intel-sourced reports and then checked with the same "
          "threat intel are partly circular; the strings-from-training-samples input avoids "
          "that.", ""]
    return "\n".join(L)

# ── jobs, finishing, main ────────────────────────────────────────────────────
def build_jobs(families, configs, inputs, repeat, train_mode: str = "k") -> list[dict]:
    """train_mode "k": one strings artifact per family (<family>_train.txt);
    "clusters": one per variant cluster (<family>_train_c<n>.txt from
    build_dataset.py --artifacts --train-mode clusters), scored together."""
    jobs = []
    for fam in families:
        sources = []
        if "train" in inputs:
            if train_mode == "clusters":
                found = dl.cluster_artifacts(fam)
                sources += [("train", p, n) for n, p in found]
                if not found:
                    print(f"[jobs] {fam}: no cluster artifacts; run build_dataset.py "
                          f"--artifacts --train-mode clusters")
            else:
                p = os.path.join(dl.ARTIFACTS, f"{dl.safe_name(fam)}_train.txt")
                if os.path.exists(p):
                    sources.append(("train", p, 0))
                else:
                    print(f"[jobs] {fam}: no strings artifact ({p}); run build_dataset.py "
                          f"--artifacts")
        if "report" in inputs:
            p = dl.report_artifact(fam)
            if p:
                sources.append(("report", p, 0))
        for inp, path, cluster in sources:
            with open(path, "rb") as f:
                data = f.read()
            for c in configs:
                for run in range(1, repeat + 1):
                    jobs.append({"family": fam, "input": inp, "config": c, "run": run,
                                 "repeat": repeat, "artifact": os.path.basename(path),
                                 "data": data, "cluster": cluster})
    return jobs

def load_saved(out_dir: str) -> list[dict]:
    """Rows of an earlier run, with their rule text (for --from)."""
    with open(os.path.join(out_dir, "results.csv"), encoding="utf-8") as f:
        saved = [dl.upgrade_row(r) for r in csv.DictReader(f)]
    rows = []
    for r in saved:                 # a merged cluster row -> one row per cluster rule again
        files = r["rule_file"].split("; ")
        arts = (r.get("artifact") or "").split("; ")
        for n, rf in enumerate(files, 1):
            rows.append(dict(r, rule_file=rf, cluster=n if len(files) > 1 else 0,
                             artifact=arts[n - 1] if len(arts) == len(files) else r.get("artifact")))
    for r in rows:
        with open(os.path.join(out_dir, "rules", r["rule_file"]), encoding="utf-8") as f:
            r["rule_text"] = f.read()
        r["compiled"] = r["compiled"] == "True"
        r["run"] = int(r["run"])
        if not r.get("artifact"):
            r["artifact"] = f"{dl.safe_name(r['family'])}_{r['input']}.txt"
    return rows

def finish(rows, scan, *, sp, manifest, confirmed, ref, families, out_dir, args_text,
           min_recall, configs) -> str:
    """Metrics for every row from one scan, then results.csv,
    per_string_hits.csv, scan.json and summary.md."""
    bad = {b["ns"]: b["error"] for b in scan.get("bad_rules") or []}
    n_clean = sum(n for s, n in scan["files"].items() if s.startswith("clean:"))
    all_by_family = defaultdict(list)
    for r in manifest:
        all_by_family[r["family"]].append(r["sha256"])
    tests = {f: v["test"] for f, v in sp["families"].items()}
    string_rows = []
    for r in rows:
        fam = r["family"]
        others = [s for f, v in all_by_family.items() if f != fam for s in v]
        if not r.get("_ns") or r["_ns"] in bad:
            r.update(n_test=len(tests.get(fam, [])), tp=0, fn=len(tests.get(fam, [])),
                     recall=0.0, precision=None, fp_other=0, fp_clean=0, n_other=len(others),
                     n_clean=n_clean, fpr_clean=0.0, fpr_other=0.0, compiled=False,
                     scan_error=bad.get(r.get("_ns"), "did not compile"))
            r.pop("_ns", None)
        else:
            r.update(evaluate_rule(scan["hits"], r["_ns"], r["rule_text"],
                                   test=tests.get(fam, []), others=others, confirmed=confirmed,
                                   n_clean=n_clean))
            for s in rule_strings(r["rule_text"]):
                key = f"{s['rule']}:{s['id']}"
                string_rows.append({"family": fam, "input": r["input"], "config": r["config"],
                                    "run": r["run"], "rule": s["rule"], "role": s["role"],
                                    "string_id": s["id"], "tier": s["tier"], "kind": s["kind"],
                                    "value": s["value"][:120],
                                    "tp_samples": r["_strings_tp"].get(key, 0),
                                    "fp_matches": r["_strings_fp"].get(key, 0), "_ns": r["_ns"]})
        r.update(effective(r))
    refs = {}
    for fam in families:
        if fam in sp["families"] and ref:
            others = [s for f, v in all_by_family.items() if f != fam for s in v]
            refs[fam] = reference_baseline(ref, fam, sp["families"][fam], others, confirmed)
    kinds = kind_contribution(scan["hits"], rows, string_rows, tests)
    rows = merge_clusters(rows, scan["hits"], tests,
                          lambda fam: [s for f, v in all_by_family.items() if f != fam for s in v],
                          n_clean)
    info = {"families": {}, "clean": {k: v for k, v in scan["files"].items()
                                      if k.startswith("clean:")}}
    for fam in families:
        part = sp["families"].get(fam, {"train": [], "test": []})
        info["families"][fam] = {
            "samples": len(all_by_family.get(fam, [])),
            "confirmed": sum(1 for s in all_by_family.get(fam, []) if s in confirmed),
            "train": len(part["train"]), "test": len(part["test"]),
            "test_confirmed": sum(1 for s in part["test"] if s in confirmed)}
    with open(os.path.join(out_dir, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=RESULT_COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(out_dir, "per_string_hits.csv"), "w", newline="",
              encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=STRING_COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(string_rows)
    with open(os.path.join(out_dir, "scan.json"), "w", encoding="utf-8") as f:
        json.dump({"files": scan["files"], "hits": scan["hits"],
                   "ns": {r["rule_file"]: r.get("_ns") for r in rows}}, f)
    inputs = list(dict.fromkeys(r["input"] for r in rows))
    summary = summarise(rows, refs, kinds, info, configs, inputs, args_text, min_recall)
    with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary)
    return summary

def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--families", default=",".join(dl.families_from_env()))
    ap.add_argument("--configs", default=",".join(DEFAULT_CONFIGS))
    ap.add_argument("--inputs", default="train,report")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--min-recall", type=float, default=sample_scan.DATASET_MIN_RECALL)
    ap.add_argument("--out", default=None)
    ap.add_argument("--from", dest="from_dir", default=None,
                    help="rebuild an earlier run's results from its saved rules (rescan only)")
    ap.add_argument("--recheck-static", "--recheck-env1", dest="recheck_static",
                    action="store_true",
                    help="with --from: re-run static validation with the current benign "
                         "corpus (--recheck-env1: deprecated alias)")
    ap.add_argument("--train-mode", choices=("k", "clusters"),
                    default=dl.train_mode(),
                    help="clusters (default): one rule per variant cluster of the training "
                         "samples, scored together; k: one rule from the K training samples")
    args = ap.parse_args(argv)
    if args.repeat < 1:
        sys.exit("--repeat must be at least 1")
    main.LLM_TEMPERATURE = args.temperature
    families = [f.strip() for f in args.families.split(",") if f.strip()]
    sp = dl.load_json("split.json")
    manifest = dl.load_json("manifest.json")
    if not sp or not manifest:
        sys.exit("run build_dataset.py --label-check --split --artifacts first")
    labels = (dl.load_json("labels.json") or {}).get("samples", {})
    confirmed = {s for s, v in labels.items() if v.get("confirmed")}
    ref = dl.load_json("reference_scan.json") or {}
    stamp = time.strftime("%Y%m%d_%H%M%S")
    c = kali.LabConfig.from_env()
    kali.check_target(c.host, c.subnet)
    args_text = "python eval/dataset/run_dataset_eval.py " + " ".join(argv or sys.argv[1:])

    if args.from_dir:
        out_dir = args.from_dir
        rows = load_saved(out_dir)
        configs = list(dict.fromkeys(r["config"] for r in rows))
        if args.recheck_static:
            for r in rows:
                if not r["compiled"]:
                    continue
                path = os.path.join(out_dir, "artifacts_used", r["artifact"])
                with open(path, encoding="utf-8", errors="ignore") as f:
                    text = f.read()
                new = asyncio.run(static_for(r, text))
                print(f"[static] {r['rule_file']}: {r['static_status']} -> "
                      f"{new['static_status']} (clean-corpus hits {new['benign_hits']}; "
                      f"{new['static_fails'] or 'no fail'})", flush=True)
                r["static_status_before"] = r["static_status"]
                r.update(static_status=new["static_status"], static_fails=new["static_fails"],
                         confidence=new["confidence"])
        scan = scan_on_kali(c, rows, stamp)
    else:
        configs = [run_eval.parse_config(x.strip()).get("name")
                   for x in args.configs.split(",") if x.strip()]
        out_dir = args.out or os.path.join(dl.OUT, stamp)
        os.makedirs(os.path.join(out_dir, "rules"), exist_ok=True)
        inputs = [i.strip() for i in args.inputs.split(",") if i.strip()]
        jobs = build_jobs(families, [run_eval.parse_config(x) for x in configs], inputs,
                          args.repeat, args.train_mode)
        rows = asyncio.run(generate(jobs, out_dir))
        scan = scan_on_kali(c, rows, stamp)
    summary = finish(rows, scan, sp=sp, manifest=manifest, confirmed=confirmed, ref=ref,
                     families=families, out_dir=out_dir, args_text=args_text,
                     min_recall=args.min_recall, configs=configs)
    print(summary)
    print(f"\n[done] {out_dir}")

if __name__ == "__main__":
    main_cli()
