"""Evaluate generated rules on the labelled dataset in the Kali lab (Phase 3D).

Run from backend/ after build_dataset.py (download, label check, clean set,
split, artifacts):
  python eval/dataset/run_dataset_eval.py
  python eval/dataset/run_dataset_eval.py --configs gemini:structured:rag --repeat 3

For each family x input x config (x run):
  1. generate the rule with the normal pipeline (threat intel, tiers,
     diversity, Environment 1) via eval/run_eval.py:run_one, at temperature 0
  2. scan it ON KALI with `yara -s` over the family's TEST samples, every
     other family's samples and the clean set (Windows + Linux)
  3. TP / FN / recall, FP on other families / clean files, precision, and
     which strings matched; the main rule and the companion (ransom-note)
     rule are counted separately
  4. baseline: the family's YARA-Forge reference rules on the same samples
Inputs: "train" = eval/dataset/artifacts/<family>_train.txt (strings shared by
the training samples), "report" = eval/dataset/reports/<family>.txt if you
added a real report (Option A).

Outputs in eval/dataset/out/<timestamp>/ (git-ignored): results.csv,
per_string_hits.csv, summary.md and rules/. No sample hashes are written.
"""
import argparse, asyncio, csv, os, statistics, sys, time
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(BACKEND, "eval"))
sys.path.insert(0, HERE)
import run_eval   # noqa: E402  (sets a temporary DB, then imports main)
import dataset_lib as dl   # noqa: E402
from validation import kali, sample_scan   # noqa: E402
from intel.analyze import parse_rules   # noqa: E402

main = run_eval.main
DEFAULT_CONFIGS = ["gemini:structured:rag", "gemini:structured:norag",
                   "ollama:structured:rag", "template"]
CLEAN_SETS = ["clean:windows", "clean:linux"]

RESULT_COLUMNS = [
    "family", "input", "config", "run", "generated_by", "compiled", "env1_status", "env1_fails",
    "confidence", "target_type", "target_family", "n_strong", "n_medium", "n_weak",
    "companion_rule", "n_test", "tp", "fn", "recall", "precision", "fp_other", "fp_clean",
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
    together, and the single rule that is best on the TRAINING samples."""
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
                                          others=others, n_clean=n_clean) if best else None)
    return {"rules": len(names), "union": union, "union_confirmed": union_c, "best": best,
            "best_metrics": best_m}

# ── generation + scan ────────────────────────────────────────────────────────
async def generate(jobs: list[dict], out_dir: str) -> list[dict]:
    rows = []
    for j in jobs:
        tag = f"{j['family']} [{j['input']}] :: {j['config']['name']}" + (
            f" (run {j['run']})" if j["repeat"] > 1 else "")
        print(f"[gen] {tag}", flush=True)
        r = await run_eval.run_one(j["artifact"], j["data"], j["config"], use_nlp=False)
        rule_file = (f"{dl.safe_name(j['family'])}__{j['input']}__"
                     f"{j['config']['name'].replace(':', '_')}"
                     f"{'__run' + str(j['run']) if j['repeat'] > 1 else ''}.yar")
        with open(os.path.join(out_dir, "rules", rule_file), "w", encoding="utf-8") as f:
            f.write(r["rule_text"] + "\n")
        print(f"      -> {r['generated_by']}, compiled={r['compiled']}, env1="
              f"{r.get('env1_status')}, confidence={r.get('confidence')}, "
              f"{r['latency_s']}s", flush=True)
        rows.append({"family": j["family"], "input": j["input"], "config": j["config"]["name"],
                     "run": j["run"], "rule_file": rule_file, **r})
    return rows

def scan_on_kali(c, rows: list[dict], stamp: str) -> dict:
    """Upload every compiled rule (one namespace each) and scan once."""
    remote_dir = f"{c.dataset_dir}/rules/eval-{stamp}"
    rules = []
    for i, r in enumerate(rows):
        if not r["compiled"]:
            continue
        r["_ns"] = f"g{i:03d}"
        path = f"{remote_dir}/{r['_ns']}.yar"
        kali.put_text(c, path, r["rule_text"])
        rules.append({"ns": r["_ns"], "path": path})
    if not rules:
        return {"files": {}, "hits": [], "bad_rules": []}
    print(f"[scan] {len(rules)} rules on Kali over all samples + clean files ...", flush=True)
    started = time.time()
    scan = kali.tool(c, "scan", {"rules": rules, "families": "all", "clean": CLEAN_SETS,
                                 "with_strings": True, "threads": 4, "timeout": 60},
                     timeout=6 * 3600)
    print(f"[scan] done in {time.time() - started:.0f} s; files {scan['files']}", flush=True)
    return scan

# ── summary ──────────────────────────────────────────────────────────────────
def _f(v, pct=True):
    if v in (None, ""):
        return "-"
    return f"{100 * float(v):.0f}%" if pct else f"{float(v):.1f}"

def _mean(vals):
    vals = [float(v) for v in vals if v not in (None, "")]
    return statistics.mean(vals) if vals else None

def env1_gate_lines(rows: list[dict], configs: list[str], inputs: list[str]) -> list[str]:
    """Rules Environment 1 FAILs can't be approved in the app. This table
    shows the numbers for the rules an analyst could actually approve, next
    to the ones Env1 blocks."""
    L = ["## Effect of the Environment 1 gate (FAIL = approval blocked in the app)", "",
         "| Input | Config | Rules Env1 lets through | Their macro recall | Their FP clean + other | "
         "Rules Env1 blocks | Their FP clean + other |", "|---|---|---|---|---|---|---|"]
    for inp in inputs:
        for cfg_name in configs:
            rs = [r for r in rows if r["input"] == inp and r["config"] == cfg_name]
            if not rs:
                continue
            ok = [r for r in rs if r.get("env1_status") in ("pass", "warn")]
            bad = [r for r in rs if r not in ok]
            fp = lambda xs: (f"{sum(int(x['fp_clean'] or 0) for x in xs)} + "
                             f"{sum(int(x['fp_other'] or 0) for x in xs)}")
            L.append(f"| {inp} | {cfg_name} | {len(ok)}/{len(rs)} | "
                     f"{_f(_mean(r['recall'] for r in ok))} | {fp(ok)} | {len(bad)} | {fp(bad)} |")
    return L + [""]

def summarise(rows, refs, kinds, dataset_info, configs, inputs, args_text, min_recall) -> str:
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
    for inp in inputs:
        sub = [r for r in rows if r["input"] == inp]
        if not sub:
            continue
        L += [f"## Per family: input `{inp}` (recall / precision / FP clean+other)", "",
              "| Family | " + " | ".join(c for c in configs) +
              " | Reference (all family rules) | Reference (best single rule) |",
              "|---|" + "---|" * (len(configs) + 2)]
        for fam in dataset_info["families"]:
            if not any(r["family"] == fam for r in sub):
                continue
            cells = []
            for cfg_name in configs:
                rs = [r for r in sub if r["family"] == fam and r["config"] == cfg_name]
                if not rs:
                    cells.append("-")
                    continue
                cells.append(f"{_f(_mean(r['recall'] for r in rs))} / "
                             f"{_f(_mean(r['precision'] for r in rs))} / "
                             f"{sum(int(r['fp_clean'] or 0) for r in rs)}+"
                             f"{sum(int(r['fp_other'] or 0) for r in rs)}")
            ref = refs.get(fam)
            if ref and ref["rules"]:
                u, b = ref["union"], ref["best_metrics"]
                cells.append(f"{_f(u['recall'])} / {_f(u['precision'])} / "
                             f"{u['fp_clean']}+{u['fp_other']} ({ref['rules']} rules)")
                cells.append(f"{_f(b['recall'])} / {_f(b['precision'])} / "
                             f"{b['fp_clean']}+{b['fp_other']}")
            else:
                cells += ["no reference rule", "-"]
            L.append(f"| {fam} | " + " | ".join(cells) + " |")
        L.append("")
    L += ["## Overall (macro average over families)", "",
          "| Input | Config | Rules | Compiled | Macro recall | Macro precision | "
          f"Families with recall >= {min_recall:.0%} | FP clean (total) | FP other families "
          "(total) | Env1 pass/warn/fail | Confidence high/med/low |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for inp in inputs:
        for cfg_name in configs:
            rs = [r for r in rows if r["input"] == inp and r["config"] == cfg_name]
            if not rs:
                continue
            fams = defaultdict(list)
            for r in rs:
                fams[r["family"]].append(r)
            rec = _mean(_mean(r["recall"] for r in v) for v in fams.values())
            pre = _mean(_mean(r["precision"] for r in v) for v in fams.values())
            good = sum(1 for v in fams.values()
                       if (_mean(r["recall"] for r in v) or 0) >= min_recall)
            env = [r.get("env1_status") for r in rs]
            conf = [r.get("confidence") for r in rs]
            L.append(f"| {inp} | {cfg_name} | {len(rs)} | {sum(bool(r['compiled']) for r in rs)}"
                     f" | {_f(rec)} | {_f(pre)} | {good}/{len(fams)} | "
                     f"{sum(int(r['fp_clean'] or 0) for r in rs)} | "
                     f"{sum(int(r['fp_other'] or 0) for r in rs)} | "
                     f"{env.count('pass')}/{env.count('warn')}/{env.count('fail')} | "
                     f"{conf.count('high')}/{conf.count('medium')}/{conf.count('low')} |")
    ref_rows = [v for v in refs.values() if v["rules"]]
    if ref_rows:
        L.append(f"| - | reference (all family rules) | {sum(v['rules'] for v in ref_rows)} | - | "
                 f"{_f(_mean(v['union']['recall'] for v in ref_rows))} | "
                 f"{_f(_mean(v['union']['precision'] for v in ref_rows))} | "
                 f"{sum(1 for v in ref_rows if (v['union']['recall'] or 0) >= min_recall)}/"
                 f"{len(ref_rows)} | {sum(v['union']['fp_clean'] for v in ref_rows)} | "
                 f"{sum(v['union']['fp_other'] for v in ref_rows)} | - | - |")
        L.append(f"| - | reference (best single rule) | {len(ref_rows)} | - | "
                 f"{_f(_mean(v['best_metrics']['recall'] for v in ref_rows))} | "
                 f"{_f(_mean(v['best_metrics']['precision'] for v in ref_rows))} | "
                 f"{sum(1 for v in ref_rows if (v['best_metrics']['recall'] or 0) >= min_recall)}"
                 f"/{len(ref_rows)} | {sum(v['best_metrics']['fp_clean'] for v in ref_rows)} | "
                 f"{sum(v['best_metrics']['fp_other'] for v in ref_rows)} | - | - |")
    L += [""] + env1_gate_lines(rows, configs, inputs)
    L += ["## Label-unconfirmed samples: included vs excluded", "",
          "| Input | Config | Macro recall (all test samples) | Macro recall (label-confirmed "
          "only) | FP other families (all / confirmed only) |", "|---|---|---|---|---|"]
    for inp in inputs:
        for cfg_name in configs:
            rs = [r for r in rows if r["input"] == inp and r["config"] == cfg_name]
            if rs:
                L.append(f"| {inp} | {cfg_name} | {_f(_mean(r['recall'] for r in rs))} | "
                         f"{_f(_mean(r['recall_confirmed'] for r in rs))} | "
                         f"{sum(int(r['fp_other'] or 0) for r in rs)} / "
                         f"{sum(int(r['fp_other_confirmed'] or 0) for r in rs)} |")
    if ref_rows:
        L.append(f"| - | reference (all family rules) | "
                 f"{_f(_mean(v['union']['recall'] for v in ref_rows))} | "
                 f"{_f(_mean(v['union_confirmed']['recall'] for v in ref_rows))} (100% by "
                 f"construction: the label check uses these rules) | "
                 f"{sum(v['union']['fp_other'] for v in ref_rows)} / "
                 f"{sum(v['union_confirmed']['fp_other'] for v in ref_rows)} |")
    comp = [r for r in rows if r.get("companion_rule")]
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
    L += ["", "## Which string kinds carry detection (main rules)", "",
          "| Kind | Strings in rules | Matched >= 1 test sample | Share of true detections "
          "where this kind matched | FP matches |", "|---|---|---|---|---|"]
    for k in kinds:
        L.append(f"| {k['kind']} | {k['strings']} | {_f(k['hit_rate'])} | "
                 f"{_f(k['detection_share'])} | {k['fp_matches']} |")
    stab = run_eval.stability_table(
        [dict(r, artifact=f"{r['family']} [{r['input']}]") for r in rows],
        [run_eval.parse_config(c) for c in configs])
    if stab:
        L += ["", "## Stability"] + stab
        L += ["", "| Config | Family [input] | Recall per run |", "|---|---|---|"]
        for cfg_name in configs:
            per = defaultdict(list)
            for r in rows:
                if r["config"] == cfg_name:
                    per[f"{r['family']} [{r['input']}]"].append(r)
            for name, rs in per.items():
                L.append(f"| {cfg_name} | {name} | "
                         + ", ".join(_f(r["recall"]) for r in sorted(rs, key=lambda x: x["run"]))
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

# ── main ─────────────────────────────────────────────────────────────────────
def build_jobs(families, configs, inputs, repeat) -> list[dict]:
    jobs = []
    for fam in families:
        sources = {}
        if "train" in inputs:
            p = os.path.join(dl.ARTIFACTS, f"{dl.safe_name(fam)}_train.txt")
            if os.path.exists(p):
                sources["train"] = p
            else:
                print(f"[jobs] {fam}: no strings artifact ({p}); run build_dataset.py --artifacts")
        if "report" in inputs:
            p = dl.report_artifact(fam)
            if p:
                sources["report"] = p
        for inp, path in sources.items():
            with open(path, "rb") as f:
                data = f.read()
            for c in configs:
                for run in range(1, repeat + 1):
                    jobs.append({"family": fam, "input": inp, "config": c, "run": run,
                                 "repeat": repeat, "artifact": os.path.basename(path),
                                 "data": data})
    return jobs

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
    args = ap.parse_args(argv)
    if args.repeat < 1:
        sys.exit("--repeat must be at least 1")
    main.LLM_TEMPERATURE = args.temperature
    families = [f.strip() for f in args.families.split(",") if f.strip()]
    configs = [run_eval.parse_config(c.strip()) for c in args.configs.split(",") if c.strip()]
    inputs = [i.strip() for i in args.inputs.split(",") if i.strip()]
    sp = dl.load_json("split.json")
    manifest = dl.load_json("manifest.json")
    if not sp or not manifest:
        sys.exit("run build_dataset.py --label-check --split --artifacts first")
    labels = (dl.load_json("labels.json") or {}).get("samples", {})
    confirmed = {s for s, v in labels.items() if v.get("confirmed")}
    ref = dl.load_json("reference_scan.json") or {}
    stamp = time.strftime("%Y%m%d_%H%M%S")
    out_dir = args.out or os.path.join(dl.OUT, stamp)
    os.makedirs(os.path.join(out_dir, "rules"), exist_ok=True)

    c = kali.LabConfig.from_env()
    kali.check_target(c.host, c.subnet)
    rows = asyncio.run(generate(build_jobs(families, configs, inputs, args.repeat), out_dir))
    scan = scan_on_kali(c, rows, stamp)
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
            r.update(n_test=len(tests.get(fam, [])), tp=0, fn=len(tests.get(fam, [])), recall=0.0,
                     precision=None, fp_other=0, fp_clean=0,
                     scan_error=bad.get(r.get("_ns"), "did not compile"))
            r.pop("_ns", None)
            continue
        r.update(evaluate_rule(scan["hits"], r["_ns"], r["rule_text"], test=tests.get(fam, []),
                               others=others, confirmed=confirmed, n_clean=n_clean))
        for s in rule_strings(r["rule_text"]):
            key = f"{s['rule']}:{s['id']}"
            string_rows.append({"family": fam, "input": r["input"], "config": r["config"],
                                "run": r["run"], "rule": s["rule"], "role": s["role"],
                                "string_id": s["id"], "tier": s["tier"], "kind": s["kind"],
                                "value": s["value"][:120],
                                "tp_samples": r["_strings_tp"].get(key, 0),
                                "fp_matches": r["_strings_fp"].get(key, 0), "_ns": r["_ns"]})
    refs = {}
    for fam in families:
        if fam in sp["families"] and ref:
            others = [s for f, v in all_by_family.items() if f != fam for s in v]
            refs[fam] = reference_baseline(ref, fam, sp["families"][fam], others, confirmed)
    kinds = kind_contribution(scan["hits"], rows, string_rows, tests)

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
    summary = summarise(rows, refs, kinds, info, [cf["name"] for cf in configs],
                        [i for i in inputs if any(r["input"] == i for r in rows)],
                        "python eval/dataset/run_dataset_eval.py " + " ".join(argv or sys.argv[1:]),
                        args.min_recall)
    with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary)
    try:
        kali.run(c, f"rm -rf {c.dataset_dir}/rules/eval-{stamp}", timeout=60)
    except kali.LabError:
        pass
    print(summary)
    print(f"\n[done] {out_dir}")

if __name__ == "__main__":
    main_cli()
