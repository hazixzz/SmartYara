"""Like-for-like comparison (Phase 3D, final): Gemini K=3 vs Gemini variant
clusters vs the YARA-Forge reference, on the SAME test samples per family as
the recall experiment (the family's samples minus the 5-sample training pool).
Offline: only the Kali VM (samples, scanned there) and the LLM are used.

  python eval/dataset/final_comparison.py
  python eval/dataset/final_comparison.py --repeat 3 --families LockBit,Remcos

For every family and variant: recall over all test samples and over the
label-confirmed ones only, precision, FPR clean (all clean files) and FPR
other (other families' samples); raw and effective (rules static validation
FAILs count as 0 detections and 0 FP). Gemini variants run --repeat times at
temperature 0 (the strings artifacts are built once; only generation
repeats); the table shows mean and min-max. The reference rules are scored
from the saved reference scan on the same test samples; "best single rule" is
chosen on the training pool.

The decision rule (--decide): clusters becomes the dataset-evaluation default
only if, in EVERY run, its effective macro recall is higher than K=3's and it
has 0 false positives (clean and other families). The script reports the
decision; changing the default is done in code/README.

Output: eval/dataset/out/final_comparison/ (summary.md, results.csv, rules/,
artifacts_used/, decision.json).
"""
import argparse, asyncio, csv, json, os, statistics, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_dataset_eval as rde   # noqa: E402  (imports run_eval -> main with a temp DB)
import dataset_lib as dl   # noqa: E402
from validation import kali, sample_scan   # noqa: E402

run_eval, main = rde.run_eval, rde.main
FAMILIES = "LockBit,RedLineStealer,Remcos,AsyncRAT"
CONFIG = "gemini:structured:rag"
VARIANTS = ("k3", "clusters")
COLUMNS = ["family", "variant", "run", "rules", "blocked", "n_test", "n_test_confirmed",
           "tp", "recall", "recall_confirmed", "precision", "fp_clean", "fp_other",
           "fpr_clean", "fpr_other", "eff_tp", "eff_recall", "eff_recall_confirmed",
           "eff_precision", "eff_fp_clean", "eff_fp_other", "eff_fpr_clean", "eff_fpr_other",
           "rule_files"]

def score(hits, rows, *, test, confirmed_test, others, n_clean) -> dict:
    """Raw and effective numbers for one variant x run (one or more rules)."""
    live = [r for r in rows if r.get("_ns")]
    allowed = [r for r in live if not rde.is_blocked(r)]
    kw = dict(others=others, n_clean=n_clean)
    raw = rde.group_metrics(hits, live, test=test, **kw)
    raw_c = rde.group_metrics(hits, live, test=confirmed_test, **kw)
    eff = rde.group_metrics(hits, allowed, test=test, **kw)
    eff_c = rde.group_metrics(hits, allowed, test=confirmed_test, **kw)
    return {"rules": len(rows), "blocked": sum(1 for r in rows if rde.is_blocked(r)),
            "n_test": raw["n_positive"], "n_test_confirmed": raw_c["n_positive"],
            "tp": raw["tp"], "recall": raw["recall"], "recall_confirmed": raw_c["recall"],
            "precision": raw["precision"], "fp_clean": raw["fp_clean"],
            "fp_other": raw["fp_other"], "fpr_clean": raw["fpr_clean"],
            "fpr_other": raw["fpr_other"], "eff_tp": eff["tp"], "eff_recall": eff["recall"],
            "eff_recall_confirmed": eff_c["recall"], "eff_precision": eff["precision"],
            "eff_fp_clean": eff["fp_clean"], "eff_fp_other": eff["fp_other"],
            "eff_fpr_clean": eff["fpr_clean"], "eff_fpr_other": eff["fpr_other"],
            "rule_files": "; ".join(r["rule_file"] for r in rows)}

def reference_rows(ref: dict, family: str, pool: list[str], test: list[str],
                   confirmed: set, others: list[str]) -> list[dict]:
    """The family's YARA-Forge rules on exactly these test samples."""
    base = rde.reference_baseline(ref, family, {"train": pool, "test": test}, others, confirmed)
    hits = [h for h in ref.get("hits") or [] if dl.rule_matches_family(h["rule"], family)]
    n_clean = sum(n for s, n in (ref.get("files") or {}).items() if s.startswith("clean:"))
    ct = [s for s in test if s in confirmed]
    out = []
    for variant, rule_filter in (("reference (all family rules)", None),
                                 ("reference (best single rule)", base["best"])):
        hs = [h for h in hits if rule_filter is None or h["rule"] == rule_filter]
        if variant.endswith("single rule)") and not base["best"]:
            hs = []
        m = sample_scan.compute_metrics(hs, positives=test, others=others, n_clean=n_clean)
        mc = sample_scan.compute_metrics(hs, positives=ct, others=others, n_clean=n_clean)
        row = {"family": family, "variant": variant, "run": 1,
               "rules": base["rules"] if rule_filter is None else int(bool(base["best"])),
               "blocked": 0, "n_test": m["n_positive"], "n_test_confirmed": mc["n_positive"],
               "tp": m["tp"], "recall": m["recall"], "recall_confirmed": mc["recall"],
               "precision": m["precision"], "fp_clean": m["fp_clean"], "fp_other": m["fp_other"],
               "fpr_clean": m["fpr_clean"], "fpr_other": m["fpr_other"],
               "rule_files": rule_filter or ("; ".join(sorted({h["rule"] for h in hs})) or "-")}
        row.update({f"eff_{k}": row[k] for k in ("tp", "recall", "recall_confirmed", "precision",
                                                 "fp_clean", "fp_other", "fpr_clean",
                                                 "fpr_other")})
        out.append(row)
    return out

# ── summary ──────────────────────────────────────────────────────────────────
def _vals(rows, key):
    return [float(r[key]) for r in rows if r.get(key) not in (None, "")]

def mean_range(rows, key, pct=True, digits=0) -> str:
    v = _vals(rows, key)
    if not v:
        return "-"
    f = (lambda x: f"{100 * x:.{digits}f}%") if pct else (lambda x: f"{x:.{digits}f}")
    if min(v) == max(v):
        return f(v[0])            # the same in every run
    return f"{f(statistics.mean(v))} ({f(min(v))}–{f(max(v))})"

def macro_per_run(results, families, variant, key) -> list[float]:
    """The macro average of key over the families, one value per run. A
    family with no row counts as 0; a family whose value is undefined (e.g.
    label-confirmed recall with no confirmed test sample) is left out."""
    runs = sorted({int(r["run"]) for r in results if r["variant"] == variant})
    out = []
    for run in runs:
        rs = [r for r in results if r["variant"] == variant and int(r["run"]) == run]
        vals = []
        for f in families:
            row = next((r for r in rs if r["family"] == f), None)
            if row is None:
                vals.append(0.0)
            elif row.get(key) not in (None, ""):
                vals.append(float(row[key]))
        out.append(statistics.mean(vals) if vals else 0.0)
    return out

def decide(results, families) -> dict:
    k3 = macro_per_run(results, families, "k3", "eff_recall")
    cl = macro_per_run(results, families, "clusters", "eff_recall")
    fp = [sum(int(r["eff_fp_clean"]) + int(r["eff_fp_other"]) for r in results
              if r["variant"] == "clusters" and r["run"] == run)
          for run in sorted({r["run"] for r in results if r["variant"] == "clusters"})]
    beats = len(k3) == len(cl) and len(cl) > 0 and all(c > k for c, k in zip(cl, k3))
    zero_fp = all(x == 0 for x in fp)
    return {"k3_macro_eff_recall_per_run": k3, "clusters_macro_eff_recall_per_run": cl,
            "clusters_eff_fp_per_run": fp, "clusters_beats_k3_every_run": beats,
            "clusters_zero_fp_every_run": zero_fp, "switch_default": beats and zero_fp}

def summarise(results, families, decision, info, args_text) -> str:
    variants = list(dict.fromkeys(r["variant"] for r in results))
    L = [f"# Final like-for-like comparison ({time.strftime('%Y-%m-%d %H:%M')})", "",
         f"Command: `{args_text}`  ",
         f"Gemini config `{CONFIG}`, temperature {main.LLM_TEMPERATURE}, {info['repeat']} run(s); "
         "the reference has no randomness (1 run). Every row of a family uses the SAME test "
         "samples (the family's samples minus the 5-sample training pool). Gemini cells: mean "
         "(min–max over runs), or one value when every run gave the same. Label-confirmed "
         "macro averages leave out families with no confirmed test sample. Recall is "
         "effective (rules blocked by static validation count as 0); raw recall "
         "is in results.csv and in the last table. FPR clean is over "
         f"{info['n_clean']} clean files, FPR other over {info['n_other']} other-family samples.",
         "", "| Family | Test (confirmed) | Variant | Rules (blocked) | Recall | Recall, label-confirmed "
         "only | Precision | FPR clean | FPR other |", "|---|---|---|---|---|---|---|---|---|"]
    for fam in families:
        for v in variants:
            rs = [r for r in results if r["family"] == fam and r["variant"] == v]
            if not rs:
                continue
            rules = f"{mean_range(rs, 'rules', pct=False)} ({mean_range(rs, 'blocked', pct=False)})"
            L.append(f"| {fam} | {rs[0]['n_test']} ({rs[0]['n_test_confirmed']}) | {v} | {rules} | "
                     f"{mean_range(rs, 'eff_recall')} | {mean_range(rs, 'eff_recall_confirmed')} | "
                     f"{mean_range(rs, 'eff_precision')} | {mean_range(rs, 'eff_fpr_clean', digits=2)} | "
                     f"{mean_range(rs, 'eff_fpr_other', digits=2)} |")
    L += ["", "## 4-family macro average (same families for every row)", "",
          "| Variant | Runs | Macro recall (effective) | Macro recall, label-confirmed only | "
          "Macro recall (raw) | Total FP clean + other (effective, all runs) |",
          "|---|---|---|---|---|---|"]
    for v in variants:
        per = {k: macro_per_run(results, families, v, k)
               for k in ("eff_recall", "eff_recall_confirmed", "recall")}
        fp = sum(int(r["eff_fp_clean"]) + int(r["eff_fp_other"]) for r in results
                 if r["variant"] == v)

        def fmt(xs):
            if not xs:
                return "-"
            m = statistics.mean(xs)
            return (f"{100 * m:.0f}%" if min(xs) == max(xs)
                    else f"{100 * m:.0f}% ({100 * min(xs):.0f}–{100 * max(xs):.0f}%)")
        L.append(f"| {v} | {len(per['recall'])} | {fmt(per['eff_recall'])} | "
                 f"{fmt(per['eff_recall_confirmed'])} | {fmt(per['recall'])} | {fp} |")
    L += ["", "## Decision rule", "",
          "Clusters becomes the dataset-evaluation default only if its effective macro recall "
          "beats K=3 in EVERY run and it has 0 false positives (clean and other families) in "
          "every run.", "",
          f"- K=3 effective macro recall per run: "
          f"{', '.join(f'{100 * x:.0f}%' for x in decision['k3_macro_eff_recall_per_run'])}",
          f"- clusters effective macro recall per run: "
          f"{', '.join(f'{100 * x:.0f}%' for x in decision['clusters_macro_eff_recall_per_run'])}",
          f"- clusters false positives per run: {decision['clusters_eff_fp_per_run']}",
          f"- **{'Switch the default to clusters' if decision['switch_default'] else 'Keep K=3 as the default'}**"
          f" (beats K=3 in every run: {decision['clusters_beats_k3_every_run']}; 0 FP in every "
          f"run: {decision['clusters_zero_fp_every_run']})", "",
          "## Per run (Gemini)", "",
          "| Family | Variant | Run | Rules (blocked) | Recall raw | Recall effective | FP clean+other |",
          "|---|---|---|---|---|---|---|"]
    for r in results:
        if r["variant"] in VARIANTS:
            L.append(f"| {r['family']} | {r['variant']} | {r['run']} | {r['rules']} ({r['blocked']}) | "
                     f"{rde._f(r['recall'])} | {rde._f(r['eff_recall'])} | "
                     f"{r['fp_clean']}+{r['fp_other']} |")
    return "\n".join(L) + "\n"

# ── main ─────────────────────────────────────────────────────────────────────
def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--families", default=FAMILIES)
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--k-max", type=int, default=5)
    ap.add_argument("--k-small", type=int, default=3)
    ap.add_argument("--threshold", type=float, default=0.25)
    ap.add_argument("--max-clusters", type=int, default=3)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--out", default=os.path.join(dl.OUT, "final_comparison"))
    ap.add_argument("--summary-only", action="store_true",
                    help="rebuild summary.md and decision.json from OUT/results.csv")
    args = ap.parse_args(argv)
    if args.repeat < 1:
        sys.exit("--repeat must be at least 1")
    main.LLM_TEMPERATURE = args.temperature
    families = [f.strip() for f in args.families.split(",") if f.strip()]
    if args.summary_only:
        with open(os.path.join(args.out, "results.csv"), encoding="utf-8") as f:
            results = [dl.upgrade_row(r) for r in csv.DictReader(f)]
        for r in results:
            r["run"] = int(r["run"])
        decision = decide(results, families)
        runs = max(r["run"] for r in results if r["variant"] in VARIANTS)
        summary = summarise(results, families, decision,
                            {"repeat": runs, "n_clean": 1500, "n_other": 120},
                            f"python eval/dataset/final_comparison.py --repeat {runs}")
        with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8") as f:
            f.write(summary)
        with open(os.path.join(args.out, "decision.json"), "w", encoding="utf-8") as f:
            json.dump(decision, f, indent=1)
        print(summary)
        return
    manifest = dl.load_json("manifest.json")
    ref = dl.load_json("reference_scan.json") or {}
    if not manifest or not ref:
        sys.exit("run build_dataset.py --label-check first")
    labels = (dl.load_json("labels.json") or {}).get("samples", {})
    confirmed = {s for s, v in labels.items() if v.get("confirmed")}
    c = kali.LabConfig.from_env()
    kali.check_target(c.host, c.subnet)
    out = args.out
    for sub in ("rules", "artifacts_used"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)
    config = run_eval.parse_config(CONFIG)
    by_family = {}
    for m in manifest:
        by_family.setdefault(m["family"], []).append(m["sha256"])

    # 1. artifacts (deterministic; built once on Kali)
    plans = []
    for fam in families:
        es = dl.experiment_split(manifest, fam, args.k_max, confirmed=confirmed)
        pool, test = es["pool"], es["test"]
        assert not set(pool) & set(test), "a training sample is in the test set"
        small = pool[:args.k_small]
        info = kali.tool(c, "strings", {"shas": small, "min_samples": 2}, timeout=3600)
        k3_text, _ = dl.build_artifact(fam, info, k=len(small), min_samples=2)
        sets = kali.tool(c, "string_sets", {"shas": pool}, timeout=3600)["sets"]
        groups = dl.cluster_samples(pool, [set(s) for s in sets], args.threshold,
                                    args.max_clusters)
        cl_texts = []
        for g in groups:
            ms = 2 if len(g) > 1 else 1
            info = kali.tool(c, "strings", {"shas": g, "min_samples": ms}, timeout=3600)
            cl_texts.append(dl.build_artifact(fam, info, k=len(g), min_samples=ms)[0])
        print(f"[plan] {fam}: test {len(test)} ({sum(1 for s in test if s in confirmed)} "
              f"confirmed), pool {len(pool)}, clusters {[len(g) for g in groups]}", flush=True)
        plans.append({"family": fam, "pool": pool, "test": test,
                      "texts": {"k3": [k3_text], "clusters": cl_texts}})

    # 2. Gemini rules, --repeat times
    async def generate_all():
        rows = []
        for run in range(1, args.repeat + 1):
            for p in plans:
                for variant, texts in p["texts"].items():
                    for n, text in enumerate(texts, 1):
                        name = (f"{dl.safe_name(p['family'])}__{variant}"
                                f"{'__c' + str(n) if variant == 'clusters' else ''}")
                        if run == 1:
                            with open(os.path.join(out, "artifacts_used", name + ".txt"), "w",
                                      encoding="utf-8") as f:
                                f.write(text)
                        rule_file = f"{name}__run{run}.yar"
                        print(f"[gen] run {run}: {name}", flush=True)
                        r = await run_eval.run_one(name + ".txt", text.encode(), config,
                                                   use_nlp=False)
                        with open(os.path.join(out, "rules", rule_file), "w",
                                  encoding="utf-8") as f:
                            f.write(r["rule_text"] + "\n")
                        print(f"      -> {r['generated_by']}, static={r.get('static_status')}",
                              flush=True)
                        rows.append({"family": p["family"], "variant": variant, "run": run,
                                     "rule_file": rule_file, **r})
        return rows

    rows = asyncio.run(generate_all())

    # 3. one scan on Kali, then scores on the same test samples
    stamp = time.strftime("%Y%m%d_%H%M%S")
    scan = rde.scan_on_kali(c, rows, stamp)
    bad = {b["ns"] for b in scan.get("bad_rules") or []}
    for r in rows:
        if r.get("_ns") in bad:
            r.pop("_ns")
            r["compiled"] = False
        if r.get("_ns"):
            r["_main"] = (sample_scan.rule_names(r["rule_text"]) or [""])[0]
    n_clean = sum(n for s, n in scan["files"].items() if s.startswith("clean:"))
    results = []
    n_other = 0
    for p in plans:
        fam = p["family"]
        others = [s for f, v in by_family.items() if f != fam for s in v]
        n_other = len(others)
        ct = [s for s in p["test"] if s in confirmed]
        for variant in VARIANTS:
            for run in range(1, args.repeat + 1):
                vr = [r for r in rows if r["family"] == fam and r["variant"] == variant
                      and r["run"] == run]
                results.append({"family": fam, "variant": variant, "run": run,
                                **score(scan["hits"], vr, test=p["test"], confirmed_test=ct,
                                        others=others, n_clean=n_clean)})
        results += reference_rows(ref, fam, p["pool"], p["test"], confirmed, others)
    decision = decide(results, families)
    with open(os.path.join(out, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(results)
    with open(os.path.join(out, "decision.json"), "w", encoding="utf-8") as f:
        json.dump(decision, f, indent=1)
    summary = summarise(results, families, decision,
                        {"repeat": args.repeat, "n_clean": n_clean, "n_other": n_other},
                        "python eval/dataset/final_comparison.py " + " ".join(argv or sys.argv[1:]))
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary)
    print(summary)
    print(f"[done] {out}")

if __name__ == "__main__":
    main_cli()
