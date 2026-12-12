"""Recall experiment on the labelled dataset in Environment 1: Kali analysis
lab (Phase 3D follow-up). Offline: only the Kali VM (samples) and the LLM are
used. Run from backend/:

  python eval/dataset/recall_experiment.py
  python eval/dataset/recall_experiment.py --families LockBit,Remcos --k-max 5

Variants per family, all scored on the SAME test set (the family's samples
minus the k_max training pool, so the comparison is fair):
  k3        strings shared by >= 2 of the first 3 training samples (as in 3D)
  k5        strings shared by >= 2 of all k_max (5) training samples
  clusters  the k_max training samples clustered by the Jaccard similarity of
            their filtered string sets (average linkage, at most 3 clusters);
            one rule per cluster; a test sample counts as detected if ANY
            cluster's main rule matches it (and any match on a clean file or
            another family counts as a false positive)
  report+k5 (only when eval/dataset/reports/<family>.txt exists) the real
            report followed by the k5 strings artifact
Rules: gemini:structured:rag (tiered) at temperature 0. "Effective" numbers
count a rule that static validation FAILs as 0 detections and 0 FP.

Outputs in eval/dataset/out/recall_<timestamp>/: results.csv, summary.md,
rules/, artifacts_used/, clusters.json.
"""
import argparse, asyncio, csv, json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_dataset_eval as rde   # noqa: E402  (imports run_eval -> main with a temp DB)
import dataset_lib as dl   # noqa: E402
from validation import kali, sample_scan   # noqa: E402

run_eval, main = rde.run_eval, rde.main
DEFAULT_FAMILIES = "LockBit,RedLineStealer,Remcos,AsyncRAT"
CONFIG = "gemini:structured:rag"
COLUMNS = ["family", "variant", "rules", "blocked", "n_train", "n_test", "tp", "recall",
           "precision", "fp_clean", "fp_other", "fpr_clean", "fpr_other", "eff_tp",
           "eff_recall", "eff_precision", "eff_fp_clean", "eff_fp_other", "eff_fpr_clean",
           "rule_files", "static"]

group_metrics = rde.group_metrics     # one detector = several rules (clusters)

def variant_row(family, variant, rows, hits, *, test, others, n_clean, n_train) -> dict:
    ok = [r for r in rows if r.get("_ns")]
    raw = group_metrics(hits, ok, test=test, others=others, n_clean=n_clean)
    allowed = [r for r in ok if not rde.is_blocked(r)]
    eff = group_metrics(hits, allowed, test=test, others=others, n_clean=n_clean)
    return {"family": family, "variant": variant, "rules": len(rows),
            "blocked": sum(1 for r in rows if rde.is_blocked(r)), "n_train": n_train,
            "n_test": raw["n_positive"], "tp": raw["tp"], "recall": raw["recall"],
            "precision": raw["precision"], "fp_clean": raw["fp_clean"],
            "fp_other": raw["fp_other"], "fpr_clean": raw["fpr_clean"],
            "fpr_other": raw["fpr_other"], "eff_tp": eff["tp"], "eff_recall": eff["recall"],
            "eff_precision": eff["precision"], "eff_fp_clean": eff["fp_clean"],
            "eff_fp_other": eff["fp_other"], "eff_fpr_clean": eff["fpr_clean"],
            "rule_files": "; ".join(r["rule_file"] for r in rows),
            "static": "; ".join(f"{r.get('static_status')}" for r in rows)}

def artifact_for(c, family, shas, min_samples, label) -> str:
    info = kali.tool(c, "strings", {"shas": shas, "min_samples": min_samples}, timeout=3600)
    text, stats = dl.build_artifact(family, info, k=len(shas), min_samples=min_samples)
    print(f"[artifact] {family} {label}: {len(shas)} samples, shared {stats['shared_total']}, "
          f"in artifact {stats['in_artifact']}", flush=True)
    return text

def summarise(results, families, variants, args_text) -> str:
    pct = rde._f
    L = [f"# Recall experiment ({time.strftime('%Y-%m-%d %H:%M')})", "",
         f"Command: `{args_text}`  ",
         f"Config `{CONFIG}`, temperature {main.LLM_TEMPERATURE}. Every variant of a family is "
         "scored on the SAME test set. Each cell: raw (effective). Effective = rules static "
         "validation FAILs count as 0 detections and 0 FP.", "",
         "| Family | Variant | Rules (blocked) | Train | Test | Recall | Precision | "
         "FP clean | FP other | FPR clean | FPR other |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for fam in families:
        for r in [x for x in results if x["family"] == fam]:
            L.append(f"| {fam} | {r['variant']} | {r['rules']} ({r['blocked']}) | {r['n_train']} | "
                     f"{r['n_test']} | {pct(r['recall'])} ({pct(r['eff_recall'])}) | "
                     f"{pct(r['precision'])} ({pct(r['eff_precision'])}) | "
                     f"{r['fp_clean']} ({r['eff_fp_clean']}) | {r['fp_other']} ({r['eff_fp_other']}) | "
                     f"{rde._rate(r['fpr_clean'])} | {rde._rate(r['fpr_other'])} |")
    L += ["", "## Macro average over the same families", "",
          "| Variant | Families | Macro recall (raw) | Macro recall (effective) | "
          "Macro precision (effective) | FP clean (eff.) | FP other (eff.) |",
          "|---|---|---|---|---|---|---|"]
    for v in variants:
        rs = [r for r in results if r["variant"] == v]
        fams = [f for f in families if any(r["family"] == f for r in rs)]
        if not rs:
            continue
        rec, _ = rde.macro(rs, fams, "recall")
        erec, _ = rde.macro(rs, fams, "eff_recall")
        epre, n = rde.macro(rs, fams, "eff_precision", missing=None)
        L.append(f"| {v} | {len(fams)} | {pct(rec)} | {pct(erec)} | {pct(epre)} (n={n}) | "
                 f"{sum(r['eff_fp_clean'] for r in rs)} | {sum(r['eff_fp_other'] for r in rs)} |")
    return "\n".join(L) + "\n"

def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--families", default=DEFAULT_FAMILIES)
    ap.add_argument("--k-max", type=int, default=5)
    ap.add_argument("--k-small", type=int, default=3)
    ap.add_argument("--threshold", type=float, default=0.25, help="Jaccard merge threshold")
    ap.add_argument("--max-clusters", type=int, default=3)
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--out", default=None)
    ap.add_argument("--from", dest="from_dir", default=None,
                    help="re-score an earlier experiment's saved rules: static validation again, "
                         "then a fresh scan (no new rules)")
    args = ap.parse_args(argv)
    main.LLM_TEMPERATURE = args.temperature
    families = [f.strip() for f in args.families.split(",") if f.strip()]
    manifest = dl.load_json("manifest.json")
    if not manifest:
        sys.exit("run build_dataset.py first")
    labels = (dl.load_json("labels.json") or {}).get("samples", {})
    confirmed = {s for s, v in labels.items() if v.get("confirmed")}
    c = kali.LabConfig.from_env()
    kali.check_target(c.host, c.subnet)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    if args.from_dir:
        rows = [r for r in load_saved(args.from_dir) if r["family"] in families]
        for r in rows:
            if not r["compiled"]:
                continue
            with open(os.path.join(args.from_dir, "artifacts_used", r["artifact"]),
                      encoding="utf-8", errors="ignore") as f:
                text = f.read()
            new = asyncio.run(rde.static_for(r, text))
            print(f"[static] {r['rule_file']}: {new['static_status']} "
                  f"({new['static_fails'] or 'no fail'})", flush=True)
            r.update(static_status=new["static_status"], static_fails=new["static_fails"])
        finish(rows, families, args.from_dir, stamp, c, manifest, confirmed, args, argv)
        return
    out = args.out or os.path.join(dl.OUT, f"recall_{stamp}")
    os.makedirs(os.path.join(out, "rules"), exist_ok=True)
    os.makedirs(os.path.join(out, "artifacts_used"), exist_ok=True)
    config = run_eval.parse_config(CONFIG)

    plans, clusters_info = [], {}
    for fam in families:
        es = dl.experiment_split(manifest, fam, args.k_max, confirmed=confirmed)
        pool, test = es["pool"], es["test"]
        assert not set(pool) & set(test), "a training sample is in the test set"
        small = pool[:args.k_small]
        texts = {f"k{args.k_small}": [artifact_for(c, fam, small, 2, f"k{args.k_small}")],
                 f"k{args.k_max}": [artifact_for(c, fam, pool, 2, f"k{args.k_max}")]}
        sets = kali.tool(c, "string_sets", {"shas": pool}, timeout=3600)["sets"]
        groups = dl.cluster_samples(pool, [set(s) for s in sets], args.threshold,
                                    args.max_clusters)
        idx = {s: i for i, s in enumerate(pool)}
        clusters_info[fam] = {"sizes": [len(g) for g in groups],
                              "members_by_pool_index": [[idx[s] for s in g] for g in groups],
                              "jaccard": [[round(dl.jaccard(set(sets[i]), set(sets[j])), 3)
                                           for j in range(len(pool))] for i in range(len(pool))]}
        texts["clusters"] = [artifact_for(c, fam, g, 2 if len(g) > 1 else 1,
                                          f"cluster {n + 1}/{len(groups)}")
                             for n, g in enumerate(groups)]
        report = dl.report_artifact(fam)
        if report:
            with open(report, encoding="utf-8", errors="ignore") as f:
                texts[f"report+k{args.k_max}"] = [f.read().rstrip() + "\n\n" + texts[f"k{args.k_max}"][0]]
        n_train = {f"k{args.k_small}": len(small), f"k{args.k_max}": len(pool),
                   "clusters": len(pool), f"report+k{args.k_max}": len(pool)}
        plans.append({"family": fam, "test": test, "pool": pool, "texts": texts,
                      "n_train": n_train})
        print(f"[plan] {fam}: pool {len(pool)}, test {len(test)}, clusters "
              f"{clusters_info[fam]['sizes']}", flush=True)
    with open(os.path.join(out, "clusters.json"), "w", encoding="utf-8") as f:
        json.dump(clusters_info, f, indent=1)

    async def generate_all():
        rows = []
        for p in plans:
            for variant, arts in p["texts"].items():
                for n, text in enumerate(arts, 1):
                    name = (f"{dl.safe_name(p['family'])}__{variant}"
                            f"{'__c' + str(n) if variant == 'clusters' else ''}")
                    with open(os.path.join(out, "artifacts_used", name + ".txt"), "w",
                              encoding="utf-8") as f:
                        f.write(text)
                    print(f"[gen] {name}", flush=True)
                    r = await run_eval.run_one(name + ".txt", text.encode(), config, use_nlp=False)
                    with open(os.path.join(out, "rules", name + ".yar"), "w",
                              encoding="utf-8") as f:
                        f.write(r["rule_text"] + "\n")
                    print(f"      -> {r['generated_by']}, static={r.get('static_status')}, "
                          f"{r['latency_s']}s", flush=True)
                    rows.append({"family": p["family"], "variant": variant, "cluster": n,
                                 "rule_file": name + ".yar", **r})
        return rows

    rows = asyncio.run(generate_all())
    finish(rows, families, out, stamp, c, manifest, confirmed, args, argv)

def load_saved(out: str) -> list[dict]:
    """Rows of an earlier experiment from out/rules + out/artifacts_used."""
    rows = []
    for name in sorted(os.listdir(os.path.join(out, "rules"))):
        stem = name[:-4]
        parts = stem.split("__")
        fam, variant = parts[0], parts[1]
        cluster = int(parts[2][1:]) if len(parts) > 2 else 1
        with open(os.path.join(out, "rules", name), encoding="utf-8") as f:
            rule_text = f.read()
        meta = re.search(r'malware_family\s*=\s*"([^"]*)"', rule_text)
        compiled, _ = main.validate_yara(rule_text)
        rows.append({"family": fam, "variant": variant, "cluster": cluster, "rule_file": name,
                     "rule_text": rule_text, "compiled": compiled,
                     "target_family": meta.group(1) if meta else fam,
                     "artifact": stem + ".txt"})
    return rows

def finish(rows, families, out, stamp, c, manifest, confirmed, args, argv):
    """Scan all rules once and score every variant on the family's test set."""
    scan = rde.scan_on_kali(c, rows, stamp)
    bad = {b["ns"] for b in scan.get("bad_rules") or []}
    for r in rows:
        if r.get("_ns") in bad:
            r.pop("_ns")
            r["compiled"] = False
        if r.get("_ns"):
            r["_main"] = (sample_scan.rule_names(r["rule_text"]) or [""])[0]
    n_clean = sum(n for s, n in scan["files"].items() if s.startswith("clean:"))
    by_family = {}
    for m in manifest:
        by_family.setdefault(m["family"], []).append(m["sha256"])
    results = []
    variants = list(dict.fromkeys(r["variant"] for r in rows))
    for fam in families:
        es = dl.experiment_split(manifest, fam, args.k_max, confirmed=confirmed)
        others = [s for f, v in by_family.items() if f != fam for s in v]
        for v in variants:
            vr = [r for r in rows if r["family"] == fam and r["variant"] == v]
            if vr:
                n_train = args.k_small if v == f"k{args.k_small}" else len(es["pool"])
                results.append(variant_row(fam, v, vr, scan["hits"], test=es["test"],
                                           others=others, n_clean=n_clean, n_train=n_train))
    with open(os.path.join(out, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(results)
    summary = summarise(results, families, variants,
                        "python eval/dataset/recall_experiment.py " + " ".join(argv or sys.argv[1:]))
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write(summary)
    print(summary)
    print(f"[done] {out}")

if __name__ == "__main__":
    main_cli()
