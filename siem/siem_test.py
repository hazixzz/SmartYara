"""Test deployed rules in Environment 2: Ubuntu SIEM (Wazuh).

  python siem/siem_test.py                      # every SmartYARA rule deployed on the VM
  python siem/siem_test.py --rule-id 28         # one rule
  python siem/siem_test.py --real-samples 2     # + 2 target-family and 2 other-family
                                                #   samples from the Kali dataset

For each rule: harmless test files are generated from the rule (a MATCH file
with the rule's strings, a NEAR-MISS file one string short, a CLEAN file; no
executable code), dropped one at a time into /var/yara-test/ on the Ubuntu VM,
the Wazuh indexer is asked for alerts (wazuh-alerts-*, rule.groups: yara), the
same file is scanned directly with yara as a cross-check, and the file is
deleted. Recorded per file: alerted y/n, latency (drop -> alert timestamp),
alert IDs, Wazuh/direct-scan agreement.

Results: siem/out/<time>/results.csv, results.json, summary.md (git-ignored),
and each rule's result is stored in SmartYARA (rule_validations, environment
'ubuntu-siem'), which updates the checklist row "Tested in Environment 2:
Ubuntu SIEM (Wazuh)" and the confidence. Real samples are never executed and
never pass through this computer (see backend/validation/ubuntu_siem.py).
"""
import argparse, asyncio, csv, json, os, sys, time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _app   # noqa: E402
from validation import kali, lab, ubuntu_siem as us   # noqa: E402

CSV_FIELDS = ["rule_id", "rule", "file", "family", "expect_alert", "alerted", "latency_s",
              "alert_ids", "level", "sha256_in_alert", "fim_seen", "direct_match", "agree",
              "rule_status"]

def yn(v):
    return "" if v is None else ("yes" if v else "no")

def deployed_rules(main, cfg, only: list[int]) -> list[dict]:
    manifest = us.read_manifest(cfg).get("rules", {})
    conn = main.get_db()
    out = []
    for fname, m in sorted(manifest.items()):
        rid = m.get("rule_id")
        if not rid or (only and rid not in only):
            continue
        row = conn.execute("SELECT * FROM yara_rules WHERE id=?", (rid,)).fetchone()
        if not row:
            print(f"rule {rid}: deployed but not in SmartYARA; skipped")
            continue
        if row["status"] != "approved":
            print(f"rule {rid}: no longer approved; skipped (remove it with deploy_rules.py)")
            continue
        out.append({"row": row, "file": fname})
    conn.close()
    missing = set(only) - {r["row"]["id"] for r in out}
    for rid in sorted(missing):
        print(f"rule {rid}: not deployed; run siem/deploy_rules.py --rule-id {rid} first")
    return out

def file_label(f: dict) -> str:
    """Real samples are shown by family only (no sample hashes in reports)."""
    if f["kind"].startswith("real"):
        return f"{f['kind'].replace('_', '-')} ({f.get('family')})"
    return f["kind"].replace("_", "-")

def write_outputs(outdir: str, results: list[dict], args) -> str:
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        w.writeheader()
        for r in results:
            for x in r["files"]:
                w.writerow({"rule_id": r["rule_id"], "rule": r["main_rule"], "file": file_label(x),
                            "family": x.get("family") or "", "expect_alert": yn(x["expect_alert"]),
                            "alerted": yn(x["alerted"]), "latency_s": x["latency_s"] or "",
                            "alert_ids": " ".join(x["alert_ids"]), "level": x["level"] or "",
                            "sha256_in_alert": yn(x["sha256_in_alert"]),
                            "fim_seen": yn(x["fim_seen"]), "direct_match": yn(x["direct_match"]),
                            "agree": yn(x["agree"]), "rule_status": r["status"]})
    safe = [{**r, "files": [{k: v for k, v in x.items() if not (x["kind"].startswith("real")
                                                                and k == "sha256")}
                            for x in r["files"]]} for r in results]
    with open(os.path.join(outdir, "results.json"), "w", encoding="utf-8") as f:
        json.dump(safe, f, indent=1)
    files = [x for r in results for x in r["files"]]
    lat = [x["latency_s"] for x in files if x["latency_s"] is not None]
    lines = ["# Environment 2: Ubuntu SIEM (Wazuh): test summary", "",
             f"- Run: {datetime.now().strftime('%Y-%m-%d %H:%M')} (local time)",
             f"- Rules tested: {len(results)}; files dropped: {len(files)} "
             f"({sum(1 for x in files if x['kind'].startswith('real'))} real samples)",
             f"- Wazuh alerts (level 12, group yara): {sum(1 for x in files if x['alerted'])}",
             f"- Wazuh vs direct yara scan agreement: "
             f"{sum(1 for x in files if x['agree'])}/{len(files)} files",
             f"- Latency (drop -> alert): "
             + (f"{min(lat):.1f}-{max(lat):.1f} s (mean {sum(lat) / len(lat):.1f} s)" if lat
                else "n/a"), "",
             "| Rule | File | Expect alert | Alerted | Latency (s) | Direct scan | Agree |",
             "|---|---|---|---|---|---|---|"]
    for r in results:
        for x in r["files"]:
            lines.append(f"| {r['rule_id']} {r['main_rule']} | {file_label(x)} | "
                         f"{yn(x['expect_alert']) or 'n/a'} | {yn(x['alerted'])} | "
                         f"{x['latency_s'] if x['latency_s'] is not None else '-'} | "
                         f"{'match' if x['direct_match'] else 'no match'} | {yn(x['agree'])} |")
    lines += ["", "| Rule | Checklist row | Reason |", "|---|---|---|"]
    for r in results:
        lines.append(f"| {r['rule_id']} {r['main_rule']} | {r['status'].upper()} | {r['reason']} |")
    lines += ["", "Alert IDs (open in the Wazuh dashboard, Threat Hunting, filter "
              "`rule.groups:yara`):", ""]
    for r in results:
        for x in r["files"]:
            if x["alert_ids"]:
                lines.append(f"- rule {r['rule_id']} / {file_label(x)}: {', '.join(x['alert_ids'])}")
    path = os.path.join(outdir, "summary.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return path

def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rule-id", type=int, action="append", default=[])
    ap.add_argument("--real-samples", type=int, default=0, metavar="N")
    ap.add_argument("--wait", type=float, default=us.ALERT_WAIT)
    ap.add_argument("--settle", type=float, default=us.SETTLE)
    ap.add_argument("--no-store", action="store_true", help="do not save results in SmartYARA")
    args = ap.parse_args(argv)
    cfg = us.SiemConfig.from_env()
    kali.check_target(cfg.host, cfg.subnet)
    main = _app.app()
    rules = deployed_rules(main, cfg, args.rule_id)
    if not rules:
        sys.exit("no deployed SmartYARA rules to test")
    kcfg = None
    if args.real_samples:
        kcfg = kali.LabConfig.from_env()
        ok, why = kali.reachable(kcfg)
        if not ok:
            sys.exit(f"--real-samples needs the Kali VM: {why}")
    results = []
    for r in rules:
        row = r["row"]
        extra = []
        if kcfg:
            for s in us.kali_samples(kcfg, row["target_family"], args.real_samples):
                s["place"] = us.kali_placer(cfg, kcfg, s.pop("sha256"))
                extra.append(s)
        print(f"rule {row['id']} ({r['file']}): {len(extra)} real sample(s)")
        res = us.test_rule(cfg, row["rule_text"], r["file"], f"r{row['id']}", extra=extra,
                           log=print, wait=args.wait, settle=args.settle)
        res["rule_id"] = row["id"]
        results.append(res)
        print(f"rule {row['id']}: {res['status'].upper()}: {res['reason']}")
        if not args.no_store:
            conn = main.get_db()
            vid = main.store_siem_test(conn, row, res, None)
            main.audit(conn, "siem_test", target=("rule", row["id"]),
                       details={"environment": "ubuntu-siem", "via": "siem/siem_test.py",
                                "version": row["current_version"], "validation_id": vid,
                                "status": res["status"], "alerts": res["alerts"],
                                "files": len(res["files"]), "real_samples": len(extra)})
            conn.commit()
            conn.close()
            asyncio.run(main.refresh_rule_intel(row["id"], "cache"))
    lab.remember(True, env="ubuntu-siem")
    outdir = os.path.join(_app.OUT, time.strftime("%Y%m%d-%H%M%S"))
    path = write_outputs(outdir, results, args)
    print("\n" + open(path, encoding="utf-8").read())
    print(f"written: {path}")

if __name__ == "__main__":
    main_cli()
