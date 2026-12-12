"""Deploy approved SmartYARA rules to Environment 2: Ubuntu SIEM (Wazuh).

  python siem/deploy_rules.py --rule-id 28 --rule-id 35      # approved rules in SmartYARA
  python siem/deploy_rules.py --file exported_rule.yar        # an exported .yar
  python siem/deploy_rules.py --remove-rule-id 28             # take a rule off the SIEM
  python siem/deploy_rules.py --remove smartyara_file_x.yar
  python siem/deploy_rules.py --list
  add --dry-run to any of them to see what would change

Every rule is compiled with yara_safe (includes off) and include directives are
refused before anything is sent; the root helper on the VM checks again,
writes atomically and keeps /var/ossec/etc/yara/rules/smartyara/ equal to the
staged set. A manifest (rule id, version, sha256, time) is kept on the VM in
~/smartyara-stage/manifest.json. YARA reads the folder on every scan, so the
Wazuh manager does not need a restart. Deploying is audited in SmartYARA.
The app's button "Deploy to Ubuntu SIEM" (POST /rules/{id}/deploy) does the
same for one rule and then runs the alert test.
"""
import argparse, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _app   # noqa: E402
from validation import kali, ubuntu_siem as us   # noqa: E402

def approved_rule(main, rule_id: int) -> dict:
    conn = main.get_db()
    row = conn.execute("SELECT id, rule_text, status, current_version FROM yara_rules WHERE id=?",
                       (rule_id,)).fetchone()
    conn.close()
    if not row:
        sys.exit(f"rule {rule_id} not found")
    if row["status"] != "approved":
        sys.exit(f"rule {rule_id} is not approved; only approved rules are deployed")
    return dict(row)

def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rule-id", type=int, action="append", default=[])
    ap.add_argument("--file", action="append", default=[])
    ap.add_argument("--remove-rule-id", type=int, action="append", default=[])
    ap.add_argument("--remove", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    cfg = us.SiemConfig.from_env()
    kali.check_target(cfg.host, cfg.subnet)
    if args.list:
        print(json.dumps(us.read_manifest(cfg), indent=1))
        return
    main = _app.app()
    add = []
    for rid in args.rule_id:
        r = approved_rule(main, rid)
        add.append({"file": us.rule_file_name(rid), "text": r["rule_text"], "rule_id": rid,
                    "version": r["current_version"], "source": "SmartYARA (approved)"})
    for path in args.file:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        add.append({"file": us.rule_file_name(stem=os.path.splitext(os.path.basename(path))[0]),
                    "text": text, "source": f"file {os.path.basename(path)}"})
    remove = [us.rule_file_name(r) for r in args.remove_rule_id] + list(args.remove)
    if not add and not remove:
        sys.exit("nothing to do (see --help)")
    try:
        result = us.deploy(cfg, add, remove=tuple(remove), dry_run=args.dry_run)
    except ValueError as e:
        sys.exit(f"refused: {e}")
    print(json.dumps({k: v for k, v in result.items() if k != "live"}, indent=1))
    if not args.dry_run:
        conn = main.get_db()
        for r in add:
            if r.get("rule_id"):
                main.audit(conn, "rule_deploy", target=("rule", r["rule_id"]),
                           details={"environment": "ubuntu-siem", "via": "siem/deploy_rules.py",
                                    "version": r["version"], "rule_file": r["file"],
                                    "sha256": result["rules"][r["file"]]["sha256"]})
        for f in remove:
            main.audit(conn, "rule_undeploy", details={"environment": "ubuntu-siem",
                                                       "via": "siem/deploy_rules.py",
                                                       "rule_file": f})
        conn.commit()
        conn.close()
        print("live on the Wazuh manager:", ", ".join(result["live"]) or "(none)")

if __name__ == "__main__":
    main_cli()
