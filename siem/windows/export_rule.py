"""Export ONE approved SmartYARA rule into the Windows endpoint kit.

  python siem/windows/export_rule.py --rule-id 28

Writes siem/windows/kit/rules/smartyara_rule_<id>.yar (git-ignored) and removes
any rule exported there before, so the kit holds exactly this one. The text is
the approved text, byte for byte the same as siem/deploy_rules.py puts on the
Ubuntu manager (same SHA-256). Only approved rules; include directives are
refused and the rule must compile. The export is audited in SmartYARA.
On the VM, setup.ps1 (or setup.ps1 -UpdateRules) copies it to
C:\\Program Files (x86)\\ossec-agent\\active-response\\bin\\yara\\rules.
"""
import argparse, glob, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _app   # noqa: E402
from deploy_rules import approved_rule   # noqa: E402
from validation import ubuntu_siem as us   # noqa: E402

KIT = os.path.join(_app.ROOT, "siem", "windows", "kit")

def export(main, rule_id: int, kit: str = KIT) -> dict:
    """Write the rule file; returns {"path", "sha256", "rule_names", "version"}."""
    row = approved_rule(main, rule_id)                  # exits when not approved
    names = us.check_rule_text(row["rule_text"])        # include block + compile
    folder = os.path.join(kit, "rules")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, us.rule_file_name(rule_id))
    data = row["rule_text"].encode("utf-8")
    with open(path + ".tmp", "wb") as f:
        f.write(data)
    for old in glob.glob(os.path.join(glob.escape(folder), "*.yar")):
        os.remove(old)
    os.replace(path + ".tmp", path)
    digest = us.sha256(data)
    conn = main.get_db()
    main.audit(conn, "rule_export", target=("rule", rule_id),
               details={"via": "siem/windows/export_rule.py", "version": row["current_version"],
                        "filename": os.path.basename(path), "sha256": digest})
    conn.commit()
    conn.close()
    return {"path": path, "sha256": digest, "rule_names": names, "version": row["current_version"]}

def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rule-id", type=int, required=True)
    args = ap.parse_args(argv)
    try:
        r = export(_app.app(), args.rule_id)
    except ValueError as e:
        sys.exit(f"refused: {e}")
    print(f"written: {r['path']}\nrules:   {', '.join(r['rule_names'])} (version {r['version']})\n"
          f"sha256:  {r['sha256']}")

if __name__ == "__main__":
    main_cli()
