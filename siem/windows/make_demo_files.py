"""Make the two harmless demo files for the Windows endpoint.

  python siem/windows/make_demo_files.py --rule-id 28

Uses SmartYARA's own test-file generator (validation/ubuntu_siem.make_test_files,
the one behind "Deploy to Ubuntu SIEM") and writes, git-ignored:
  siem/windows/kit/demo-files/demo_match.bin    matches the rule
  siem/windows/kit/demo-files/demo_normal.bin   matches nothing
Both are a bare program header WITHOUT code plus text (the rule's strings, or a
plain sentence). They can't run and are not malware. Nothing comes from a real
sample. Each file is checked against the rule before it is written.
"""
import argparse, os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _app   # noqa: E402
from deploy_rules import approved_rule   # noqa: E402
from validation import ubuntu_siem as us   # noqa: E402

KIT = os.path.join(_app.ROOT, "siem", "windows", "kit")
NAMES = {"match": "demo_match.bin", "clean": "demo_normal.bin"}

def make(rule_text: str, kit: str = KIT) -> list[dict]:
    built = us.make_test_files(rule_text)
    rules = us.safe_compile(source=rule_text)
    folder = os.path.join(kit, "demo-files")
    os.makedirs(folder, exist_ok=True)
    out = []
    for item in built["files"]:
        if item["kind"] not in NAMES:
            continue
        path = os.path.join(folder, NAMES[item["kind"]])
        with open(path, "wb") as f:
            f.write(item["data"])
        out.append({"path": path, "kind": item["kind"], "bytes": len(item["data"]),
                    "sha256": us.sha256(item["data"]),
                    "matches": sorted(m.rule for m in rules.match(data=item["data"]))})
    return out

def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rule-id", type=int, required=True)
    args = ap.parse_args(argv)
    try:
        files = make(approved_rule(_app.app(), args.rule_id)["rule_text"])
    except ValueError as e:
        sys.exit(f"refused: {e}")
    for f in files:
        print(f"{f['path']}  ({f['bytes']} bytes)\n  matches: {', '.join(f['matches']) or 'nothing'}"
              f"\n  sha256:  {f['sha256']}")

if __name__ == "__main__":
    main_cli()
