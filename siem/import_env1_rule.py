"""Bring a rule from the Environment 1 (Kali analysis lab) evaluation into
SmartYARA as a normal rule, through the app's own endpoints, so it can be
reviewed, approved and deployed to Environment 2: Ubuntu SIEM (Wazuh).

  python siem/import_env1_rule.py --user haziq \\
      --rule backend/eval/dataset/out/final_comparison/rules/Remcos__clusters__c1__run1.yar \\
      --artifact backend/eval/dataset/out/final_comparison/artifacts_used/Remcos__clusters__c1.txt \\
      [--approve --justify ROW_ID="why this WARN is acceptable" ...]

The artifact (the strings report the rule was generated from) is uploaded with
POST /artifacts/upload exactly as in the app, except that the LLM step returns
the evaluated rule text unchanged; generated_by records where it came from
("import:env1/<file>"). Static validation runs as for any upload. With
--approve, POST /rules/{id}/approve is called with a --justify text for each
WARN row (it stops if any row is FAIL or a WARN has no text), as the analyst
would in the UI. --existing ID re-checks (and with --approve approves) a rule
imported earlier instead of uploading again.
"""
import argparse, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _app   # noqa: E402

def main_cli(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--user", required=True)
    ap.add_argument("--rule")
    ap.add_argument("--artifact")
    ap.add_argument("--existing", type=int, metavar="RULE_ID")
    ap.add_argument("--approve", action="store_true")
    ap.add_argument("--justify", action="append", default=[], metavar="ROW_ID=TEXT")
    args = ap.parse_args(argv)
    main = _app.app()
    from fastapi.testclient import TestClient
    user = _app.user_row(main, args.user)
    headers = {"Authorization": f"Bearer {main.create_token(user)}"}
    client = TestClient(main.app)
    if args.existing:
        rid = args.existing
    elif args.rule and args.artifact:
        rid = upload(main, client, headers, args)
    else:
        sys.exit("give --rule and --artifact, or --existing")
    review(client, headers, rid, args)

def upload(main, client, headers, args) -> int:
    rule_path, art_path = os.path.abspath(os.path.join(_app.ROOT, args.rule)), \
        os.path.abspath(os.path.join(_app.ROOT, args.artifact))
    with open(rule_path, encoding="utf-8") as f:
        rule_text = f.read().strip() + "\n"
    with open(art_path, "rb") as f:
        artifact = f.read()
    family = (re.search(r'malware_family\s*=\s*"([^"]+)"', rule_text) or [None, None])[1]
    source = f"import:env1/{os.path.basename(rule_path)}"

    async def evaluated_rule(filename, indicators, raw_text, **kw):
        return rule_text, source, {"structured": False, "target_family": (
            {"name": family, "evidence": [], "conflict": None} if family else None)}
    main.generate_yara_rule = evaluated_rule
    r = client.post("/artifacts/upload", headers=headers,
                    files={"file": (os.path.basename(art_path), artifact, "text/plain")})
    if r.status_code != 200:
        sys.exit(f"upload failed: {r.status_code} {r.text[:300]}")
    return r.json()["rule_id"]

def review(client, headers, rid, args):
    v = client.get(f"/rules/{rid}/validation", headers=headers).json()
    print(f"rule {rid}: static validation {v['status']}, confidence "
          f"{v['report']['confidence']['level']}")
    for row in v["checklist"]:
        print(f"  {row['status'].upper():4} [{row['id']}] {row['label']}: {row['reason'][:110]}")
    if not args.approve:
        return
    if any(row["status"] == "fail" for row in v["checklist"]):
        sys.exit("a checklist row is FAIL: not approving")
    given = dict(j.split("=", 1) for j in args.justify)
    just = {row["id"]: given.get(row["id"], "") for row in v["checklist"] if row["status"] == "warn"}
    if not all(just.values()):
        sys.exit(f"--justify needed for: {[k for k, t in just.items() if not t]}")
    r = client.post(f"/rules/{rid}/approve", headers=headers,
                    json={"reviewed": True, "justifications": just})
    if r.status_code != 200:
        sys.exit(f"approve failed: {r.status_code} {r.text[:300]}")
    print(f"rule {rid} approved")

if __name__ == "__main__":
    main_cli()
