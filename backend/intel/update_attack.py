"""Download the official MITRE ATT&CK Enterprise data and build the index.

Run from backend/:  python intel/update_attack.py
Saves intel/data/enterprise-attack.json (the STIX bundle, ~45 MB) and
intel/data/attack_index.json (techniques and software, small). Both are
git-ignored. Run it again to update to a newer ATT&CK release.
"""
import json, os, sys, time

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from intel.attack import DATA_DIR, INDEX_PATH, STIX_PATH, build_index   # noqa: E402

STIX_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
            "enterprise-attack/enterprise-attack.json")

def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    started = time.time()
    print(f"[attack] downloading {STIX_URL}")
    r = httpx.get(STIX_URL, timeout=300, follow_redirects=True)
    r.raise_for_status()
    with open(STIX_PATH, "wb") as f:
        f.write(r.content)
    index = build_index(r.json())
    with open(INDEX_PATH, "w", encoding="utf-8") as f:
        json.dump(index, f)
    active = sum(1 for t in index["techniques"].values()
                 if not t["revoked"] and not t["deprecated"])
    print(f"[attack] ATT&CK {index['attack_version']}: {len(index['techniques'])} techniques "
          f"({active} current), {len({s['id'] for s in index['software'].values()})} software "
          f"entries; {len(r.content) // 1024 // 1024} MB in {time.time() - started:.0f}s "
          f"-> {INDEX_PATH}")

if __name__ == "__main__":
    main()
