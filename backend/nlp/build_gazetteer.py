"""Build backend/nlp/data/gazetteer.json: malware family and threat-actor
names for the NLP pipeline, from data that is already on this machine:

  - MITRE ATT&CK Enterprise (intel/data/enterprise-attack.json):
    "malware" objects -> families, "intrusion-set" objects -> actors
    (names and aliases; revoked / deprecated objects skipped). "tool"
    objects are NOT used: most are legitimate utilities (net, ping, PsExec).
  - The RAG knowledge base (rag/kb.sqlite, column rules.family), cleaned
    from vendor-style names ("Ransom:W32/Nefilim" -> "Nefilim").
  - The families of the Environment 1 labelled dataset
    (eval/dataset/dataset_lib.DEFAULT_FAMILIES).
A versioned name also gives its base name ("LockBit 2.0" -> "LockBit").

Run from backend/ after updating either source:  python -m nlp.build_gazetteer
ATT&CK is (c) The MITRE Corporation, used under its terms of use.
"""
import json, os, re, sqlite3

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK = os.path.join(BACKEND, "intel", "data", "enterprise-attack.json")
KB = os.path.join(BACKEND, "rag", "kb.sqlite")
OUT = os.path.join(BACKEND, "nlp", "data", "gazetteer.json")

def clean_kb_family(raw: str) -> list[str]:
    """'Ransom:W32/Nefilim' -> ['Nefilim']; 'ransom_Win_Mespinoza' ->
    ['Mespinoza']; 'RSHELL / SYSUPDATE' -> ['RSHELL', 'SYSUPDATE']."""
    out = []
    for part in re.split(r"\s+/\s+", raw or ""):
        name = part.split(":")[-1].split("/")[-1]
        name = re.sub(r"^(?:ransom(?:ware)?|trojan|backdoor|botnet|rootkit|maldoc)_"
                      r"(?:win|linux|w32)_", "", name, flags=re.I)
        name = name.strip(" ._-")
        if len(name) >= 3:
            out.append(name)
    return out

def build() -> dict:
    families, actors = {}, {}
    with open(ATTACK, encoding="utf-8") as f:
        bundle = json.load(f)
    for o in bundle.get("objects", []):
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        names = [o.get("name")] + list(o.get("x_mitre_aliases") or o.get("aliases") or [])
        target = {"malware": families, "intrusion-set": actors}.get(o.get("type"))
        if target is None:
            continue
        for n in names:
            if n and len(n) >= 3:
                target.setdefault(n, "ATT&CK")
    if os.path.exists(KB):
        conn = sqlite3.connect(KB)
        for (raw,) in conn.execute("SELECT DISTINCT family FROM rules WHERE family IS NOT NULL"):
            for n in clean_kb_family(raw):
                families.setdefault(n, "RAG knowledge base")
        conn.close()
    try:
        import sys
        sys.path.insert(0, os.path.join(BACKEND, "eval", "dataset"))
        from dataset_lib import DEFAULT_FAMILIES
        for n in DEFAULT_FAMILIES:
            families.setdefault(n, "Environment 1 dataset")
    except ImportError:
        pass
    for n in list(families):
        base = re.sub(r"\s+(?:v?\d+(?:\.\d+)*|black|green)$", "", n, flags=re.I)
        if base != n and len(base) >= 4:
            families.setdefault(base, families[n])
    actors = {n: s for n, s in actors.items() if n not in families}
    return {"source": "MITRE ATT&CK Enterprise (malware, intrusion-set) + RAG knowledge base "
                      "families; built by nlp/build_gazetteer.py",
            "families": dict(sorted(families.items(), key=lambda kv: kv[0].lower())),
            "actors": dict(sorted(actors.items(), key=lambda kv: kv[0].lower()))}

if __name__ == "__main__":
    data = build()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=0, ensure_ascii=False)
    print(f"{len(data['families'])} families, {len(data['actors'])} actors -> {OUT}")
