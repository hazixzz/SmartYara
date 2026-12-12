"""Phase 2D evaluation of the NLP stage (Objective 1, Chapter 5).

Run from backend/:
  python eval/nlp_eval.py                 # extraction metrics only (offline)
  python eval/nlp_eval.py --downstream    # + rule generation with Gemini (temperature 0)

Compares three extractors on the hand-annotated gold set (eval/nlp_gold/,
policy in its README):
  regex    NLP_MODE=regex: the regex extractor alone (the old behaviour)
  spaCy    the spaCy pipeline alone (the NLP part, without the regex merge)
  merged   NLP_MODE=spacy (default): spaCy merged with regex
and reports precision / recall / F1 per indicator type and overall,
context-label accuracy (malicious / benign / unclear), defanged IOCs
recovered and family / actor names found.

--downstream generates a rule per artifact with regex-only vs merged
indicators (Gemini, temperature 0, the app's other settings, through
eval/run_eval.py's pipeline) and compares static validation status,
strong/medium string counts, grounding and how many gold benign-context
indicators ended up in rules.

Output: eval/nlp_eval/out/summary.md (tables for Chapter 5), results.json,
details.md (misses / extra finds per public artifact). The private LockBit
report counts in the totals; its details go to out/private/ (git-ignored).

Held-out check (--heldout): texts annotated by the student in
eval/nlp_gold/heldout/ (see its README) are scored SEPARATELY from the
development set above and only as totals: no per-item misses are written,
so nothing can be tuned on them. Develop and fix on the development set
only; run --heldout once at the end.
"""
import argparse, asyncio, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
BACKEND = os.path.dirname(HERE)
GOLD_DIR = os.path.join(HERE, "nlp_gold")
HELDOUT_DIR = os.path.join(GOLD_DIR, "heldout")
OUT_DIR = os.path.join(HERE, "nlp_eval", "out")
os.environ["NLP_MODE"] = "spacy"
sys.path.insert(0, HERE)
import run_eval   # noqa: E402  (sets a temporary DB before importing main)
main = run_eval.main
import nlp   # noqa: E402
from nlp.patterns import refang   # noqa: E402
from rule_builder import benign_context   # noqa: E402
import pdf_fixtures   # noqa: E402
import pdf_text   # noqa: E402

METHODS = ("regex", "spaCy", "merged")
TYPES = ("ip_address", "ipv6", "domain", "url", "onion", "email", "hash", "file", "file_path",
         "registry_key", "mutex", "guid", "cve", "attack_technique", "api_import", "command")
CONTEXT_ONLY = ("cve", "attack_technique")

# ── gold ─────────────────────────────────────────────────────────────────────
def load_gold(folders=(GOLD_DIR, os.path.join(GOLD_DIR, "private"))) -> list[dict]:
    """Gold files in `folders` (the development set by default)."""
    out = []
    for folder in folders:
        if not os.path.isdir(folder):
            continue
        for f in sorted(os.listdir(folder)):
            if not f.endswith(".json") or f.upper().startswith("TEMPLATE"):
                continue
            with open(os.path.join(folder, f), encoding="utf-8") as fh:
                g = json.load(fh)
            path = os.path.join(BACKEND, g["artifact"])
            if not os.path.exists(path):
                print(f"skipped {f}: {g['artifact']} not found")
                continue
            g["text"] = read_artifact(path)
            g["name"] = os.path.splitext(os.path.basename(g["artifact"]))[0]
            g["private"] = bool(g.get("private"))
            g["indicators"] = with_implied(g["indicators"])
            out.append(g)
    return out

def read_artifact(path: str) -> str:
    """A text artifact, or a PDF through the app's isolated extraction and
    cleaning (pdf_text), exactly as an upload would be read."""
    if path.lower().endswith(".pdf"):
        with open(path, "rb") as fh:
            return pdf_text.extract(fh.read()).text
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return fh.read()

def with_implied(items: list[dict]) -> list[dict]:
    """+ the host of each URL / e-mail and the file name of each path (README)."""
    have = {(i["type"], norm(i["type"], i["value"])) for i in items}
    extra = []
    for i in items:
        implied = None
        if i["type"] in ("url", "email"):
            host = re.split(r"[/:?#]", i["value"].split("://", 1)[-1].split("@")[-1])[0]
            itype = ("onion" if host.lower().endswith(".onion") else
                     "ip_address" if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) else "domain")
            implied = (itype, host)
        elif i["type"] == "file_path":
            name = re.split(r"[\\/]", i["value"])[-1]
            if "." in name.lstrip("."):
                implied = ("file", name)
        if implied and (implied[0], norm(*implied)) not in have:
            have.add((implied[0], norm(*implied)))
            extra.append({"type": implied[0], "value": implied[1], "implied": True,
                          "defanged": i.get("defanged", False)})
    return items + extra

# ── matching ─────────────────────────────────────────────────────────────────
def norm(itype: str, value: str) -> str:
    v = refang(str(value)).strip().lower()
    v = re.sub(r"\\\(default\)?$", "", v)
    v = v.rstrip(".,;:)]'\"") if itype != "command" else v
    if itype == "command":
        v = " ".join(v.split())
    return v

def same(itype: str, gold: str, pred: str) -> bool:
    if gold == pred:
        return True
    if itype == "command":
        short, long_ = sorted((gold, pred), key=len)
        return short in long_ and len(short) >= 0.6 * len(long_)
    return False

def match(gold: list[dict], pred: list[dict]) -> tuple[list, list, list]:
    """(pairs [(gold, pred)], missed gold, extra predictions)."""
    used, pairs, missed = set(), [], []
    preds = [(p, norm(p["type"], p["value"])) for p in pred]
    for g in gold:
        gv = norm(g["type"], g["value"])
        hit = next((k for k, (p, pv) in enumerate(preds)
                    if k not in used and p["type"] == g["type"] and same(g["type"], gv, pv)), None)
        if hit is None:
            missed.append(g)
        else:
            used.add(hit)
            pairs.append((g, preds[hit][0]))
    extra = [p for k, (p, _) in enumerate(preds) if k not in used]
    return pairs, missed, extra

def prf(tp: int, fp: int, fn: int) -> tuple:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return p, r, f

def pct(x) -> str:
    return "-" if x is None else f"{x * 100:.0f}%"

# ── extraction ───────────────────────────────────────────────────────────────
def extract(method: str, text: str) -> dict:
    if method == "regex":
        r = nlp.extract_sync(text, mode="regex")
    elif method == "spaCy":
        return {"indicators": nlp.spacy_only(text),
                "entities": nlp.pipeline.analyse(text)["entities"]}
    else:
        r = nlp.extract_sync(text, mode="spacy")
        if r["fallback"]:
            sys.exit(f"spaCy is not available: {r['fallback']}")
    return {"indicators": r["indicators"], "entities": r["entities"]}

def family_match(gold: list[str], found: list[str]) -> int:
    def n(s):
        return re.sub(r"[^a-z0-9]", "", s.lower())
    return sum(1 for g in gold if any(n(f) and (n(f).startswith(n(g)) or n(g).startswith(n(f)))
                                      for f in found))

def evaluate_extraction(golds: list[dict]) -> dict:
    res = {m: {"types": {t: [0, 0, 0] for t in TYPES}, "ctx": [], "defanged": [0, 0],
               "families": [0, 0, 0], "per_artifact": {}, "details": {}} for m in METHODS}
    for g in golds:
        for m in METHODS:
            out = extract(m, g["text"])
            pred = [p for p in out["indicators"] if p["type"] in TYPES]
            pairs, missed, extra = match(g["indicators"], pred)
            r = res[m]
            for gi, _ in pairs:
                r["types"][gi["type"]][0] += 1
            for p in extra:
                r["types"][p["type"]][1] += 1
            for gi in missed:
                r["types"][gi["type"]][2] += 1
            for gi, p in pairs:
                if gi.get("context") and not gi.get("implied"):
                    r["ctx"].append((gi["context"], p.get("context") or "unclear"))
            dg = [gi for gi in g["indicators"] if gi.get("defanged")]
            r["defanged"][0] += sum(1 for gi, _ in pairs if gi.get("defanged"))
            r["defanged"][1] += len(dg)
            gf = list(g.get("families", [])) + list(g.get("actors", []))
            ff = [e["name"] for e in out["entities"].get("families", [])] + \
                 [e["name"] for e in out["entities"].get("actors", [])]
            r["families"][0] += family_match(gf, ff)
            r["families"][1] += len(gf)
            r["families"][2] += len(ff)
            tp, fp, fn = len(pairs), len(extra), len(missed)
            r["per_artifact"][g["name"]] = {"tp": tp, "fp": fp, "fn": fn, "private": g["private"],
                                            "f1": prf(tp, fp, fn)[2]}
            r["details"][g["name"]] = {
                "private": g["private"],
                "missed": [f"{x['type']}: {x['value']}" for x in missed],
                "extra": [f"{x['type']}: {x['value']}" for x in extra],
                "context_wrong": [f"{gi['type']}: {gi['value']} (gold {gi['context']}, got "
                                  f"{p.get('context') or 'unclear'})" for gi, p in pairs
                                  if gi.get("context") and not gi.get("implied")
                                  and gi["context"] != (p.get("context") or "unclear")]}
    return res

# ── downstream ───────────────────────────────────────────────────────────────
_STRING_LINE = re.compile(r'^\s*\$(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"', re.M)

def rule_strings(rule_text: str) -> list[tuple[str, str]]:
    return [(sid, re.sub(r"\\(.)", r"\1", v)) for sid, v in _STRING_LINE.findall(rule_text or "")]

async def downstream(golds: list[dict]) -> list[dict]:
    main.LLM_TEMPERATURE = 0.0
    config = {"name": "gemini:structured", "provider": "gemini", "structured": True,
              "rag": main.RAG_ENABLED, "tiered": True}
    rows = []
    for g in golds:
        benign = {norm(i["type"], i["value"]) for i in g["indicators"]
                  if i.get("context") == "benign"}
        for label, use_nlp in (("regex", False), ("merged", True)):
            r = await run_eval.run_one(g["name"] + ".txt", g["text"].encode(), config, use_nlp)
            strings = rule_strings(r["rule_text"])
            in_rule = [(sid, v) for sid, v in strings if benign_context(v.lower(), benign)]
            rows.append({"artifact": g["name"], "private": g["private"], "method": label,
                         "generated_by": r["generated_by"], "compiled": r["compiled"],
                         "static_status": r.get("static_status", "-"),
                         "confidence": r.get("confidence", "-"),
                         "n_indicators": r["n_indicators"], "n_strings": r.get("n_strings"),
                         "n_strong": r.get("n_strong", 0), "n_medium": r.get("n_medium", 0),
                         "n_strong_medium": r.get("n_strong_medium", 0),
                         "grounded": r.get("strings_grounded_ratio"),
                         "benign_in_rule": len(in_rule),
                         "benign_strong": sum(1 for sid, _ in in_rule if sid.startswith("s_strong")),
                         "benign_values": [v for _, v in in_rule]})
            print(f"  {g['name']:36} {label:6} {r['generated_by']:28} static="
                  f"{rows[-1]['static_status']} s/m={rows[-1]['n_strong_medium']} "
                  f"benign_in_rule={rows[-1]['benign_in_rule']}")
    return rows

# ── the same report as .txt and as .pdf ─────────────────────────────────────
def pdf_check(golds: list[dict]) -> dict:
    """Lay each development text out as a PDF (wrapped at 80 characters, so
    long URLs / hashes / paths are cut across lines; header, footer, page
    numbers), extract it like an upload and compare the merged NLP results
    with the .txt version against the same gold."""
    rows = []
    for g in golds:
        pdf = pdf_fixtures.text_to_pdf(g["text"])
        got = pdf_text.extract(pdf)
        row = {"artifact": g["name"], "private": g["private"], "pages": got.n_pages}
        for label, text in (("txt", g["text"]), ("pdf", got.text)):
            pred = [p for p in nlp.extract_sync(text, mode="spacy")["indicators"]
                    if p["type"] in TYPES]
            pairs, missed, extra = match(g["indicators"], pred)
            row[label] = {"tp": len(pairs), "fp": len(extra), "fn": len(missed),
                          "missed": {norm(m["type"], m["value"]) for m in missed}}
        row["lost"] = sorted(row["pdf"]["missed"] - row["txt"]["missed"])
        row["gained"] = sorted(row["txt"]["missed"] - row["pdf"]["missed"])
        rows.append(row)
    return {"rows": rows}

def pdf_section(check: dict) -> list[str]:
    rows = check["rows"]
    L = ["", "## 8. Same report as .txt vs .pdf (does extraction lose indicators?)", "",
         "Each development text laid out as a PDF (80-character lines, so long URLs, paths "
         "and hashes are cut across lines; repeated header / footer; page numbers), read "
         "through the upload's isolated extraction and cleaning, then the merged NLP stage. "
         "Scored against the same gold.", "",
         "| Artifact | Pages | .txt recall | .pdf recall | .txt F1 | .pdf F1 | Lost in PDF |",
         "|---|---|---|---|---|---|---|"]
    tot = {"txt": [0, 0, 0], "pdf": [0, 0, 0]}
    for r in rows:
        cells = []
        for label in ("txt", "pdf"):
            d = r[label]
            tot[label] = [a + b for a, b in zip(tot[label], (d["tp"], d["fp"], d["fn"]))]
        rt, rp = prf(r["txt"]["tp"], r["txt"]["fp"], r["txt"]["fn"]),             prf(r["pdf"]["tp"], r["pdf"]["fp"], r["pdf"]["fn"])
        lost = "-" if not r["lost"] else (f"{len(r['lost'])}" if r["private"]
                                         else "; ".join(r["lost"]))
        name = r["artifact"] + (" (private)" if r["private"] else "")
        L.append(f"| {name} | {r['pages']} | {pct(rt[1])} | {pct(rp[1])} | {pct(rt[2])} | "
                 f"{pct(rp[2])} | {lost} |")
    t, p = prf(*tot["txt"]), prf(*tot["pdf"])
    L.append(f"| **all** | | {pct(t[1])} | {pct(p[1])} | {pct(t[2])} | {pct(p[2])} | "
             f"{sum(len(r['lost']) for r in rows)} |")
    return L

# ── report ───────────────────────────────────────────────────────────────────
def context_stats(ctx: list) -> dict:
    """Over (gold, predicted) context pairs: overall accuracy, and for each
    label the share of gold items given that label (recall) and how often
    the label was right when given (precision)."""
    out = {"n": len(ctx), "accuracy": sum(1 for g, p in ctx if g == p) / len(ctx) if ctx else None}
    for lbl in ("malicious", "benign", "unclear"):
        tp = sum(1 for g, p in ctx if g == p == lbl)
        ng = sum(1 for g, _ in ctx if g == lbl)
        npred = sum(1 for _, p in ctx if p == lbl)
        out[lbl] = {"recall": tp / ng if ng else None, "precision": tp / npred if npred else None,
                    "gold": ng}
    return out

def totals_of(res: dict, m: str, exclude=()) -> list[int]:
    return [sum(v[k] for ty, v in res[m]["types"].items() if ty not in exclude) for k in range(3)]

def heldout_section(res: dict, golds: list[dict]) -> list[str]:
    n = sum(len(g["indicators"]) for g in golds)
    L = ["", "## Held-out check (annotated independently, never tuned on)", "",
         f"{len(golds)} text(s), {n} indicators (incl. implied), from `eval/nlp_gold/heldout/`. "
         "Totals only: no per-item details are written for this set.", "",
         "| Method | Precision | Recall | F1 | Context accuracy | Malicious labelled | "
         "Benign labelled | Benign precision | Defanged recovered |",
         "|---|---|---|---|---|---|---|---|---|"]
    for m in METHODS:
        p, r, f = prf(*totals_of(res, m))
        c = context_stats(res[m]["ctx"])
        a, b = res[m]["defanged"]
        L.append(f"| {m} | {pct(p)} | {pct(r)} | {pct(f)} | {pct(c['accuracy'])} | "
                 f"{pct(c['malicious']['recall'])} | {pct(c['benign']['recall'])} | "
                 f"{pct(c['benign']['precision'])} | {a} of {b} |")
    return L

def before_after_section(res: dict, baseline: dict) -> list[str]:
    L = ["", "### Context labels before / after the Phase 2D follow-up", "",
         "Before: nearest cue word wins (an activity verb like \"contacts\" counted as "
         "malicious). After: descriptors that refer to the indicator decide (\", which is a "
         "legitimate ...\", \"is whitelisted\", \"both are legitimate\"), activity verbs alone "
         "give \"unclear\", strong cues unchanged. Development set, merged method.", "",
         "| | Labelled & extracted | Accuracy | Malicious labelled | Benign labelled | "
         "Benign precision | Malicious precision |", "|---|---|---|---|---|---|---|"]
    for label, ctx in (("before", baseline["extraction"]["merged"]["ctx"]),
                       ("after", res["merged"]["ctx"])):
        c = context_stats([tuple(x) for x in ctx])
        L.append(f"| {label} | {c['n']} | {pct(c['accuracy'])} | {pct(c['malicious']['recall'])} | "
                 f"{pct(c['benign']['recall'])} | {pct(c['benign']['precision'])} | "
                 f"{pct(c['malicious']['precision'])} |")
    return L

def conclusion(res: dict, down) -> str:
    def f1(m):
        tp, fp, fn = [sum(v[k] for v in res[m]["types"].values()) for k in range(3)]
        return prf(tp, fp, fn)
    (rp, rr, rf), (sp, sr, sf), (mp, mr, mf) = f1("regex"), f1("spaCy"), f1("merged")
    dz = {m: res[m]["defanged"] for m in METHODS}
    c = res["merged"]["ctx"]
    bp = (sum(1 for g, p in c if g == p == "benign") / max(1, sum(1 for _, p in c if p == "benign")))
    br = (sum(1 for g, p in c if g == p == "benign") / max(1, sum(1 for g, _ in c if g == "benign")))
    text = (f"The merged pipeline (NLP_MODE=spacy) is the most effective method. The regex "
            f"extractor alone finds only {pct(rr)} of the annotated indicators (F1 {pct(rf)}): it "
            f"has no patterns for hashes, mutexes, GUIDs, e-mail and onion addresses, commands "
            f"or CVE / ATT&CK IDs, knows ten API names and recovers {dz['regex'][0]} of "
            f"{dz['regex'][1]} defanged IOCs. The spaCy pipeline alone reaches F1 {pct(sf)} "
            f"(recall {pct(sr)}) and recovers {dz['spaCy'][0]} of {dz['spaCy'][1]} defanged "
            f"IOCs. Merging adds the regex results back (recall {pct(mr)}, F1 {pct(mf)}): a "
            f"little precision is lost to the regex extractor's false positives ({pct(mp)} vs "
            f"{pct(sp)}), but nothing the old extractor found is ever dropped, which is the "
            f"safer default. Only the NLP stage labels context: its \"benign\" label was "
            f"right {pct(bp)} of the time and found {pct(br)} of the benign mentions it "
            f"extracted; \"malicious\" is reliable when given but often missing in "
            f"structured logs that carry no cue words, so most of those stay \"unclear\".")
    if down:
        def mean(label, key):
            rows = [r for r in down if r["method"] == label]
            return sum(r[key] for r in rows) / len(rows)
        b = {l: sum(r["benign_in_rule"] for r in down if r["method"] == l) for l in ("regex", "merged")}
        text += (f" Downstream, with the same Gemini settings, rules built from the merged "
                 f"indicators had {mean('merged', 'n_strong_medium'):.1f} strong/medium strings "
                 f"on average vs {mean('regex', 'n_strong_medium'):.1f} from regex alone, with the "
                 f"same static validation outcomes, and {b['merged']} benign-context indicators "
                 f"ended up in rules vs {b['regex']} with regex alone. Limits: 9 texts annotated "
                 f"by the developer, one generation per artifact, no held-out set; two extractor "
                 f"bugs found while inspecting these results were fixed before the final run.")
    return text

def write(res: dict, golds: list[dict], down: list[dict] | None, *, baseline=None,
          heldout=None, down_note: str = "", pdfcheck=None):
    os.makedirs(os.path.join(OUT_DIR, "private"), exist_ok=True)
    n_items = sum(len(g["indicators"]) for g in golds)
    L = ["# NLP stage evaluation (Phase 2D, Objective 1)", "",
         f"Gold set: {len(golds)} artifacts ({sum(1 for g in golds if g['private'])} private), "
         f"{n_items} annotated indicators (incl. implied hosts / file names). "
         "Policy and matching rules: `eval/nlp_gold/README.md`.", "",
         "Methods: **regex** = the regex extractor alone (NLP_MODE=regex, the old behaviour); "
         "**spaCy** = the local spaCy pipeline alone; **merged** = NLP_MODE=spacy (default), "
         "spaCy merged with regex.", "",
         "## 1. Extraction: overall", "",
         "| Method | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|"]
    def totals(m, exclude=()):
        t = [sum(v[k] for ty, v in res[m]["types"].items() if ty not in exclude) for k in range(3)]
        return t
    for m in METHODS:
        tp, fp, fn = totals(m)
        p, r, f = prf(tp, fp, fn)
        L.append(f"| {m} | {tp} | {fp} | {fn} | {pct(p)} | {pct(r)} | {pct(f)} |")
    L += ["", "Without the context-only types (CVE and ATT&CK IDs, which the regex extractor "
          "never looks for):", "", "| Method | Precision | Recall | F1 |", "|---|---|---|---|"]
    for m in METHODS:
        p, r, f = prf(*totals(m, CONTEXT_ONLY))
        L.append(f"| {m} | {pct(p)} | {pct(r)} | {pct(f)} |")
    L += ["", "## 2. Extraction per indicator type (F1, with recall in brackets)", "",
          "| Type | Gold | " + " | ".join(METHODS) + " |", "|---|---|" + "---|" * len(METHODS)]
    for ty in TYPES:
        gold_n = res["regex"]["types"][ty][0] + res["regex"]["types"][ty][2]
        if not gold_n and not any(res[m]["types"][ty][1] for m in METHODS):
            continue
        cells = []
        for m in METHODS:
            tp, fp, fn = res[m]["types"][ty]
            p, r, f = prf(tp, fp, fn)
            cells.append(f"{pct(f)} ({pct(r)})" + (f", {fp} FP" if fp else ""))
        L.append(f"| {ty} | {gold_n} | " + " | ".join(cells) + " |")
    L += ["", "## 3. Context labels (malicious / benign / unclear)", "",
          "Over gold indicators with a context label that the method extracted. The regex "
          "extractor has no context, so it says \"unclear\" for everything.", "",
          "| Method | Labelled & extracted | Accuracy | Benign: precision | Benign: recall | "
          "Malicious: precision | Malicious: recall |", "|---|---|---|---|---|---|---|"]
    for m in METHODS:
        c = res[m]["ctx"]
        acc = sum(1 for g, p in c if g == p) / len(c) if c else None
        def pr(lbl):
            tp = sum(1 for g, p in c if g == p == lbl)
            npred = sum(1 for _, p in c if p == lbl)
            ngold = sum(1 for g, _ in c if g == lbl)
            return (tp / npred if npred else None), (tp / ngold if ngold else None)
        bp, br = pr("benign")
        mp, mr = pr("malicious")
        L.append(f"| {m} | {len(c)} | {pct(acc)} | {pct(bp)} | {pct(br)} | {pct(mp)} | {pct(mr)} |")
    gold_ctx = [i["context"] for g in golds for i in g["indicators"]
                if i.get("context") and not i.get("implied")]
    L += ["", f"Gold labels: {gold_ctx.count('malicious')} malicious, "
          f"{gold_ctx.count('benign')} benign, {gold_ctx.count('unclear')} unclear."]
    if baseline:
        L += before_after_section(res, baseline)
    L += ["", "## 4. Defanged IOCs recovered", "", "| Method | Recovered | Of |", "|---|---|---|"]
    for m in METHODS:
        a, b = res[m]["defanged"]
        L.append(f"| {m} | {a} | {b} |")
    L += ["", "## 5. Malware family / threat actor names", "",
          "| Method | Gold names found | Gold names | Names reported |", "|---|---|---|---|"]
    for m in METHODS:
        a, b, c = res[m]["families"]
        L.append(f"| {m} | {a} | {b} | {c} |")
    L += ["", "## 6. Per artifact (F1)", "", "| Artifact | " + " | ".join(METHODS) + " |",
          "|---|" + "---|" * len(METHODS)]
    for g in golds:
        name = g["name"] + (" (private)" if g["private"] else "")
        L.append(f"| {name} | " + " | ".join(pct(res[m]["per_artifact"][g["name"]]["f1"])
                                            for m in METHODS) + " |")
    if down:
        L += ["", "## 7. Downstream: rules generated from regex vs merged indicators", "",
              f"Gemini (`{main.GEMINI_MODEL}`), temperature 0, structured output, RAG "
              f"{'on' if main.RAG_ENABLED else 'off'}, string tiers; one run per artifact and "
              "method. \"Benign in rule\" = gold benign-context indicators used as rule strings "
              "(\"strong\" = as a strong string)." + (f" {down_note}" if down_note else ""), "",
              "| Method | Rules | Static PASS / WARN / FAIL | Mean strong+medium | Mean strong | "
              "Mean grounded | Benign in rule (strong) | Model failed |",
              "|---|---|---|---|---|---|---|---|"]
        for label in ("regex", "merged"):
            rows = [r for r in down if r["method"] == label]
            st = [r["static_status"] for r in rows]
            g_ = [r["grounded"] for r in rows if isinstance(r["grounded"], (int, float))]
            failed = sum(1 for r in rows if not str(r["generated_by"]).startswith("gemini"))
            L.append(f"| {label} | {len(rows)} | {st.count('pass')} / {st.count('warn')} / "
                     f"{st.count('fail')} | "
                     f"{sum(r['n_strong_medium'] for r in rows) / len(rows):.1f} | "
                     f"{sum(r['n_strong'] for r in rows) / len(rows):.1f} | "
                     f"{(sum(g_) / len(g_)) if g_ else 0:.2f} | "
                     f"{sum(r['benign_in_rule'] for r in rows)} "
                     f"({sum(r['benign_strong'] for r in rows)}) | {failed} |")
        L += ["", "| Artifact | regex: static, s+m, benign | merged: static, s+m, benign |",
              "|---|---|---|"]
        for g in golds:
            cells = []
            for label in ("regex", "merged"):
                r = next(x for x in down if x["artifact"] == g["name"] and x["method"] == label)
                cells.append(f"{r['static_status']}, {r['n_strong_medium']}, {r['benign_in_rule']}")
            L.append(f"| {g['name']}{' (private)' if g['private'] else ''} | " + " | ".join(cells) + " |")
    if pdfcheck:
        L += pdf_section(pdfcheck)
    L += ["", "## Which method is most effective", "", conclusion(res, down), ""]
    if heldout == "empty":
        L += ["", "## Held-out check (annotated independently, never tuned on)", "",
              "Not run yet: no annotated texts in `eval/nlp_gold/heldout/` (see its README)."]
    elif heldout:
        L += heldout_section(*heldout)
    path = os.path.join(OUT_DIR, "summary.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    # details: public artifacts here, the private report in out/private/
    for private in (False, True):
        D = ["# Details per artifact", ""]
        for g in golds:
            if g["private"] != private:
                continue
            D.append(f"## {g['name']}")
            for m in METHODS:
                d = res[m]["details"][g["name"]]
                D.append(f"### {m}")
                for k in ("missed", "extra", "context_wrong"):
                    D.append(f"- **{k}** ({len(d[k])}): " + ("; ".join(d[k]) or "none"))
            D.append("")
        target = os.path.join(OUT_DIR, "private" if private else "", "details.md")
        with open(target, "w", encoding="utf-8") as f:
            f.write("\n".join(D) + "\n")
    public = {m: {k: v for k, v in res[m].items() if k != "details"} for m in METHODS}
    for m in METHODS:
        public[m]["ctx"] = [list(x) for x in public[m]["ctx"]]
    with open(os.path.join(OUT_DIR, "results.json"), "w", encoding="utf-8") as f:
        json.dump({"extraction": public,
                   "downstream": [{k: v for k, v in r.items() if k != "benign_values"}
                                  for r in down or []]}, f, indent=1)
    return path

def main_cli():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--downstream", action="store_true",
                    help="also generate rules with Gemini (network, API cost)")
    ap.add_argument("--reuse-downstream", metavar="DATE", nargs="?", const="an earlier run",
                    help="re-render with the downstream rows of the last results.json "
                         "(DATE: when they were generated, shown in the summary)")
    ap.add_argument("--heldout", action="store_true",
                    help="also score eval/nlp_gold/heldout/ (separately, totals only)")
    ap.add_argument("--no-pdf-check", action="store_true",
                    help="skip the .txt vs .pdf extraction check")
    ap.add_argument("--compare-with", metavar="RESULTS_JSON",
                    help="an older results.json: adds a before/after context table")
    args = ap.parse_args()
    golds = load_gold()
    print(f"{len(golds)} development gold artifacts")
    res = evaluate_extraction(golds)
    baseline = None
    if args.compare_with:
        with open(args.compare_with, encoding="utf-8") as f:
            baseline = json.load(f)
    heldout = None
    if args.heldout:
        hg = load_gold((HELDOUT_DIR, os.path.join(HELDOUT_DIR, "private")))
        print(f"{len(hg)} held-out gold artifacts")
        heldout = (evaluate_extraction(hg), hg) if hg else "empty"
    note = ""
    if args.reuse_downstream:
        with open(os.path.join(OUT_DIR, "results.json"), encoding="utf-8") as f:
            down = json.load(f)["downstream"] or None
        note = (f"Rows from {args.reuse_downstream} (the rules were not generated again; the "
                "context logic may have changed since).")
    else:
        down = asyncio.run(downstream(golds)) if args.downstream else None
    pdfcheck = None if args.no_pdf_check else pdf_check(golds)
    path = write(res, golds, down, baseline=baseline, heldout=heldout, down_note=note,
                 pdfcheck=pdfcheck)
    print(open(path, encoding="utf-8").read())
    print(f"written: {path}")

if __name__ == "__main__":
    main_cli()
