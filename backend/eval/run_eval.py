"""Evaluate rule generation under different configurations (Chapter 5).

Run from backend/:
  python eval/run_eval.py --dry-run
  python eval/run_eval.py --artifacts my_artifacts/ --benign clean_files/ \\
      --samples malware_samples/ --configs gemini:structured:rag,ollama:raw:norag

A configuration is provider:mode:rag[:policy]
  provider  gemini | ollama | chain (Gemini, then Ollama, as in the app)
  mode      structured | raw        (JSON + rule builder, or the old raw YARA)
  rag       rag | norag
  policy    tiered (default, Phase 2C string tiers) | basic (Phase 2B builder)
or just "template" for the no-LLM baseline. If a model fails, the pipeline
falls back as in the app, so check the generated_by column.

Inputs: --artifacts is a folder of text artifacts (.txt/.log/...). --benign
is an optional folder of clean files; every rule is scanned against them and
any match is a false positive. --samples is an optional folder of files to
detect: a sample belongs to an artifact when its file name starts with the
artifact's name without extension (e.g. emotet1.txt -> emotet1_sample.bin).

Outputs (in --out, default eval/out/<timestamp>/): results.csv with one row
per artifact and configuration, and summary.md with per-configuration
averages as a Markdown table for the report.

Reproducibility: --temperature sets the models' sampling temperature (default
0 here; the app keeps its own 0.2). --repeat N runs every configuration N
times per artifact and adds a stability table: for each artifact, the share
of runs that gave the most common string set, condition and detected
techniques (100% = every run gave the same rule).

Nothing here touches the app's database: it uses a temporary one.
"""
import argparse, asyncio, csv, os, re, statistics, sys, tempfile, time
from collections import Counter

BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP = tempfile.mkdtemp(prefix="smartyara_eval_")
# before importing main: keep the real DB and uploads untouched
os.environ["DB_PATH"] = os.path.join(_TMP, "eval.db")
os.environ["UPLOAD_DIR"] = os.path.join(_TMP, "uploads")
os.environ["ADMIN_PASSWORD"] = ""
sys.path.insert(0, BACKEND)
import main   # noqa: E402
import yara   # noqa: E402
from yara_safe import safe_compile   # noqa: E402
from validation import static_validation   # noqa: E402

DEFAULT_CONFIGS = ["gemini:structured:rag", "gemini:raw:norag",
                   "ollama:structured:rag", "ollama:raw:norag", "template"]
DRY_RUN_CONFIGS = ["ollama:structured:rag", "ollama:raw:norag", "template"]
TEXT_EXTENSIONS = (".txt", ".log", ".json", ".csv", ".xml", ".md")

DRY_RUN_ARTIFACTS = {
    "injector_report.txt": (
        "Sandbox report: process injection observed\n"
        "CreateRemoteThread VirtualAllocEx WriteProcessMemory OpenProcess\n"
        "Dropped: C:\\Users\\Public\\svchost32.exe\n"
        "Persistence: HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\svcupdate\n"
        "C2: http://malicious-update.top/payload.bin (192.168.56.101)\n"),
    "ransom_note_log.txt": (
        "Ransomware execution log\n"
        "vssadmin.exe delete shadows /all /quiet\n"
        "CryptEncrypt CryptGenKey FindFirstFileW FindNextFileW\n"
        "Encrypted files renamed to *.lockbyte\n"
        "Ransom note: C:\\Users\\Public\\README_RESTORE_FILES.txt\n"
        "Contact: restore-files@protonmail.example (tor: lockbyteabcxyz.onion)\n"),
}
DRY_RUN_BENIGN = {
    "windows_update_log.txt": (
        "Windows Update: Installing KB5031356\nCreateProcess C:\\Windows\\System32\\svchost.exe\n"
        "Downloading from http://download.windowsupdate.com/update.cab\n"),
    "readme.md": "# My project\nThis tool calls VirtualAlloc to reserve memory.\n",
}

def parse_config(name: str) -> dict:
    if name == "template":
        return {"name": name, "provider": "template", "structured": False, "rag": False,
                "tiered": False}
    parts = name.split(":")
    if len(parts) not in (3, 4) or parts[0] not in ("gemini", "ollama", "chain") \
            or parts[1] not in ("structured", "raw") or parts[2] not in ("rag", "norag") \
            or (len(parts) == 4 and parts[3] not in ("tiered", "basic")):
        sys.exit(f"Bad config {name!r}: use provider:structured|raw:rag|norag[:tiered|basic] "
                 f"or template")
    return {"name": name, "provider": parts[0], "structured": parts[1] == "structured",
            "rag": parts[2] == "rag", "tiered": len(parts) == 3 or parts[3] == "tiered"}

# the rule without its file-type checks, to test whether the strings part
# matches a text artifact (a PE rule can't match a text report)
strip_type_guards = static_validation.strip_type_guards

def read_text_files(folder: str) -> dict[str, bytes]:
    files = {}
    for f in sorted(os.listdir(folder)):
        path = os.path.join(folder, f)
        if os.path.isfile(path) and f.lower().endswith(TEXT_EXTENSIONS):
            with open(path, "rb") as fh:
                files[f] = fh.read()
    return files

def read_all_files(folder: str) -> dict[str, bytes]:
    files = {}
    for f in sorted(os.listdir(folder)) if folder else []:
        path = os.path.join(folder, f)
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                files[f] = fh.read()
    return files

async def run_one(artifact: str, data: bytes, config: dict, use_nlp: bool) -> dict:
    text = data.decode("utf-8", errors="ignore")
    # use_nlp: the app's NLP stage (NLP_MODE, default spacy = spaCy merged with
    # regex), with the same indicators handed to generation as in an upload
    indicators = (main.nlp_stage.for_generation(await main.extract_indicators_nlp(text))
                  if use_nlp else main.extract_indicators_regex(text))
    started = time.time()
    if config["provider"] == "template":
        techniques = [t["id"] for t in main.rag_kb.match_attack(indicators, text)]
        rule_text, generated_by = main._fallback_yara(artifact, indicators, techniques), "template"
        info = {"metrics": main.rule_builder.analyze_rule_text(rule_text, indicators, text)}
    else:
        providers = ("gemini", "ollama") if config["provider"] == "chain" else (config["provider"],)
        rule_text, generated_by, info = await main.generate_yara_rule(
            artifact, indicators, text, providers=providers,
            structured=config["structured"], rag=config["rag"], tiered=config["tiered"])
    latency = time.time() - started
    compiled, message = main.validate_yara(rule_text)
    metrics = info.get("metrics") or {}
    strength = {}
    if compiled:
        # the same strength analysis the app stores; threat intel comes from the
        # cache that generation filled, and asks the providers only for what's missing
        family = info.get("target_family") or {}
        intel = await main.analyze_rule(rule_text, artifact_text=text,
                                        target_family=family.get("name"),
                                        ti_config=main.TI_CONFIG, ti_mode="network",
                                        ti_budget=30, corpus=main.BENIGN, benign_scan=True,
                                        indicators=indicators)
        tiers = [s["tier"] for s in intel["strings"]]
        verdicts = [(s.get("ti") or {}) for s in intel["strings"]]
        # static validation, exactly as the app runs it after generation
        report = static_validation.run_static(rule_text, intel=intel, artifact_text=text,
                                              indicators=indicators,
                                              ti_providers=main.providers_status(main.TI_CONFIG))
        statuses = [c["status"] for c in report["checks"]]
        x_check = next(c for c in report["checks"] if c["id"] == "compile_yara_x")
        # every text string of the PE / ransom-note rules carries "wide"
        wide_types = {b["name"] for b in intel["blocks"]
                      if b["target_type"] in ("windows_pe", "ransom_note")}
        text_lines = [line for name, block in static_validation.split_rules(rule_text)
                      if name in wide_types
                      for line in block.splitlines()
                      if line.strip().startswith("$") and '= "' in line]
        strength_static = {
            "static_status": report["overall"], "n_pass": statuses.count("pass"),
            "n_warn": statuses.count("warn"), "n_fail": statuses.count("fail"),
            "yara_x_ok": x_check["status"] == "pass",
            "benign_hits": len((intel.get("benign_scan") or {}).get("hits") or []),
            "n_strong_medium": tiers.count("strong") + tiers.count("medium"),
            "has_wide": bool(text_lines) and all(" wide" in l for l in text_lines),
            "companion_rule": len(intel["blocks"]) > 1,
            "detected_techniques": " ".join(t["id"] for t in intel["mitre"]),
            "observed_behaviours": " ".join(t["id"] for t in intel.get("observed") or []),
            "static_fails": "; ".join(c["id"] for c in report["checks"] if c["status"] == "fail")}
        strength = {"target_family": family.get("name") or "",
                    "target_type": intel["target_type"],
                    "confidence": report["confidence"]["level"], **strength_static,
                    "fp_risk": intel["fp_risk"], "n_strong": tiers.count("strong"),
                    "n_medium": tiers.count("medium"), "n_weak": tiers.count("weak"),
                    "mitre_techniques": " ".join(t["id"] for t in intel["mitre"]),
                    "ti_checked": sum(1 for v in verdicts if v.get("checked")),
                    "ti_malicious": sum(1 for v in verdicts if v.get("verdict") in (
                        "verified_family", "verified_other_family", "malicious_unattributed")),
                    "ti_verified": sum(1 for v in verdicts if v.get("verdict") == "verified_family"),
                    "ti_known_benign": sum(1 for v in verdicts
                                           if v.get("verdict") == "known_benign"),
                    "tightened": bool(info.get("tightening"))}
    return {**strength, "rule_text": rule_text, "generated_by": generated_by, "compiled": compiled,
            "compile_error": "" if compiled else message, "repaired": bool(info.get("repaired")),
            "latency_s": round(latency, 2), "n_indicators": len(indicators),
            "n_strings": metrics.get("n_strings"), "n_dropped": metrics.get("n_dropped", ""),
            "strings_grounded_ratio": metrics.get("grounded_ratio"),
            "condition_type": metrics.get("condition_type"),
            "n_required": metrics.get("n_required"),
            "rag_sources": "; ".join(f"{s['name']} ({s['score']})"
                                     for s in info.get("rag_sources") or [])}

def scan(rule_text: str, files: dict[str, bytes]) -> list[str]:
    rules = safe_compile(source=rule_text)
    return [name for name, data in files.items() if rules.match(data=data)]

def rule_signature(rule_text: str) -> dict:
    """What the stability table compares between runs: the string values with
    their modifiers (ids and order ignored), the strong/medium ones alone
    (tiered rules name weak strings $s_weak_N) and the condition(s)."""
    found = [(m.group(1), m.group(2).strip()) for m in
             re.finditer(r"(?m)^\s*\$(\w*)\s*=\s*(.+)$", rule_text or "")]
    conditions = [c.strip() for c in
                  re.findall(r"(?s)condition:\s*(.*?)\n\s*\}", rule_text or "")]
    return {"strings": "\n".join(sorted(v for _, v in found)),
            "core_strings": "\n".join(sorted(v for i, v in found
                                             if not i.startswith("s_weak"))),
            "condition": "\n".join(conditions)}

def agreement(values: list) -> float:
    """Share of runs that agree with the most common answer (1.0 = all the same)."""
    return Counter(values).most_common(1)[0][1] / len(values) if values else 0.0

COLUMNS = ["artifact", "config", "run", "generated_by", "compiled", "repaired", "latency_s",
           "n_indicators", "n_strings", "n_dropped", "strings_grounded_ratio",
           "condition_type", "n_required", "rag_sources", "target_family", "target_type",
           "confidence", "fp_risk", "n_strong", "n_medium", "n_weak", "mitre_techniques",
           "ti_checked", "ti_malicious", "ti_verified", "ti_known_benign", "tightened",
           "static_status", "n_pass", "n_warn", "n_fail", "static_fails", "yara_x_ok",
           "benign_hits", "n_strong_medium", "has_wide", "companion_rule",
           "detected_techniques", "observed_behaviours",
           "self_match", "core_match",
           "false_positive_hits", "false_positive_files", "detection_hit", "compile_error"]

async def evaluate(artifacts: dict[str, bytes], benign: dict[str, bytes],
                   samples: dict[str, bytes], configs: list[dict], out_dir: str,
                   use_nlp: bool, repeat: int = 1) -> list[dict]:
    os.makedirs(os.path.join(out_dir, "rules"), exist_ok=True)
    rows = []
    for artifact, data in artifacts.items():
        stem = os.path.splitext(artifact)[0]
        own_samples = {n: d for n, d in samples.items() if n.startswith(stem)}
        for config, run in [(c, n) for c in configs for n in range(1, repeat + 1)]:
            print(f"[eval] {artifact} :: {config['name']}"
                  + (f" (run {run}/{repeat})" if repeat > 1 else ""), flush=True)
            r = await run_one(artifact, data, config, use_nlp)
            row = {"artifact": artifact, "config": config["name"], "run": run, **r}
            if r["compiled"]:
                fps = scan(r["rule_text"], benign)
                row.update(self_match=bool(scan(r["rule_text"], {artifact: data})),
                           core_match=bool(scan(strip_type_guards(r["rule_text"]),
                                                {artifact: data})),
                           false_positive_hits=len(fps), false_positive_files="; ".join(fps),
                           detection_hit=(bool(scan(r["rule_text"], own_samples))
                                          if own_samples else ""))
            else:
                row.update(self_match=False, core_match=False, false_positive_hits="",
                           false_positive_files="",
                           detection_hit="" if not own_samples else False)
            rule_file = (f"{stem}__{config['name'].replace(':', '_')}"
                         f"{f'__run{run}' if repeat > 1 else ''}.yar")
            with open(os.path.join(out_dir, "rules", rule_file), "w", encoding="utf-8") as f:
                f.write(r["rule_text"] + "\n")
            print(f"       -> {row['generated_by']}, compiled={row['compiled']}, "
                  f"type={row.get('target_type')}, confidence={row.get('confidence')}, "
                  f"fp_risk={row.get('fp_risk')}, FP={row['false_positive_hits']}, "
                  f"{row['latency_s']}s", flush=True)
            rows.append(row)
    return rows

def _pct(values) -> str:
    values = [v for v in values if v != ""]
    return f"{100 * sum(bool(v) for v in values) / len(values):.0f}%" if values else "-"

def _avg(values, digits=2) -> str:
    values = [float(v) for v in values if v not in ("", None)]
    return f"{statistics.mean(values):.{digits}f}" if values else "-"

def stability(rows: list[dict]) -> dict:
    """Agreement between repeated runs of one artifact and configuration."""
    sigs = [rule_signature(r["rule_text"]) for r in rows]
    return {"runs": len(rows),
            "strings": agreement([s["strings"] for s in sigs]),
            "core_strings": agreement([s["core_strings"] for s in sigs]),
            "condition": agreement([s["condition"] for s in sigs]),
            "detected": agreement([r.get("detected_techniques") or "" for r in rows]),
            "models": ", ".join(sorted({r["generated_by"] for r in rows}))}

def stability_table(rows: list[dict], configs: list[dict]) -> list[str]:
    if not any((r.get("run") or 1) > 1 for r in rows):
        return []
    lines = ["", "**Stability over repeated runs** (share of runs that agree with the most "
                 "common result)", "",
             "| Config | Artifact | Runs | Same strings | Same strong/medium strings | "
             "Same condition | Same detected techniques | Generated by |",
             "|---|---|---|---|---|---|---|---|"]
    pct = lambda v: f"{100 * v:.0f}%"
    for config in configs:
        per = {}
        for r in rows:
            if r["config"] == config["name"]:
                per.setdefault(r["artifact"], []).append(r)
        stats = []
        for artifact, rs in per.items():
            s = stability(rs)
            stats.append(s)
            lines.append(f"| {config['name']} | {artifact} | {s['runs']} | {pct(s['strings'])} | "
                         f"{pct(s['core_strings'])} | {pct(s['condition'])} | "
                         f"{pct(s['detected'])} | {s['models']} |")
        if stats:
            avg = lambda k: statistics.mean(s[k] for s in stats)
            lines.append(f"| {config['name']} | **average** | | **{pct(avg('strings'))}** | "
                         f"**{pct(avg('core_strings'))}** | **{pct(avg('condition'))}** | "
                         f"**{pct(avg('detected'))}** | |")
    return lines

def summarise(rows: list[dict], configs: list[dict], n_benign: int, has_samples: bool) -> str:
    lines = ["| Config | Runs | Model answered | Compiled | Repaired | Avg latency (s) | "
             "Avg strings | Grounded strings | Needs >=2 strings | Strong / med / weak (avg) | "
             "High confidence | FP risk low | TI checked / malicious / benign-listed | "
             "Self-match | Strings match | "
             f"False positives (of {n_benign} benign) |" + (" Detection |" if has_samples else ""),
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|" +
             ("---|" if has_samples else "")]
    for config in configs:
        rs = [r for r in rows if r["config"] == config["name"]]
        if not rs:
            continue
        answered = [r["generated_by"] != "template" for r in rs] \
            if config["provider"] != "template" else ["" for _ in rs]
        fp_runs = [r["false_positive_hits"] for r in rs if r["false_positive_hits"] != ""]
        line = (f"| {config['name']} | {len(rs)} | {_pct(answered)} | "
                f"{_pct([r['compiled'] for r in rs])} | {_pct([r['repaired'] for r in rs])} | "
                f"{_avg([r['latency_s'] for r in rs], 1)} | {_avg([r['n_strings'] for r in rs], 1)} | "
                f"{_avg([r['strings_grounded_ratio'] for r in rs])} | "
                f"{_pct([(r['n_required'] or 0) >= 2 for r in rs])} | "
                f"{_avg([r.get('n_strong') for r in rs], 1)} / "
                f"{_avg([r.get('n_medium') for r in rs], 1)} / "
                f"{_avg([r.get('n_weak') for r in rs], 1)} | "
                f"{_pct([r.get('confidence') == 'high' for r in rs])} | "
                f"{_pct([r.get('fp_risk') == 'low' for r in rs])} | "
                f"{sum(r.get('ti_checked') or 0 for r in rs)} / "
                f"{sum(r.get('ti_malicious') or 0 for r in rs)} / "
                f"{sum(r.get('ti_known_benign') or 0 for r in rs)} | "
                f"{_pct([r['self_match'] for r in rs])} | "
                f"{_pct([r.get('core_match') for r in rs])} | "
                f"{_avg(fp_runs)} avg, {sum(1 for v in fp_runs if v)} rule(s) with any |")
        if has_samples:
            line += f" {_pct([r['detection_hit'] for r in rs])} |"
        lines.append(line)
    # static validation, per configuration
    lines += ["", "**Static validation (inside SmartYARA)**", "",
              "| Config | Static pass / warn / fail | Checks pass / warn / fail (avg) | YARA-X ok | "
              "Clean-file hits | TI-verified strings | Strong+medium (avg) | ascii wide on PE text | "
              "Companion note rule | Confidence high / med / low | Detected / observed techniques (avg) |",
              "|---|---|---|---|---|---|---|---|---|---|---|"]
    for config in configs:
        rs = [r for r in rows if r["config"] == config["name"] and r.get("static_status")]
        if not rs:
            continue
        st = [r["static_status"] for r in rs]
        conf = [r.get("confidence") for r in rs]
        count = lambda v: len(str(v).split()) if v else 0
        lines.append(
            f"| {config['name']} | {st.count('pass')} / {st.count('warn')} / {st.count('fail')} | "
            f"{_avg([r['n_pass'] for r in rs], 1)} / {_avg([r['n_warn'] for r in rs], 1)} / "
            f"{_avg([r['n_fail'] for r in rs], 1)} | {_pct([r['yara_x_ok'] for r in rs])} | "
            f"{sum(r['benign_hits'] for r in rs)} | {sum(r.get('ti_verified') or 0 for r in rs)} | "
            f"{_avg([r['n_strong_medium'] for r in rs], 1)} | {_pct([r['has_wide'] for r in rs])} | "
            f"{sum(1 for r in rs if r['companion_rule'])} | "
            f"{conf.count('high')} / {conf.count('medium')} / {conf.count('low')} | "
            f"{_avg([count(r['detected_techniques']) for r in rs], 1)} / "
            f"{_avg([count(r['observed_behaviours']) for r in rs], 1)} |")
    lines += stability_table(rows, configs)
    notes = [
        "",
        "- **Model answered**: share of runs where the configured model produced the rule "
        "(otherwise the pipeline fell back, see `generated_by`).",
        "- **Grounded strings**: average share of a rule's strings that really appear in "
        "the artifact or its extracted indicators.",
        "- **Needs >=2 strings**: share of rules whose condition can't fire on a single string "
        "(`n_required` >= 2; computed by analysing the condition).",
        "- **Strong / med / weak**: average number of strings per strength tier (strong: "
        "verified or distinctive and absent from clean files; weak: API names, common "
        "commands, generic text).",
        "- **High confidence / FP risk low**: share of rules with at least one strong string, "
        "and rated low false-positive risk (see the Strength panel).",
        "- **TI checked / malicious / benign-listed**: strings (all runs of the config) that a "
        "threat-intel provider could check; that a feed lists as malicious; that OTX "
        "whitelists (e.g. api.telegram.org: legitimate, though abused by malware).",
        "- **Self-match**: the whole rule matches the artifact it was generated from. A rule "
        "for a Windows/Linux binary has a file-type check, so it can't match a text report: "
        "**Strings match** tests the same rule without the file-type check.",
        "- **False positives**: matches on the clean files; lower is better.",
        "- **Static validation**: the app's static checks (validation/static_validation.py) "
        "of each rule. A rule never reaches high confidence before a passing environment test "
        "(Environment 1: Kali analysis lab, or Environment 2: Ubuntu SIEM), so high is "
        "always 0 here. Detected techniques have evidence in the rule; observed behaviours "
        "only in the artifact.",
    ]
    return "\n".join(lines + notes) + "\n"

def write_outputs(rows, configs, out_dir, n_benign, has_samples, args_text):
    with open(os.path.join(out_dir, "results.csv"), "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    summary = summarise(rows, configs, n_benign, has_samples)
    with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
        f.write(f"# SmartYARA evaluation\n\nRun: `{args_text}`  \n"
                f"Date: {time.strftime('%Y-%m-%d %H:%M')}  \n"
                f"Models: Gemini `{main.GEMINI_MODEL}`"
                f"{' (fallback ' + main.GEMINI_FALLBACK_MODEL + ')' if main.GEMINI_FALLBACK_MODEL else ''}"
                f", Ollama `{main.OLLAMA_MODEL}`; temperature {main.LLM_TEMPERATURE}; "
                f"RAG top-k {main.RAG_TOP_K}, "
                f"min score {main.RAG_MIN_SCORE}\n\n{summary}")
    return summary

def main_cli(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--artifacts", help="folder of text artifacts")
    p.add_argument("--benign", help="folder of clean files for false-positive testing")
    p.add_argument("--samples", help="folder of files to detect (name starts with the artifact's)")
    p.add_argument("--configs", help="comma-separated configurations (see above)")
    p.add_argument("--out", help="output folder (default eval/out/<timestamp>)")
    p.add_argument("--use-nlp", action="store_true",
                   help="extract indicators with the app's NLP stage (NLP_MODE; default "
                        "spaCy merged with regex) instead of the regex extractor alone")
    p.add_argument("--dry-run", action="store_true",
                   help="use 2 built-in artifacts and 2 benign files")
    p.add_argument("--temperature", type=float, default=0.0,
                   help="sampling temperature for both models (default 0 for reproducible "
                        "runs; the app uses %(app)s)" % {"app": main.LLM_TEMPERATURE})
    p.add_argument("--repeat", type=int, default=1,
                   help="run each configuration N times per artifact and report stability")
    args = p.parse_args(argv)
    if args.repeat < 1:
        p.error("--repeat must be at least 1")
    main.LLM_TEMPERATURE = args.temperature

    if args.dry_run:
        artifacts = {k: v.encode() for k, v in DRY_RUN_ARTIFACTS.items()}
        benign = {k: v.encode() for k, v in DRY_RUN_BENIGN.items()}
        samples = {}
        config_names = (args.configs or ",".join(DRY_RUN_CONFIGS)).split(",")
    else:
        if not args.artifacts:
            p.error("--artifacts is required (or use --dry-run)")
        artifacts = read_text_files(args.artifacts)
        benign = read_all_files(args.benign) if args.benign else {}
        samples = read_all_files(args.samples) if args.samples else {}
        config_names = (args.configs or ",".join(DEFAULT_CONFIGS)).split(",")
        if not artifacts:
            sys.exit(f"No text artifacts found in {args.artifacts}")
    configs = [parse_config(c.strip()) for c in config_names if c.strip()]
    out_dir = args.out or os.path.join(BACKEND, "eval", "out", time.strftime("%Y%m%d_%H%M%S"))
    os.makedirs(out_dir, exist_ok=True)
    print(f"[eval] {len(artifacts)} artifact(s) x {len(configs)} config(s) x {args.repeat} run(s); "
          f"{len(benign)} benign, {len(samples)} sample file(s); temperature "
          f"{args.temperature} -> {out_dir}")
    rows = asyncio.run(evaluate(artifacts, benign, samples, configs, out_dir, args.use_nlp,
                                repeat=args.repeat))
    summary = write_outputs(rows, configs, out_dir, len(benign), bool(samples),
                            " ".join(["run_eval.py"] + (argv or sys.argv[1:])))
    print("\n" + summary)
    print(f"[eval] wrote {os.path.join(out_dir, 'results.csv')} and summary.md")
    return out_dir

if __name__ == "__main__":
    main_cli()
