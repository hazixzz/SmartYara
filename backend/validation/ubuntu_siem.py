"""Environment 2: Ubuntu SIEM (Wazuh) (Phase 3B).

Approved rules are deployed to the Wazuh manager on the Ubuntu VM. A file
dropped into the monitored folder /var/yara-test/ raises a FIM alert, the
FIM alert runs the YARA active response (siem/wazuh/yara.sh), and a YARA
match becomes a level-12 Wazuh alert in group "yara" that is stored in the
Wazuh indexer. This module deploys rules, generates HARMLESS test files from a
rule (strings only, no executable code), drops them, reads the alerts back from
the indexer, cross-checks with a direct yara scan, and scores the result for
the checklist row "Tested in Environment 2: Ubuntu SIEM (Wazuh)".

Safety: every SSH call goes through validation/kali.py (LAB_ENABLED switch,
key-only BatchMode SSH, host must be an IP inside LAB_SUBNET). Rules are
compiled with yara_safe (includes off) and include directives are refused
before anything is sent. Test files are deleted right after each test.
Nothing here returns the VM's address to the API; errors are reduced to a
category by validation/lab.py.

Settings (backend/.env):
  UBUNTU_HOST=192.168.150.10   UBUNTU_USER=haziq
  UBUNTU_SSH_KEY=...           (optional; defaults to KALI_SSH_KEY)
  WAZUH_INDEXER_URL=https://192.168.150.10:9200
  WAZUH_INDEXER_USER / WAZUH_INDEXER_PASSWORD
  WAZUH_INDEXER_VIA=ssh        (default) query the indexer from the VM itself
                               (it listens on 127.0.0.1 only in the all-in-one
                               install); "direct" = from this computer
  SIEM_KALI_KEY=~/.ssh/smartyara_siem   (optional, for --real-samples: a
                               lab-only key ON KALI that may log in to the
                               Ubuntu VM; samples go Kali -> Ubuntu directly)

Real samples (optional, siem/siem_test.py --real-samples): the password zip
is copied by Kali straight to the Ubuntu VM over the host-only network (never
through this computer), extracted only into /var/yara-test/ for the test,
never executed (YARA scanning only), and the zip and the file are deleted
right after. The subnet check runs for both VMs before every sample.
"""
import hashlib, json, os, re, shlex, time, uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Optional
from urllib.parse import urlparse

from validation import kali
from validation.environments import UBUNTU_SIEM
from yara_safe import INCLUDE_MESSAGE, has_include, safe_compile

HELPER = "sudo -n /usr/local/sbin/smartyara-siem"
TEST_DIR = "/var/yara-test"
RULE_PREFIX = "smartyara_rule_"
ALERT_INDEX = "wazuh-alerts-*"
YARA_ALERT_RULE = "108001"
FIM_RULES = ("100300", "100301")
ALERT_WAIT = 90          # seconds to wait for an expected alert
SETTLE = 20              # seconds after the FIM alert before "no YARA alert" counts
POLL = 2

class SiemUnreachable(kali.LabUnreachable):
    """SSH to the Ubuntu SIEM VM failed."""

class TestFileError(ValueError):
    """No harmless test file can be built from this rule."""

@dataclass
class SiemConfig:
    host: str = ""
    user: str = ""
    key: str = ""
    subnet: str = ""
    indexer_url: str = "https://127.0.0.1:9200"
    indexer_user: str = ""
    indexer_password: str = field(default="", repr=False)
    via: str = "ssh"

    @classmethod
    def from_env(cls) -> "SiemConfig":
        return cls(host=os.getenv("UBUNTU_HOST", "").strip(),
                   user=os.getenv("UBUNTU_USER", "").strip(),
                   key=(os.getenv("UBUNTU_SSH_KEY") or os.getenv("KALI_SSH_KEY", "")).strip(),
                   subnet=os.getenv("LAB_SUBNET", "").strip(),
                   indexer_url=os.getenv("WAZUH_INDEXER_URL", "https://127.0.0.1:9200").strip(),
                   indexer_user=os.getenv("WAZUH_INDEXER_USER", "").strip(),
                   indexer_password=os.getenv("WAZUH_INDEXER_PASSWORD", ""),
                   via=os.getenv("WAZUH_INDEXER_VIA", "ssh").strip().lower() or "ssh")

    @property
    def ssh(self) -> kali.LabConfig:
        """The SSH settings, for validation/kali.py (and lab.check)."""
        return kali.LabConfig(host=self.host, user=self.user, key=self.key, subnet=self.subnet,
                              label="Ubuntu SIEM VM", unreachable=SiemUnreachable,
                              settings="UBUNTU_HOST, UBUNTU_USER, UBUNTU_SSH_KEY (or "
                                       "KALI_SSH_KEY) and LAB_SUBNET")

    @property
    def stage(self) -> str:
        return f"/home/{self.user}/smartyara-stage"

# ── SSH ──────────────────────────────────────────────────────────────────────
def run(cfg: SiemConfig, command: str, stdin: Optional[bytes] = None, timeout: float = 120):
    return kali.run(cfg.ssh, command, stdin=stdin, timeout=timeout)

def helper(cfg: SiemConfig, sub: str, timeout: float = 180) -> str:
    """One subcommand of the root helper (siem/wazuh/smartyara-siem)."""
    proc = run(cfg, f"{HELPER} {shlex.quote(sub)}", timeout=timeout)
    if proc.returncode != 0:
        raise kali.LabError(f"smartyara-siem {sub} failed: "
                            + proc.stderr.decode("utf-8", "replace").strip()[-400:])
    return proc.stdout.decode("utf-8", "replace")

def put_file(cfg: SiemConfig, remote: str, data: bytes) -> None:
    """Write a file on the VM atomically (temp file + rename)."""
    folder, tmp = remote.rsplit("/", 1)[0], f"{remote}.tmp-{uuid.uuid4().hex[:8]}"
    proc = run(cfg, f"mkdir -p -m 700 {shlex.quote(folder)} && cat > {shlex.quote(tmp)} && "
                    f"mv -f {shlex.quote(tmp)} {shlex.quote(remote)}", stdin=data)
    if proc.returncode != 0:
        raise kali.LabError(f"could not write {remote} on the Ubuntu SIEM VM")

# ── the Wazuh indexer ────────────────────────────────────────────────────────
def ensure_ca(cfg: SiemConfig) -> str:
    """The indexer's root certificate on the VM (copied once from the
    install files by the helper). TLS is always verified against it."""
    ca = f"{cfg.stage}/root-ca.pem"
    proc = run(cfg, f"test -s {ca} || ({HELPER} root-ca > {ca}.tmp && chmod 600 {ca}.tmp && "
                    f"mv -f {ca}.tmp {ca})")
    if proc.returncode != 0:
        raise kali.LabError("could not get the indexer's root certificate")
    return ca

def _curl_config(cfg: SiemConfig) -> bytes:
    """curl reads the credentials from stdin: they never appear in a process
    list or on a command line."""
    pw = cfg.indexer_password.replace("\\", "\\\\").replace('"', '\\"')
    usr = cfg.indexer_user.replace("\\", "\\\\").replace('"', '\\"')
    return f'user = "{usr}:{pw}"\n'.encode()

def indexer_search(cfg: SiemConfig, body: dict, index: str = ALERT_INDEX) -> dict:
    if not (cfg.indexer_user and cfg.indexer_password):
        raise kali.LabError("set WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD in backend/.env")
    if cfg.via == "direct":
        import requests
        kali.check_target(urlparse(cfg.indexer_url).hostname or "", cfg.subnet)
        ca = os.getenv("WAZUH_INDEXER_CA", "")
        r = requests.post(f"{cfg.indexer_url.rstrip('/')}/{index}/_search", json=body,
                          auth=(cfg.indexer_user, cfg.indexer_password),
                          verify=ca or True, timeout=20)
        if r.status_code != 200:
            raise kali.LabError(f"indexer query failed (HTTP {r.status_code})")
        return r.json()
    port = urlparse(cfg.indexer_url).port or 9200
    ca = ensure_ca(cfg)
    url = f"https://127.0.0.1:{port}/{index}/_search"
    proc = run(cfg, f"curl -sS --max-time 20 --cacert {ca} -K - -H 'Content-Type: application/json' "
                    f"-X POST {shlex.quote(url)} --data-binary {shlex.quote(json.dumps(body))}",
               stdin=_curl_config(cfg), timeout=60)
    out = proc.stdout.decode("utf-8", "replace")
    try:
        answer = json.loads(out)
    except ValueError:
        raise kali.LabError("indexer query failed: "
                            + proc.stderr.decode("utf-8", "replace").strip()[-200:])
    if "error" in answer:
        raise kali.LabError(f"indexer query failed: {str(answer['error'])[:200]}")
    return answer

def alerts_for_path(cfg: SiemConfig, path: str) -> dict:
    """{"yara": [alert...], "fim": bool} for one dropped file."""
    body = {"size": 50, "sort": [{"timestamp": {"order": "asc"}}],
            "query": {"bool": {
                "filter": [{"terms": {"rule.id": [YARA_ALERT_RULE, *FIM_RULES]}}],
                "should": [{"match_phrase": {"data.yara_scanned_file": path}},
                           {"match_phrase": {"syscheck.path": path}}],
                "minimum_should_match": 1}}}
    hits = indexer_search(cfg, body).get("hits", {}).get("hits", [])
    yara_alerts, fim = [], False
    for h in hits:
        src = h.get("_source", {})
        rid = str((src.get("rule") or {}).get("id"))
        data = src.get("data") or {}
        if rid == YARA_ALERT_RULE and data.get("yara_scanned_file") == path:
            yara_alerts.append({"alert_id": h.get("_id"), "yara_rule": data.get("yara_rule"),
                                "sha256": data.get("yara_sha256"),
                                "timestamp": src.get("timestamp"),
                                "agent": (src.get("agent") or {}).get("id"),
                                "level": (src.get("rule") or {}).get("level")})
        elif rid in FIM_RULES and (src.get("syscheck") or {}).get("path") == path:
            fim = True
    return {"yara": yara_alerts, "fim": fim}

def _epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        return None

# ── deploy ───────────────────────────────────────────────────────────────────
def rule_file_name(rule_id: Optional[int] = None, stem: Optional[str] = None) -> str:
    if rule_id is not None:
        return f"{RULE_PREFIX}{int(rule_id)}.yar"
    clean = re.sub(r"[^A-Za-z0-9_.-]", "_", stem or "rule")[:80]
    return f"smartyara_file_{clean}.yar"

def check_rule_text(text: str) -> list[str]:
    """Refuse include directives; compile with yara_safe. Returns the rule names."""
    if has_include(text):
        raise ValueError(INCLUDE_MESSAGE)
    try:
        rules = safe_compile(source=text)
    except Exception as e:      # yara.SyntaxError / yara.Error
        raise ValueError(f"the rule does not compile: {str(e)[:200]}")
    return [r.identifier for r in rules]

def sha256(data) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()

def read_manifest(cfg: SiemConfig) -> dict:
    proc = run(cfg, f"cat {cfg.stage}/manifest.json 2>/dev/null || true")
    try:
        return json.loads(proc.stdout.decode() or "{}") or {"rules": {}}
    except ValueError:
        return {"rules": {}}

def deploy(cfg: SiemConfig, add: list[dict], remove: tuple = (), dry_run: bool = False) -> dict:
    """add: [{"file", "text", "rule_id", "version"}]; remove: rule file names.
    Writes the staged rules, makes the Wazuh rule folder mirror them (helper
    sync-rules: compile check, include check, atomic moves) and keeps a
    manifest (rule id, version, sha256, time). YARA reads the folder on every
    scan, so no restart is needed."""
    for r in add:
        r["rule_names"] = check_rule_text(r["text"])
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}\.yar", r["file"]):
            raise ValueError(f"bad rule file name: {r['file']}")
    manifest = read_manifest(cfg)
    rules = dict(manifest.get("rules") or {})
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for f in remove:
        rules.pop(f, None)
    for r in add:
        rules[r["file"]] = {"rule_id": r.get("rule_id"), "version": r.get("version"),
                            "sha256": sha256(r["text"]), "deployed_at": now,
                            "rule_names": r["rule_names"], "source": r.get("source")}
    plan = {"add": [r["file"] for r in add], "remove": list(remove), "rules": rules}
    if dry_run:
        return {"dry_run": True, **plan}
    run(cfg, f"mkdir -p -m 700 {cfg.stage}/rules")
    for r in add:
        put_file(cfg, f"{cfg.stage}/rules/{r['file']}", r["text"].encode("utf-8"))
    for f in remove:
        run(cfg, f"rm -f {shlex.quote(cfg.stage + '/rules/' + f)}")
    out = helper(cfg, "sync-rules")
    live = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].endswith(".yar"):
            live[parts[1]] = parts[0]
    for f, m in rules.items():
        if live.get(f) != m["sha256"]:
            raise kali.LabError(f"{f} on the Wazuh manager does not match what was deployed")
    put_file(cfg, f"{cfg.stage}/manifest.json",
             json.dumps({"updated": now, "rules": rules}, indent=1).encode())
    return {"dry_run": False, **plan, "live": live}

# ── harmless test files ──────────────────────────────────────────────────────
SEP = b"\x00\n\x00\n\x00"
CLEAN_TEXT = b"SmartYARA clean control file. It contains no indicators.\n"

def _pe_stub() -> bytes:
    """A PE header only (MZ, e_lfanew, "PE\\0\\0"): no code, no sections."""
    b = bytearray(0x100)
    b[0:2] = b"MZ"
    b[0x3C:0x40] = (0x80).to_bytes(4, "little")
    b[0x80:0x84] = b"PE\0\0"
    b[0x84:0x86] = (0x14C).to_bytes(2, "little")
    b[0x98:0x9A] = (0x10B).to_bytes(2, "little")
    return bytes(b)

def _stub(rule_text: str) -> bytes:
    if re.search(r"0x464c457f|\\x7fELF", rule_text, re.I):
        return b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 9
    return _pe_stub()

def _hex_bytes(value: str) -> Optional[bytes]:
    body = value.strip().strip("{}").strip()
    if "(" in body or "~" in body:
        return None
    out = bytearray()
    for tok in re.findall(r"\[[^\]]*\]|[0-9A-Fa-f?]{2}", body):
        if tok.startswith("["):
            lo = tok[1:-1].split("-")[0].strip()
            out += b"\x00" * (int(lo) if lo.isdigit() else 0)
        else:
            out.append(int(tok.replace("?", "0"), 16))
    return bytes(out) or None

def _variants(s: dict) -> list[bytes]:
    """The bytes that make one YARA string match (each encoding it asks for)."""
    mods = [str(m).split("(")[0] for m in s.get("modifiers") or []]
    if s.get("type") == "byte":
        b = _hex_bytes(s.get("value", ""))
        return [b] if b else []
    if s.get("type") != "text" or "base64" in mods or "base64wide" in mods:
        return []
    value = s.get("value", "")
    if "\\" in value:
        value = value.encode("utf-8").decode("unicode_escape", "ignore")
    out = []
    if "wide" in mods:
        out.append(value.encode("utf-16-le"))
    if "ascii" in mods or "wide" not in mods:
        out.append(value.encode("latin-1", "ignore"))
    return out

def make_test_files(rule_text: str) -> dict:
    """Three harmless files for the rule's MAIN (first) rule, each checked
    with a local yara_safe compile:
      match      a header ("MZ"/PE or ELF, no code) + the main rule's strings
      near_miss  the same with too few strings (matches no rule in the file)
      clean      the header + plain text (matches no rule)"""
    import plyara
    check_rule_text(rule_text)
    compiled = safe_compile(source=rule_text)
    parsed = plyara.Plyara().parse_string(rule_text)
    if not parsed:
        raise TestFileError("no rule found")
    main = parsed[0]
    names = [r["rule_name"] for r in parsed]
    pieces = [v for v in (_variants(s) for s in main.get("strings") or []) if v]
    stub = _stub(rule_text)

    def build(chosen) -> bytes:
        return stub + SEP + SEP.join(b for p in chosen for b in p) + SEP

    def hits(data: bytes) -> set:
        return {m.rule for m in compiled.match(data=data, timeout=10)}

    match = build(pieces)
    if main["rule_name"] not in hits(match):
        raise TestFileError("the main rule's condition needs more than its strings (e.g. "
                            "regexes or file structure), so no harmless match file can be built")
    # near miss: drop strings from the end until nothing matches, then add
    # back any dropped string that still keeps it silent
    kept = list(range(len(pieces)))
    while kept and hits(build([pieces[i] for i in kept])):
        kept.pop()
    for i in range(len(pieces)):
        if i not in kept and not hits(build([pieces[j] for j in sorted(kept + [i])])):
            kept = sorted(kept + [i])
    near = build([pieces[i] for i in kept])
    clean = stub + SEP + CLEAN_TEXT * 4
    if hits(near) or hits(clean):
        raise TestFileError("could not build a near-miss or clean file that matches nothing")
    return {"main_rule": main["rule_name"], "rule_names": names, "files": [
        {"kind": "match", "data": match, "expect_alert": True,
         "note": f"header + all {len(pieces)} strings of {main['rule_name']}"},
        {"kind": "near_miss", "data": near, "expect_alert": False,
         "note": f"header + {len(kept)} of {len(pieces)} strings (too few)"},
        {"kind": "clean", "data": clean, "expect_alert": False, "note": "header + plain text"}]}

# ── drop, observe, score ─────────────────────────────────────────────────────
def drop_and_observe(cfg: SiemConfig, rule_file: str, rule_names: list[str], item: dict,
                     label: str, wait: float = ALERT_WAIT, settle: float = SETTLE,
                     sleep: Callable = time.sleep) -> dict:
    """Drop one file into /var/yara-test/, wait for the Wazuh alerts, scan it
    directly with yara, delete it. item: {"kind", "data", "expect_alert"}."""
    kali.check_target(cfg.host, cfg.subnet)      # before anything touches a test file
    name = f"sy_{label}_{item['kind']}_{uuid.uuid4().hex[:8]}.bin"
    path, tmp = f"{TEST_DIR}/{name}", f"{cfg.stage}/tmp/{name}"
    run(cfg, f"mkdir -p -m 700 {cfg.stage}/tmp")
    out = {"kind": item["kind"], "file": name, "expect_alert": item.get("expect_alert"),
           "note": item.get("note", ""), "family": item.get("family")}
    try:
        if "place" in item:            # a real sample, extracted straight into the folder
            digest, size, dropped = item["place"](path)
        else:
            put_file(cfg, tmp, item["data"])
            proc = run(cfg, f"mv -f {tmp} {path} && date +%s.%N")
            if proc.returncode != 0:
                raise kali.LabError(f"could not drop the test file into {TEST_DIR}")
            digest, size = sha256(item["data"]), len(item["data"])
            dropped = float(proc.stdout.decode().strip().splitlines()[-1])
        out.update(sha256=digest, bytes=size)
        direct = run(cfg, f"yara -w {cfg.stage}/rules/{rule_file} {path}")
        direct_rules = sorted({ln.split()[0] for ln in direct.stdout.decode().splitlines()
                               if ln.strip()})
        seen, found, fim_at = time.time(), {"yara": [], "fim": False}, None
        while True:
            sleep(POLL)
            found = alerts_for_path(cfg, path)
            mine = [a for a in found["yara"] if a["yara_rule"] in rule_names]
            if found["fim"] and fim_at is None:
                fim_at = time.time()
            if mine and (not direct_rules or {a["yara_rule"] for a in mine} >= set(direct_rules)):
                break
            if fim_at is not None and time.time() - fim_at >= settle:
                break
            if time.time() - seen >= wait:
                break
    finally:
        run(cfg, f"rm -f {path} {tmp}")
    mine = [a for a in found["yara"] if a["yara_rule"] in rule_names]
    first = min((_epoch(a["timestamp"]) for a in mine if _epoch(a["timestamp"])), default=None)
    alerted = bool(mine)
    out.update(alerted=alerted, alert_rules=sorted({a["yara_rule"] for a in mine}),
               alert_ids=[a["alert_id"] for a in mine],
               other_alerts=sorted({a["yara_rule"] for a in found["yara"]} - set(rule_names)),
               latency_s=round(first - dropped, 1) if first else None,
               level=max((a["level"] or 0 for a in mine), default=None),
               sha256_in_alert=all(a["sha256"] == out["sha256"] for a in mine) if mine else None,
               fim_seen=found["fim"], direct_rules=direct_rules,
               direct_match=bool(set(direct_rules) & set(rule_names)),
               agree=alerted == bool(set(direct_rules) & set(rule_names)))
    return out

def _span(values: list[float]) -> str:
    lo, hi = f"{min(values):.0f}", f"{max(values):.0f}"
    return lo if lo == hi else f"{lo}-{hi}"

def score(files: list[dict]) -> tuple[str, str]:
    """pass: every expected alert fired (match file; real samples that the
    direct scan matched) and nothing else alerted. fail: an alert on a
    near-miss / clean / other-family file, or no alert although the direct
    scan matched. warn: anything inconclusive (e.g. FIM never saw the file)."""
    fails, warns = [], []
    for f in files:
        what = f["kind"].replace("_", "-")
        if f["expect_alert"] is False and f["alerted"]:
            fails.append(f"alert on the {what} file")
        elif f["direct_match"] and not f["alerted"]:
            fails.append(f"no alert for the {what} file although the direct scan matched")
        elif f["expect_alert"] and not f["alerted"]:
            warns.append(f"the {what} file did not match on the VM either")
        elif not f["alerted"] and not f["fim_seen"]:
            warns.append(f"Wazuh FIM never reported the {what} file (inconclusive)")
    if fails:
        return "fail", "; ".join(fails)
    if warns:
        return "warn", "; ".join(warns)
    n = sum(1 for f in files if f["alerted"])
    lat = [f["latency_s"] for f in files if f["latency_s"] is not None]
    return "pass", (f"{n} expected alert(s) in Wazuh (level 12, group yara)"
                    + (f", {_span(lat)} s after the drop" if lat else "")
                    + f"; no alert on the {len(files) - n} other file(s); Wazuh and the "
                      "direct yara scan agree")

def test_rule(cfg: SiemConfig, rule_text: str, rule_file: str, label: str,
              extra: Optional[list[dict]] = None, log: Callable = lambda *_: None,
              **kw) -> dict:
    """The full Environment 2 test of one deployed rule: harmless match /
    near-miss / clean files (+ optional real samples), one at a time."""
    live = run(cfg, f"sha256sum {cfg.stage}/rules/{rule_file} 2>/dev/null")
    if live.stdout.decode().split()[:1] != [sha256(rule_text)]:
        raise kali.LabError("the rule is not deployed in this version; deploy it first")
    built = make_test_files(rule_text)
    files = []
    for item in built["files"] + list(extra or []):
        log(f"[siem] {label}: dropping the {item['kind']} file ...")
        r = drop_and_observe(cfg, rule_file, built["rule_names"], item, label, **kw)
        log(f"[siem]   alerted={r['alerted']} latency={r['latency_s']} direct={r['direct_rules']}")
        files.append(r)
    status, reason = score(files)
    lat = [f["latency_s"] for f in files if f["latency_s"] is not None]
    return {"environment": UBUNTU_SIEM, "status": status, "reason": reason,
            "rule_file": rule_file, "rule_sha256": sha256(rule_text),
            "main_rule": built["main_rule"], "rule_names": built["rule_names"],
            "files": files, "agreement": all(f["agree"] for f in files),
            "alerts": sum(len(f["alert_ids"]) for f in files),
            "latency_s": {"min": min(lat), "max": max(lat)} if lat else None}

# ── real samples (optional; Kali -> Ubuntu directly) ───────────────────────────
SAMPLE_ZIP_PASSWORD = os.getenv("SAMPLE_ZIP_PASSWORD", "infected")   # the MalwareBazaar convention
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_EXTRACT = r'''
import hashlib, os, sys, time, zipfile
zpath, dest, want, pwd = sys.argv[1], sys.argv[2], sys.argv[3], sys.stdin.readline().strip()
with zipfile.ZipFile(zpath) as z:
    names = [i for i in z.infolist() if not i.is_dir()]
    if len(names) != 1:
        sys.exit("expected one file in the zip")
    data = z.read(names[0], pwd=pwd.encode())
if hashlib.sha256(data).hexdigest() != want:
    sys.exit("the extracted file does not have the expected hash")
fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
with os.fdopen(fd, "wb") as f:
    f.write(data)
print(len(data), "%.6f" % time.time())
'''

def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())

def same_family(a: str, b: str) -> bool:
    """'LockBit 2.0' and 'LockBit' are the same family; matching is by prefix."""
    a, b = _norm(a), _norm(b)
    return bool(a and b) and (a.startswith(b) or b.startswith(a))

def kali_samples(kcfg: kali.LabConfig, family: Optional[str], n: int) -> list[dict]:
    """n samples of the rule's target family and up to n of other families
    (one per family), from the labelled dataset manifest on Kali."""
    kali.check_target(kcfg.host, kcfg.subnet)
    proc = kali.run(kcfg, f"cat {shlex.quote(kcfg.dataset_dir)}/zips/manifest.csv")
    if proc.returncode != 0:
        raise kali.LabError("the dataset manifest on Kali could not be read")
    import csv, io
    rows = [r for r in csv.DictReader(io.StringIO(proc.stdout.decode("utf-8", "replace")))
            if _SHA_RE.match((r.get("sha256") or "").lower())]
    rows.sort(key=lambda r: r["sha256"])
    target = [r for r in rows if family and same_family(r.get("family", ""), family)][:n]
    others, seen = [], set()
    for r in rows:
        fam = r.get("family", "")
        if len(others) >= n or not fam or (family and same_family(fam, family)) or fam in seen:
            continue
        seen.add(fam)
        others.append(r)
    return ([{"kind": "real_target", "family": r["family"], "sha256": r["sha256"].lower(),
              "expect_alert": None, "note": "real sample of the target family"}
             for r in target]
            + [{"kind": "real_other", "family": r["family"], "sha256": r["sha256"].lower(),
                "expect_alert": False, "note": "real sample of another family"}
               for r in others])

def kali_placer(cfg: SiemConfig, kcfg: kali.LabConfig, sample_sha: str,
                kali_key: str = "") -> Callable:
    """place(path) for drop_and_observe: Kali copies the password zip straight
    to the Ubuntu VM (lab-only key on Kali), the VM extracts the one file into
    the monitored folder, the zip is deleted. Never executed."""
    if not _SHA_RE.match(sample_sha):
        raise ValueError("not a sample hash")
    key = kali_key or os.getenv("SIEM_KALI_KEY", "~/.ssh/smartyara_siem")

    def place(path: str):
        kali.check_target(kcfg.host, kcfg.subnet)
        kali.check_target(cfg.host, cfg.subnet)
        zpath = f"{cfg.stage}/tmp/{uuid.uuid4().hex}.zip"
        src = f"{kcfg.dataset_dir}/zips/{sample_sha}.zip"
        try:
            proc = kali.run(kcfg, "scp -q -o BatchMode=yes -o StrictHostKeyChecking=yes "
                                  f"-i {key} {shlex.quote(src)} "
                                  f"{shlex.quote(f'{cfg.user}@{cfg.host}:{zpath}')}", timeout=180)
            if proc.returncode != 0:
                raise kali.LabError("Kali could not copy the sample zip to the Ubuntu SIEM VM "
                                    "(see siem/SETUP.md, real samples)")
            proc = run(cfg, f"python3 -c {shlex.quote(_EXTRACT)} {zpath} {shlex.quote(path)} "
                            f"{sample_sha}", stdin=SAMPLE_ZIP_PASSWORD.encode() + b"\n")
            if proc.returncode != 0:
                raise kali.LabError("the sample could not be extracted on the Ubuntu SIEM VM")
            size, at = proc.stdout.decode().split()[-2:]
            return sample_sha, int(size), float(at)
        finally:
            run(cfg, f"rm -f {zpath}")
    return place
