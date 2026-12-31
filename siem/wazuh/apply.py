"""Apply the SmartYARA Wazuh + YARA configuration to Environment 2: Ubuntu
SIEM (Wazuh), over SSH. Run from the repository root:

  python siem/wazuh/apply.py --dry-run     # show the changes, change nothing
  python siem/wazuh/apply.py               # install, restart, verify
  python siem/wazuh/apply.py --verify      # only verify
  python siem/wazuh/apply.py --undo        # restore the original files
  python siem/wazuh/apply.py --pin-helper  # write this release's hashes into the helper

The root helper only installs what this release produces: yara.sh must match
its pinned SHA-256, and the staged decoder / rules / ossec.conf must be the
VM's original file plus exactly the pinned SmartYARA blocks (see
pinned_hashes() and the helper's install-config). --pin-helper recomputes
the hashes, writes them into siem/wazuh/smartyara-siem and prints the
helper's own SHA-256 to compare after copying it to the VM.

Follows Wazuh's proof of concept "Detecting malware using YARA integration"
(Linux and Windows endpoints): https://documentation.wazuh.com/current/proof-of-concept-guide/
detect-malware-yara-integration.html. What it installs (see siem/SETUP.md):
  - /var/ossec/active-response/bin/yara.sh             (siem/wazuh/yara.sh)
  - local_decoder.xml / local_rules.xml blocks          (siem/wazuh/*.xml)
  - ossec.conf: FIM realtime on /var/yara-test, the yara_linux <command> and
    its <active-response> on rules 100300/100301; the yara_windows <command>
    (yara.bat, which exists only on the Windows endpoint, siem/windows/) and
    its <active-response> on rules 100303/100304
All root work goes through the helper /usr/local/sbin/smartyara-siem (sudoers:
fixed subcommands only). Blocks sit between SMARTYARA BEGIN/END markers, so
running it again replaces them instead of adding copies.
"""
import argparse, difflib, hashlib, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "backend"))
from dotenv import load_dotenv   # noqa: E402
load_dotenv(os.path.join(ROOT, "backend", ".env"))
from validation import kali, ubuntu_siem as us   # noqa: E402

BEGIN, END = "<!-- SMARTYARA BEGIN", "<!-- SMARTYARA END -->"
SYSCHECK_BLOCK = """    <!-- SMARTYARA BEGIN: folder watched for YARA tests (Environment 2) -->
    <directories realtime="yes" check_all="yes">/var/yara-test</directories>
    <!-- SMARTYARA END -->
"""
AR_BLOCK = """  <!-- SMARTYARA BEGIN: YARA active response (Wazuh YARA integration PoC) -->
  <command>
    <name>yara_linux</name>
    <executable>yara.sh</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>

  <active-response>
    <disabled>no</disabled>
    <command>yara_linux</command>
    <location>local</location>
    <rules_id>100300,100301</rules_id>
  </active-response>

  <command>
    <name>yara_windows</name>
    <executable>yara.bat</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>

  <active-response>
    <disabled>no</disabled>
    <command>yara_windows</command>
    <location>local</location>
    <rules_id>100303,100304</rules_id>
  </active-response>
{localfile}  <!-- SMARTYARA END -->
"""
AR_LOG_LOCALFILE = """
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/active-responses.log</location>
  </localfile>
"""

def strip_blocks(text: str) -> str:
    """Remove every SMARTYARA BEGIN..END block (with its lines)."""
    return re.sub(r"[ \t]*<!-- SMARTYARA BEGIN.*?<!-- SMARTYARA END -->[ \t]*\n?", "", text,
                  flags=re.S)

def new_ossec_conf(conf: str) -> str:
    conf = strip_blocks(conf)
    m = re.search(r"<syscheck>.*?(\n[ \t]*</syscheck>)", conf, re.S)
    if not m:
        raise SystemExit("ossec.conf has no <syscheck> section; refusing to guess")
    at = m.start(1) + 1
    conf = conf[:at] + SYSCHECK_BLOCK + conf[at:]
    has_ar_log = re.search(r"<location>\s*/var/ossec/logs/active-responses\.log\s*</location>",
                           conf) is not None
    block = AR_BLOCK.format(localfile="" if has_ar_log else AR_LOG_LOCALFILE)
    end = conf.find("</ossec_config>")
    if end < 0:
        raise SystemExit("ossec.conf has no </ossec_config>")
    return conf[:end] + block + conf[end:]

def merged(current: str, snippet: str) -> str:
    base = strip_blocks(current).rstrip("\n")
    return base + "\n\n" + snippet.strip("\n") + "\n"

HELPER = os.path.join(HERE, "smartyara-siem")
INSTALLED_HELPER = "/usr/local/sbin/smartyara-siem"
# minimal ossec.conf files: only to compute the exact blocks new_ossec_conf() inserts
_MINIMAL_CONF = "<ossec_config>\n  <syscheck>\n  </syscheck>\n</ossec_config>\n"
_AR_LOG_CONF = ("<ossec_config>\n  <syscheck>\n  </syscheck>\n  <localfile>\n"
                "    <location>/var/ossec/logs/active-responses.log</location>\n  </localfile>\n"
                "</ossec_config>\n")
# the same pattern as strip_blocks() and the helper's verifier
_BLOCK_RE = re.compile(r"[ \t]*<!-- SMARTYARA BEGIN.*?<!-- SMARTYARA END -->[ \t]*\n?", re.S)

def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def pinned_hashes() -> dict:
    """What the helper accepts in this release, computed with the same
    functions that build the staged files: the SHA-256 of yara.sh, and of
    each SmartYARA block exactly as it appears in the staged decoder, rules
    and ossec.conf (ossec.conf: the FIM block; then the active-response
    block without or with its <localfile>)."""
    dec = _BLOCK_RE.findall(merged("", read_local("local_decoder.xml")))
    rul = _BLOCK_RE.findall(merged("", read_local("local_rules.xml")))
    plain = _BLOCK_RE.findall(new_ossec_conf(_AR_LOG_CONF))       # AR block, no <localfile>
    with_log = _BLOCK_RE.findall(new_ossec_conf(_MINIMAL_CONF))   # AR block + <localfile>
    assert len(dec) == len(rul) == 1 and len(plain) == len(with_log) == 2
    assert plain[0] == with_log[0]
    return {"PIN_YARA_SH": _sha(read_local("yara.sh")), "PIN_DECODER": _sha(dec[0]),
            "PIN_RULES": _sha(rul[0]),
            "PIN_OSSEC": f"{_sha(plain[0])};{_sha(plain[1])},{_sha(with_log[1])}"}

def helper_sha256(path: str = HELPER) -> str:
    """The helper's SHA-256 as installed: LF line endings (.gitattributes)."""
    with open(path, "rb") as f:
        return hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()

def helper_pins(path: str = HELPER) -> dict:
    with open(path, encoding="utf-8") as f:
        return dict(re.findall(r'^(PIN_[A-Z_]+)="([^"]*)"$', f.read(), re.M))

def pin_helper(path: str = HELPER) -> str:
    """Write pinned_hashes() into the helper between its PINNED HASHES
    markers; returns the helper's new SHA-256."""
    with open(path, "rb") as f:
        text = f.read().decode("utf-8").replace("\r\n", "\n")
    lines = "\n".join(f'{k}="{v}"' for k, v in pinned_hashes().items())
    new, n = re.subn(r"(# BEGIN PINNED HASHES[^\n]*\n).*?(\n# END PINNED HASHES)",
                     lambda m: m.group(1) + lines + m.group(2), text, flags=re.S)
    if n != 1:
        raise SystemExit("the helper has no PINNED HASHES section")
    with open(path, "wb") as f:
        f.write(new.encode("utf-8"))
    return helper_sha256(path)

def check_helper(cfg=None) -> bool:
    """The repository helper's pins match this release; with cfg, the
    installed helper is this exact file. Prints what to do if not."""
    ok = helper_pins() == pinned_hashes()
    print(f"helper {HELPER}: sha256 {helper_sha256()}"
          + ("" if ok else "  (its pinned hashes are OUT OF DATE: run --pin-helper)"))
    if cfg is not None:
        out = us.run(cfg, f"sha256sum {INSTALLED_HELPER}").stdout.decode().split()
        installed = out[0] if out else "missing"
        same = installed == helper_sha256()
        print(f"installed helper on the VM: sha256 {installed}"
              + ("  (same)" if same else "  (DIFFERENT: install the new helper, siem/SETUP.md)"))
        ok = ok and same
    return ok

def read_local(name: str) -> str:
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n")

def show_config(cfg) -> dict:
    out = us.helper(cfg, "show-config")
    files, cur = {}, None
    for line in out.splitlines(keepends=True):
        if line.startswith("=====SMARTYARA-FILE "):
            cur = line.split(" ", 1)[1].strip()
            files[cur] = ""
        elif line.startswith("=====SMARTYARA-END"):
            cur = None
        elif cur:
            files[cur] += line
    return files

def diff(name, old, new) -> str:
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                        f"{name} (now)", f"{name} (SmartYARA)"))

def verify(cfg) -> bool:
    check_helper(cfg)
    print(us.helper(cfg, "status"))
    print(us.helper(cfg, "test-config").strip() or "wazuh-analysisd -t: ok")
    logs = us.helper(cfg, "logs")
    realtime = "/var/yara-test" in logs or "Real-time" in logs
    print("FIM / active response log lines:\n" + logs[-2500:])
    print("realtime FIM on /var/yara-test reported in ossec.log:", realtime)
    return True

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--undo", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--pin-helper", action="store_true",
                    help="write this release's hashes into siem/wazuh/smartyara-siem")
    args = ap.parse_args(argv)
    if args.pin_helper:
        sha = pin_helper()
        print(f"pinned hashes written to {HELPER}:")
        for k, v in pinned_hashes().items():
            print(f"  {k}={v}")
        print(f"\nhelper SHA-256 (compare on the VM before installing):\n  {sha}")
        return
    cfg = us.SiemConfig.from_env()
    kali.check_target(cfg.host, cfg.subnet)
    if args.verify:
        verify(cfg)
        return
    if args.undo:
        if args.dry_run:
            print("would run: smartyara-siem undo-config, then restart wazuh-manager")
            return
        print(us.helper(cfg, "undo-config"))
        print("restart:", us.helper(cfg, "restart", timeout=300).strip())
        return
    if not check_helper(cfg) and not args.dry_run:
        raise SystemExit("the installed helper is not this release's (or its pins are stale), "
                         "so it would refuse the staged files: install it first (siem/SETUP.md)")
    current = show_config(cfg)
    conf_path = "/var/ossec/etc/ossec.conf"
    dec_path = "/var/ossec/etc/decoders/local_decoder.xml"
    rul_path = "/var/ossec/etc/rules/local_rules.xml"
    new = {conf_path: new_ossec_conf(current[conf_path]),
           dec_path: merged(current[dec_path], read_local("local_decoder.xml")),
           rul_path: merged(current[rul_path], read_local("local_rules.xml"))}
    for path in new:
        d = diff(path, current[path], new[path])
        print(d or f"{path}: no change")
    print("+ /var/ossec/active-response/bin/yara.sh (root:wazuh 0750) from siem/wazuh/yara.sh")
    print("+ folders /var/ossec/etc/yara/rules/smartyara (root:wazuh 0750), /var/yara-test")
    if args.dry_run:
        print("\n--dry-run: nothing was changed")
        return
    stage = f"{cfg.stage}/config"
    us.put_file(cfg, f"{stage}/yara.sh", read_local("yara.sh").encode())
    us.put_file(cfg, f"{stage}/local_decoder.xml", new[dec_path].encode())
    us.put_file(cfg, f"{stage}/local_rules.xml", new[rul_path].encode())
    us.put_file(cfg, f"{stage}/ossec.conf", new[conf_path].encode())
    print(us.helper(cfg, "install-config", timeout=300).strip())
    print("restart:", us.helper(cfg, "restart", timeout=300).strip())
    time.sleep(15)
    verify(cfg)

if __name__ == "__main__":
    main()
