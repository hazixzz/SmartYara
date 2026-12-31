"""The Windows endpoint kit (siem/windows/) and its Wazuh rules.
Run from backend/: python test_windows_endpoint.py. No VM, no network, nothing
is installed and Microsoft Defender is not touched: setup.ps1 is only
dot-sourced to call its pure functions. The scan script really runs, on
harmless files in a temporary folder, with yara-python standing in for
yara64.exe (set YARA64_EXE to a real yara64.exe to use that instead).
The PowerShell tests are skipped on other systems than Windows."""
import hashlib, json, os, re, subprocess, sys, tempfile
import xml.etree.ElementTree as ET
from cryptography.fernet import Fernet

BACKEND = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(BACKEND)
WIN = os.path.join(ROOT, "siem", "windows")
KIT = os.path.join(WIN, "kit")
TMP = os.path.realpath(tempfile.mkdtemp())
os.environ.update({
    "DB_PATH": os.path.join(TMP, "test.db"), "UPLOAD_DIR": os.path.join(TMP, "uploads"),
    "GCP_NLP_API_KEY": "", "GEMINI_API_KEY": "", "ADMIN_PASSWORD": "",
    "SECRET_KEY": "test-secret-key-for-windows-tests-0123456789abcdef",
    "UPLOAD_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "RAG_ENABLED": "false", "TI_ENABLED": "false", "OLLAMA_ENABLED": "false",
    "LAB_ENABLED": "false", "BENIGN_DIR": "",
})
for p in (BACKEND, os.path.join(ROOT, "siem"), WIN, os.path.join(ROOT, "siem", "wazuh")):
    sys.path.insert(0, p)
import export_rule, make_demo_files   # noqa: E402
import apply   # noqa: E402  (siem/wazuh/apply.py)
import main   # noqa: E402

RULE = r'''rule Test_Endpoint_Demo {
    strings:
        $a = "endpoint_demo_zx81.txt" ascii wide
        $b = "Global\\ZxEndpoint_9917" ascii wide
    condition:
        uint16(0) == 0x5A4D and all of them
}'''

def text(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n")

SETUP, SCAN = text("siem/windows/kit/setup.ps1"), text("siem/windows/kit/smartyara-scan.ps1")
RULES = {r.get("id"): r for r in ET.fromstring(
    "<x>" + text("siem/wazuh/local_rules.xml") + "</x>").iter("rule")}
DECODER = ET.fromstring("<x>" + text("siem/wazuh/local_decoder.xml") + "</x>")
CONF = ET.fromstring("<x>" + apply.new_ossec_conf(apply._AR_LOG_CONF) + "</x>")

def windows_only(fn):
    def run():
        if os.name != "nt":
            print(f"  (skipped, needs Windows PowerShell: {fn.__name__})")
            return
        fn()
    run.__name__ = fn.__name__
    return run

# ── Wazuh rules, decoder and active response ─────────────────────────────────
def field_matches(rule_id, path) -> bool:
    """Wazuh's regex for these simple patterns: "\\\\" is one backslash, every
    other character is itself, upper/lower case is ignored."""
    pattern = RULES[rule_id].find("field").text
    assert re.fullmatch(r"(?:[A-Za-z0-9:/-]|\\\\)+", pattern), pattern
    return pattern.replace("\\\\", "\\").lower() in path.lower()

def test_windows_rules():
    for rid, parent in (("100303", "550"), ("100304", "554")):
        assert RULES[rid].get("level") == "7" and RULES[rid].find("if_sid").text == parent
        assert field_matches(rid, r"c:\yara-test\demo.bin")        # as the agent reports it
        assert field_matches(rid, r"C:\yara-test\sub\demo.bin")
        for other in (r"c:\yara-test2\x.bin", r"c:\users\a\x.bin", "/var/yara-test/x.bin"):
            assert not field_matches(rid, other), other

def test_ubuntu_rules_unchanged():
    for rid, parent in (("100300", "550"), ("100301", "554")):
        assert RULES[rid].get("level") == "7" and RULES[rid].find("if_sid").text == parent
        assert RULES[rid].find("field").text == "/var/yara-test/"
        assert not field_matches(rid, r"c:\yara-test\demo.bin")
    assert RULES["108001"].get("level") == "12"
    assert set(RULES) == {"100300", "100301", "100303", "100304", "108000", "108001", "108002"}

def test_active_response_per_system():
    commands = {c.find("name").text: c.find("executable").text for c in CONF.iter("command")
                if c.find("name") is not None}
    assert commands == {"yara_linux": "yara.sh", "yara_windows": "yara.bat"}
    ar = {a.find("command").text: a for a in CONF.iter("active-response")}
    assert ar["yara_linux"].find("rules_id").text == "100300,100301"
    assert ar["yara_windows"].find("rules_id").text == "100303,100304"
    assert all(a.find("location").text == "local" for a in ar.values())

def test_helper_is_pinned_to_the_new_config():
    assert apply.helper_pins() == apply.pinned_hashes()

# ── the scan script, really run ──────────────────────────────────────────────
WATCH, RDIR = os.path.join(TMP, "yara-test"), os.path.join(TMP, "rules")
LOG = os.path.join(TMP, "active-responses.log")
os.makedirs(WATCH), os.makedirs(RDIR)

def yara_exe() -> str:
    real = os.getenv("YARA64_EXE")
    if real:
        return real
    script, bat = os.path.join(TMP, "fake_yara.py"), os.path.join(TMP, "fake_yara.bat")
    with open(script, "w") as f:
        f.write("import sys, yara\n*_, rule, target = sys.argv\ntry:\n"
                "    for m in yara.compile(filepath=rule).match(target): print(m.rule, target)\n"
                "except yara.Error as e:\n    sys.exit(str(e))\n")
    with open(bat, "w") as f:
        f.write(f'@"{sys.executable}" "{script}" %*\n')
    return bat

def write_rules(**files):
    for old in os.listdir(RDIR):
        os.remove(os.path.join(RDIR, old))
    for name, body in files.items():
        with open(os.path.join(RDIR, name + ".yar"), "w", encoding="utf-8") as f:
            f.write(body)

def scan(path, command="add", raw=None) -> list[str]:
    """Run the script as the agent does: one JSON line, stdin stays open."""
    if os.path.exists(LOG):
        os.remove(LOG)
    msg = raw or json.dumps({"version": 1, "command": command, "parameters": {
        "alert": {"rule": {"id": "100304"}, "syscheck": {"path": path}}, "program": "yara.bat"}})
    p = subprocess.Popen(["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
                          "-ExecutionPolicy", "Bypass", "-File",
                          os.path.join(KIT, "smartyara-scan.ps1"), "-WatchDir", WATCH,
                          "-YaraExe", yara_exe(), "-RulesDir", RDIR, "-LogFile", LOG],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        p.stdin.write(msg.encode() + b"\n")
        p.stdin.flush()
        assert p.wait(timeout=60) == 0            # must not wait for the end of stdin
        assert p.stdout.read() == b""             # the agent would read it as an answer
        assert p.stderr.read() == b""
    finally:
        p.kill()
        for s in (p.stdin, p.stdout, p.stderr):
            s.close()
    if not os.path.exists(LOG):
        return []
    with open(LOG, encoding="utf-8") as f:
        return f.read().splitlines()

def demo_files() -> dict:
    return {f["kind"]: f for f in make_demo_files.make(RULE, kit=os.path.join(TMP, "kit"))}

def drop(name, data) -> str:
    path = os.path.join(WATCH, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return path

def read(path) -> bytes:
    with open(path, "rb") as f:
        return f.read()

def decode(line) -> dict:
    """The line through our real decoder (its regex is valid in Python too)."""
    child = [d for d in DECODER.iter("decoder") if d.find("regex") is not None][0]
    assert line.startswith([d for d in DECODER.iter("decoder")][0].find("prematch").text)
    m = re.search(child.find("regex").text, line)
    return dict(zip(child.find("order").text.split(", "), m.groups())) if m else {}

@windows_only
def test_match_is_logged_for_our_decoder():
    write_rules(demo=RULE)
    data = read(demo_files()["match"]["path"])
    path = drop("demo_match.bin", data)
    lines = scan(path.lower())                    # the agent reports lower case
    assert len(lines) == 1, lines
    assert decode(lines[0]) == {"log_type": "INFO", "yara_rule": "Test_Endpoint_Demo",
                                "yara_scanned_file": path.lower(),
                                "yara_sha256": hashlib.sha256(data).hexdigest()}
    assert RULES["108001"].find("match").text in lines[0]
    assert read(path) == data                     # only read

@windows_only
def test_normal_file_logs_nothing():
    write_rules(demo=RULE)
    assert scan(drop("demo_normal.bin", read(demo_files()["clean"]["path"]))) == []

@windows_only
def test_only_regular_files_inside_the_folder():
    write_rules(demo=RULE)
    data = read(demo_files()["match"]["path"])
    outside_dir = os.path.join(TMP, "outside")
    os.makedirs(outside_dir, exist_ok=True)
    outside = os.path.join(outside_dir, "x.bin")
    with open(outside, "wb") as f:
        f.write(data)
    path = drop("ok.bin", data)
    assert scan(outside) == []
    assert scan(os.path.join(WATCH, "..", "outside", "x.bin")) == []
    assert scan(WATCH + "2\\x.bin") == []
    assert scan(path + ":stream") == []
    assert scan(os.path.join(WATCH, "gone.bin")) == []
    assert scan(path, command="delete") == []
    link = os.path.join(WATCH, "link")
    subprocess.run(["cmd", "/c", "mklink", "/J", link, outside_dir], check=True, capture_output=True)
    try:
        assert scan(os.path.join(link, "x.bin")) == ["wazuh-yara: ERROR - Skipped a link"]
    finally:
        os.rmdir(link)
    assert "spaces" in scan(drop("a b.bin", data))[0]
    assert "not valid JSON" in scan(None, raw="{broken")[0]

@windows_only
def test_bad_rules_do_not_hide_good_ones():
    write_rules(a_include='include "C:/secret.txt"\n' + RULE, b_broken="rule x { condition: nope }",
                c_good=RULE)
    lines = scan(drop("demo_match.bin", read(demo_files()["match"]["path"])))
    assert len(lines) == 3, lines
    error = RULES["108002"].find("match").text
    assert error in lines[0] and "include" in lines[0]
    assert error in lines[1] and "b_broken.yar" in lines[1]
    assert decode(lines[2])["yara_rule"] == "Test_Endpoint_Demo"

def test_scan_script_never_runs_the_file():
    code = "\n".join(ln for ln in SCAN.splitlines() if not ln.lstrip().startswith("#"))
    assert re.findall(r"Process\]::Start\((.*?)\)", code) == ["$psi"]
    assert re.findall(r"FileName = (.*)", code) == ["$YaraExe"]
    assert not re.search(r"Start-Process|Invoke-Expression|\biex\b|Invoke-Item|&\s*[\$(\"']|"
                         r"Remove-Item|Move-Item", code)
    bat = text("siem/windows/kit/yara.bat")
    assert "%~dp0yara\\smartyara-scan.ps1" in bat and "%1" not in bat and "%*" not in bat

# ── setup.ps1 ────────────────────────────────────────────────────────────────
AGENT_CONF = r"""<ossec_config>
  <localfile>
    <location>active-response\active-responses.log</location>
    <log_format>syslog</log_format>
  </localfile>
  <syscheck>
    <disabled>no</disabled>
    <directories recursion_level="0" restrict="WMIC.exe$">%WINDIR%\System32\wbem</directories>
    <directories realtime="yes">%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup</directories>
    <synchronization>
      <enabled>yes</enabled>
    </synchronization>
  </syscheck>
</ossec_config>
"""

def ps(code, **env) -> subprocess.CompletedProcess:
    """Dot-source setup.ps1 (defines functions, does nothing) and run code."""
    script = os.path.join(TMP, "call.ps1")
    with open(script, "w", encoding="ascii") as f:
        f.write(f". '{os.path.join(KIT, 'setup.ps1')}'\n{code}\n")
    return subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                           "Bypass", "-File", script], capture_output=True, text=True,
                          env={**os.environ, **env}, timeout=120)

def agent_conf(source: str) -> str:
    src, dst = os.path.join(TMP, "in.conf"), os.path.join(TMP, "out.conf")
    with open(src, "w", encoding="utf-8", newline="") as f:
        f.write(source)
    r = ps("[IO.File]::WriteAllText($env:DST, (Get-SmartYaraConf ([IO.File]::ReadAllText($env:SRC))), $Utf8)",
           SRC=src, DST=dst)
    assert r.returncode == 0, r.stderr
    with open(dst, encoding="utf-8", newline="") as f:
        return f.read()

@windows_only
def test_only_yara_test_is_watched_in_real_time():
    for source in (AGENT_CONF, AGENT_CONF.replace("\n", "\r\n")):
        new = agent_conf(source)
        dirs = list(ET.fromstring(new).iter("directories"))
        assert [d.text for d in dirs if d.get("realtime") or d.get("whodata")] == [r"C:\yara-test"]
        assert len(dirs) == 3                                 # the defaults stay, on schedule
        assert dirs[0].get("restrict") == "WMIC.exe$"
        assert new.count("active-responses.log") == 1
        assert agent_conf(new) == new                         # running it again changes nothing
        assert ("\r\n" in new) == ("\r\n" in source) and not re.search(r"(?<!\r)\n", new) == ("\r\n" in source)

@windows_only
def test_missing_log_collection_is_added():
    new = agent_conf(AGENT_CONF.replace("active-responses.log", "other.log"))
    assert new.count(r"<location>active-response\active-responses.log</location>") == 1
    ET.fromstring(new)

@windows_only
def test_downloads_are_checked():
    r = ps("Assert-Hash $env:F 'SHA256' $YaraSha256", F=os.path.join(KIT, "yara.bat"))
    assert r.returncode != 0 and "Not used" in r.stderr
    r = ps("Assert-Signature $env:F 'Wazuh, Inc'", F=sys.executable)      # signed by someone else
    assert r.returncode != 0 and "no valid signature" in r.stderr
    for newer in ("4.14.12", "5.0.0"):
        assert ps(f"Assert-AgentVersion '{newer}'").returncode != 0
    for ok in ("4.14.11", "4.14.4"):
        assert ps(f"Assert-AgentVersion '{ok}'").returncode == 0

def test_setup_checks_before_it_installs():
    for install, checks in ((r"Install-Agent", ("Assert-Hash $msi", "Assert-Signature $msi")),
                            (r"Install-YaraFiles", ("Assert-Hash $zip",)),
                            (r"Install-VcRuntime", ("Assert-Signature $exe",))):
        body = re.search(rf"function {install}\(.*?\n}}\n", SETUP, re.S).group(0)
        use = min(body.index(w) for w in ("Start-Process", "Expand-Archive") if w in body)
        assert all(body.index("Invoke-WebRequest") < body.index(c) < use for c in checks), install
    urls = re.findall(r"https://[^/'\"\s]+", SETUP)
    assert set(urls) == {"https://packages.wazuh.com", "https://github.com", "https://aka.ms"}

def test_defender_stays_on():
    assert "Set-MpPreference" not in SETUP and "Disable" not in SETUP
    assert re.findall(r"Add-MpPreference (.*)", SETUP) == ["-ExclusionPath $WatchDir"]
    assert r"$WatchDir  = 'C:\yara-test'" in SETUP

def test_kit_has_no_secrets_and_plain_ascii():
    for name in ("setup.ps1", "smartyara-scan.ps1", "yara.bat"):
        read(os.path.join(KIT, name)).decode("ascii")      # PowerShell 5.1 misreads other text
    everything = SETUP + SCAN + text("siem/windows/GUIDE.md")
    assert not re.search(r"WAZUH_REGISTRATION_(PASSWORD|KEY)|client\.keys\s*=|BEGIN [A-Z ]*PRIVATE KEY",
                         everything)
    ignored = text(".gitignore")
    assert "siem/windows/kit/rules/" in ignored and "siem/windows/kit/demo-files/" in ignored

# ── export and demo files ────────────────────────────────────────────────────
def add_rule(status, body=RULE) -> int:
    conn = main.get_db()
    uid = conn.execute("INSERT INTO users (username, password, role) VALUES (?, 'x', 'analyst')",
                       (f"u{os.urandom(4).hex()}",)).lastrowid
    aid = conn.execute("INSERT INTO artifacts (user_id, filename, filepath, filehash) "
                       "VALUES (?, 'a.txt', '-', '-')", (uid,)).lastrowid
    rid = conn.execute("INSERT INTO yara_rules (artifact_id, rule_text, status, current_version) "
                       "VALUES (?, ?, ?, 1)", (aid, body, status)).lastrowid
    conn.commit()
    conn.close()
    return rid

def refused(fn) -> bool:
    try:
        fn()
    except (SystemExit, ValueError):
        return True
    return False

def test_export_one_approved_rule():
    kit = os.path.join(TMP, "kit_export")
    first, second = add_rule("approved"), add_rule("approved")
    export_rule.export(main, first, kit=kit)
    r = export_rule.export(main, second, kit=kit)
    assert os.listdir(os.path.join(kit, "rules")) == [f"smartyara_rule_{second}.yar"]
    assert read(r["path"]) == RULE.encode() and r["sha256"] == hashlib.sha256(RULE.encode()).hexdigest()
    conn = main.get_db()
    row = conn.execute("SELECT target_id, details FROM audit_logs WHERE action='rule_export' "
                       "ORDER BY id DESC LIMIT 1").fetchone()
    conn.close()
    assert row["target_id"] == str(second) and r["sha256"] in row["details"]
    for bad in (add_rule("draft"), add_rule("approved", 'include "x"\n' + RULE), 999999):
        assert refused(lambda: export_rule.export(main, bad, kit=kit)), bad
    assert os.listdir(os.path.join(kit, "rules")) == [f"smartyara_rule_{second}.yar"]

def test_demo_files():
    files = demo_files()
    assert files["match"]["matches"] == ["Test_Endpoint_Demo"] and files["clean"]["matches"] == []
    assert sorted(os.listdir(os.path.join(TMP, "kit", "demo-files"))) == ["demo_match.bin", "demo_normal.bin"]
    for f in files.values():       # a header only: no sections, no entry point
        data = read(f["path"])
        assert data[0x86:0x88] == b"\0\0" and data[0xA8:0xAC] == b"\0" * 4

if __name__ == "__main__":
    tests = [(n, f) for n, f in list(globals().items()) if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:
            failed += 1
            import traceback
            traceback.print_exc()
            print(f"FAIL {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
