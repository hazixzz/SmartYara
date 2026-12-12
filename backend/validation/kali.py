"""The lab VMs, reached over SSH: Environment 1: Kali analysis lab (Phase 3D),
and the same SSH layer for Environment 2: Ubuntu SIEM (validation/ubuntu_siem.py).

All malware samples live ONLY inside the Kali VM. This module never copies a
sample to the laptop: it runs eval/dataset/kali_tool.py on Kali (YARA scans,
`strings`, `file`, hashing; samples are never executed) and reads back JSON.

Safety: every call first checks that KALI_HOST is an IP address inside
LAB_SUBNET (the host-only network) and refuses otherwise. SSH is key-only
(BatchMode, so it can never stop at a password prompt).

Settings (backend/.env):
  LAB_ENABLED=true     (default false: every SSH call is refused)
  KALI_HOST=192.168.150.30    KALI_USER=smartyara
  KALI_SSH_KEY=C:/Users/<you>/.ssh/smartyara_kali    LAB_SUBNET=192.168.150.0/24
  KALI_DATASET_DIR=/opt/smartyara-dataset   (optional)
"""
import hashlib, ipaddress, json, os, shlex, subprocess
from dataclasses import dataclass
from typing import Optional

from validation import lab

TOOL_LOCAL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "eval", "dataset", "kali_tool.py")
CONNECT_TIMEOUT = 10

class LabError(Exception):
    """A lab problem the user can fix (shown as a clear message)."""

class LabSafetyError(LabError):
    """The target is not inside the lab subnet: refuse to touch samples."""

class LabDisabled(LabError):
    """LAB_ENABLED is not true: no connection may be attempted."""

class LabUnreachable(LabError):
    """SSH to a lab VM failed (VM off, network down, key or host key problem)."""

class KaliUnreachable(LabUnreachable):
    """SSH to Kali failed."""

@dataclass
class LabConfig:
    host: str = ""
    user: str = ""
    key: str = ""
    subnet: str = ""
    dataset_dir: str = "/opt/smartyara-dataset"
    label: str = "Kali lab VM"                     # in error messages
    settings: str = "KALI_HOST, KALI_USER, KALI_SSH_KEY and LAB_SUBNET"
    unreachable: type = KaliUnreachable

    @classmethod
    def from_env(cls) -> "LabConfig":
        return cls(host=os.getenv("KALI_HOST", "").strip(),
                   user=os.getenv("KALI_USER", "").strip(),
                   key=os.getenv("KALI_SSH_KEY", "").strip(),
                   subnet=os.getenv("LAB_SUBNET", "").strip(),
                   dataset_dir=os.getenv("KALI_DATASET_DIR", "/opt/smartyara-dataset").strip())

    @property
    def configured(self) -> bool:
        return bool(self.host and self.user and self.key and self.subnet)

    @property
    def tool_path(self) -> str:
        return f"{self.dataset_dir}/bin/kali_tool.py"

def check_target(host: str, subnet: str) -> None:
    """Raise LabSafetyError unless host is an IP address inside subnet."""
    if not subnet:
        raise LabSafetyError("LAB_SUBNET is not set; refusing to touch samples")
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        raise LabSafetyError(f"LAB_SUBNET {subnet!r} is not a valid network")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise LabSafetyError(f"the lab host {host!r} must be an IP address inside LAB_SUBNET "
                             f"(host names are refused)")
    if ip not in net:
        raise LabSafetyError(f"the lab host {host} is outside LAB_SUBNET {subnet}; refusing")
    if net.num_addresses > 65536 or not net.is_private:
        raise LabSafetyError(f"LAB_SUBNET {subnet} must be a small private network")

def _ssh_base(cfg: LabConfig) -> list[str]:
    # every SSH command is built here, so this is the one place to switch it off
    if not lab.enabled():
        raise LabDisabled("The lab is switched off: set LAB_ENABLED=true in backend/.env")
    if not cfg.configured:
        raise LabError(f"The lab is not configured: set {cfg.settings} in backend/.env")
    check_target(cfg.host, cfg.subnet)
    return ["ssh", "-i", cfg.key, "-o", "BatchMode=yes", "-o", f"ConnectTimeout={CONNECT_TIMEOUT}",
            "-o", "ServerAliveInterval=30", f"{cfg.user}@{cfg.host}"]

def run(cfg: LabConfig, command: str, stdin: Optional[bytes] = None,
        timeout: float = 600) -> subprocess.CompletedProcess:
    """Run a shell command on the lab VM. cfg.unreachable (KaliUnreachable for
    Kali) when SSH itself fails."""
    args = _ssh_base(cfg) + [command]
    try:
        # always give the remote command a stdin that ends (b"" = EOF at once),
        # so nothing on the VM can wait for input forever
        proc = subprocess.run(args, input=stdin if stdin is not None else b"",
                              capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise cfg.unreachable("the ssh client is not installed on this computer")
    except subprocess.TimeoutExpired:
        raise cfg.unreachable(f"the command on the {cfg.label} took longer than {int(timeout)} s")
    if proc.returncode == 255:
        err = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise cfg.unreachable(_explain_ssh_error(err[-1] if err else "ssh failed", cfg))
    return proc

def _explain_ssh_error(line: str, cfg: LabConfig) -> str:
    low = line.lower()
    if "timed out" in low or "no route" in low:
        hint = "is the VM running and its host-only adapter connected?"
    elif "refused" in low:
        hint = "is the SSH server running on the VM (sudo systemctl start ssh)?"
    elif "unprotected private key" in low or "bad permissions" in low:
        hint = "the key file's permissions are too open (see eval/dataset/README.md)"
    elif "host key" in low:
        hint = "the VM's host key changed or is unknown; check it and update known_hosts"
    elif "permission denied" in low:
        hint = "the key was not accepted; check KALI_USER and KALI_SSH_KEY"
    else:
        hint = "check the VM and the lab settings"
    return f"{cfg.label} {cfg.host} is unreachable: {line} ({hint})"

def push_tool(cfg: LabConfig) -> None:
    """Copy kali_tool.py to Kali when it changed."""
    with open(TOOL_LOCAL, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    path = shlex.quote(cfg.tool_path)
    check = run(cfg, f"sha256sum {path} 2>/dev/null | cut -d' ' -f1", timeout=60)
    if check.stdout.decode().strip() == digest:
        return
    bindir = shlex.quote(cfg.dataset_dir + "/bin")
    proc = run(cfg, f"mkdir -p {bindir} && cat > {path} && chmod 700 {path}", stdin=data,
               timeout=60)
    if proc.returncode != 0:
        raise LabError("could not copy kali_tool.py to Kali: "
                       + proc.stderr.decode("utf-8", "replace").strip()[:300])

def tool(cfg: LabConfig, command: str, payload: Optional[dict] = None,
         timeout: float = 3600, push: bool = True) -> dict:
    """Run kali_tool.py <command> on Kali with a JSON payload on stdin (so
    secrets never appear in a process list) and return its JSON answer."""
    if push:
        push_tool(cfg)
    body = dict(payload or {})
    body.setdefault("lab_subnet", cfg.subnet)
    body.setdefault("dataset_dir", cfg.dataset_dir)
    proc = run(cfg, f"python3 {shlex.quote(cfg.tool_path)} {shlex.quote(command)}",
               stdin=json.dumps(body).encode(), timeout=timeout)
    out = proc.stdout.decode("utf-8", "replace").strip()
    last = out.splitlines()[-1] if out else ""
    try:
        result = json.loads(last)
    except ValueError:
        err = proc.stderr.decode("utf-8", "replace").strip()
        raise LabError(f"kali_tool {command} failed (exit {proc.returncode}): "
                       f"{(err or out)[-500:]}")
    if isinstance(result, dict) and result.get("error"):
        raise LabError(f"kali_tool {command}: {result['error']}")
    return result

def put_text(cfg: LabConfig, remote_path: str, text: str) -> None:
    """Write a small text file (a YARA rule) on Kali."""
    remote = shlex.quote(remote_path)
    folder = shlex.quote(remote_path.rsplit("/", 1)[0])
    proc = run(cfg, f"mkdir -p {folder} && cat > {remote}", stdin=text.encode("utf-8"),
               timeout=300)
    if proc.returncode != 0:
        raise LabError(f"could not write {remote_path} on Kali")

def reachable(cfg: LabConfig) -> tuple[bool, str]:
    """(ok, message) without raising."""
    try:
        proc = run(cfg, "echo ok", timeout=30)
        return proc.stdout.decode().strip() == "ok", "reachable"
    except LabError as e:
        return False, str(e)
