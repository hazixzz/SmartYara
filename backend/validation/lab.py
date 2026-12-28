"""The lab switch: one place that decides whether lab testing may be used.

Used by Environment 1: Kali analysis lab (labelled dataset, Phase 3D) and
meant for Environment 2: Ubuntu SIEM (Wazuh) (Phase 3B) too: every lab
endpoint asks denied_reason() first.

Settings (backend/.env):
  LAB_ENABLED=false   default; no SSH/lab connection is ever attempted
                      (validation/kali.py refuses too, as a second guard)
  LAB_ACCESS=admin    who may use it when enabled: admin (default) or all

Nothing here returns the lab's host, user, key path or network: problems are
reduced to a short category ("unreachable", "auth failed", "misconfigured").
"""
import os, threading, time
from typing import Callable, Optional

CHECK_TIMEOUT = 6        # seconds, for the availability check
CACHE_SECONDS = 60

MSG_DISABLED = "Lab testing is not enabled on this server"
MSG_NOT_ALLOWED = "Lab testing is limited to administrators on this server"
MSG_UNREACHABLE = "The test lab can't be reached right now. Please try again later."
MSG_ROW_UNAVAILABLE = ("Not available on this server — static validation only, "
                       "confidence capped at medium")

_lock = threading.Lock()
# the last check's result, per test environment ("kali-lab" | "ubuntu-siem")
_last: dict = {"at": None, "ok": None, "reason": None}
_states: dict = {"kali-lab": _last, "ubuntu-siem": {"at": None, "ok": None, "reason": None}}

def enabled() -> bool:
    return os.getenv("LAB_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")

def access() -> str:
    """"all" or "admin" (anything unrecognised counts as admin only)."""
    return "all" if os.getenv("LAB_ACCESS", "admin").strip().lower() == "all" else "admin"

def denied_reason(user: dict) -> Optional[str]:
    """Why this user may not use the lab, or None. Never connects anywhere."""
    if not enabled():
        return MSG_DISABLED
    if access() == "admin" and user.get("role") != "admin":
        return MSG_NOT_ALLOWED
    return None

def can_use(user: dict, env: str) -> bool:
    """May this user use this test environment ("kali-lab" | "ubuntu-siem")?
    Asked per environment; today both follow LAB_ENABLED and LAB_ACCESS.
    Never connects (an enabled but unreachable lab still counts as usable)."""
    if env not in _states:
        return False
    return denied_reason(user) is None

def category(error: Exception) -> str:
    """A lab error as a short generic reason, without any host or path."""
    from validation import kali
    if not isinstance(error, kali.LabError):
        return "unreachable"
    if not isinstance(error, kali.LabUnreachable):
        return "misconfigured" if isinstance(error, kali.LabSafetyError) \
            or "not configured" in str(error) else "lab error"
    low = str(error).lower()
    if any(w in low for w in ("permission denied", "private key", "bad permissions",
                              "host key")):
        return "auth failed"
    return "unreachable"

def remember(ok: bool, reason: Optional[str] = None, env: str = "kali-lab"):
    """Record what a check or a real lab run found out."""
    _states[env].update(at=time.monotonic(), ok=ok, reason=None if ok else reason)

def reset():
    for state in _states.values():
        state.update(at=None, ok=None, reason=None)

def _probe(cfg):
    from validation import kali
    proc = kali.run(cfg, "echo ok", timeout=CHECK_TIMEOUT)
    if proc.stdout.decode("utf-8", "replace").strip() != "ok":
        raise cfg.unreachable("no answer")

def check(cfg, probe: Optional[Callable] = None, env: str = "kali-lab"
          ) -> tuple[bool, Optional[str]]:
    """(available, short reason) of one test environment, cached for
    CACHE_SECONDS."""
    state = _states[env]
    with _lock:
        if state["at"] is None or time.monotonic() - state["at"] > CACHE_SECONDS:
            try:
                (probe or _probe)(cfg)
                remember(True, env=env)
            except Exception as e:      # any failure just means "not available"
                remember(False, category(e), env=env)
        return state["ok"], state["reason"]

def known_unavailable(env: str = "kali-lab") -> bool:
    """True when the lab is off, or the last check of this environment
    failed. Never connects."""
    return not enabled() or _states[env]["ok"] is False

def _one(user: dict, cfg, env: str) -> dict:
    denied = denied_reason(user)
    if denied:
        return {"enabled": enabled(), "available": False, "can_use": False, "reason": denied}
    ok, why = check(cfg, env=env)
    reason = None if ok else (why if user.get("role") == "admin" else "unavailable")
    return {"enabled": True, "available": ok, "can_use": ok, "reason": reason}

def status(user: dict, cfg, siem_cfg=None) -> dict:
    """The answer of GET /lab/status. The top level is Environment 1: Kali
    analysis lab (as before); "ubuntu_siem" is Environment 2. Connects only
    when the lab is enabled and this user may use it."""
    out = _one(user, cfg, "kali-lab")
    if siem_cfg is not None:
        out["ubuntu_siem"] = _one(user, siem_cfg, "ubuntu-siem")
    return out
