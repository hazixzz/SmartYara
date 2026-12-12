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
_last: dict = {"at": None, "ok": None, "reason": None}     # the last check's result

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

def category(error: Exception) -> str:
    """A lab error as a short generic reason, without any host or path."""
    from validation import kali
    if not isinstance(error, kali.LabError):
        return "unreachable"
    if not isinstance(error, kali.KaliUnreachable):
        return "misconfigured" if isinstance(error, kali.LabSafetyError) \
            or "not configured" in str(error) else "lab error"
    low = str(error).lower()
    if any(w in low for w in ("permission denied", "private key", "bad permissions",
                              "host key")):
        return "auth failed"
    return "unreachable"

def remember(ok: bool, reason: Optional[str] = None):
    """Record what a check or a real lab run found out."""
    _last.update(at=time.monotonic(), ok=ok, reason=None if ok else reason)

def reset():
    _last.update(at=None, ok=None, reason=None)

def _probe(cfg):
    from validation import kali
    proc = kali.run(cfg, "echo ok", timeout=CHECK_TIMEOUT)
    if proc.stdout.decode("utf-8", "replace").strip() != "ok":
        raise kali.KaliUnreachable("no answer")

def check(cfg, probe: Optional[Callable] = None) -> tuple[bool, Optional[str]]:
    """(available, short reason), cached for CACHE_SECONDS."""
    with _lock:
        if _last["at"] is None or time.monotonic() - _last["at"] > CACHE_SECONDS:
            try:
                (probe or _probe)(cfg)
                remember(True)
            except Exception as e:      # any failure just means "not available"
                remember(False, category(e))
        return _last["ok"], _last["reason"]

def known_unavailable() -> bool:
    """True when the lab is off, or the last check failed. Never connects."""
    return not enabled() or _last["ok"] is False

def status(user: dict, cfg) -> dict:
    """The answer of GET /lab/status. Connects only when the lab is enabled
    and this user may use it."""
    denied = denied_reason(user)
    if denied:
        return {"enabled": enabled(), "available": False, "can_use": False, "reason": denied}
    ok, why = check(cfg)
    reason = None if ok else (why if user.get("role") == "admin" else "unavailable")
    return {"enabled": True, "available": ok, "can_use": ok, "reason": reason}
