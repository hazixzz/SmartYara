"""Confidence of a rule, decided by code (never taken from the model).

  high   - at least 1 IOC that threat intel verifies for the target family,
           0 clean-file hits, at least 3 strong/medium strings, AND a passing
           SIEM-lab test (Phase 3B). A rule that was never lab-tested can't be
           high, whatever else is true.
  medium - the static checks pass (Environment 1 has no FAIL), but there is
           no passing lab test yet
  low    - otherwise

calibrate() returns (level, reason); the reason lists what is missing.
"""
from typing import Optional

MIN_STRONG_MEDIUM_FOR_HIGH = 3

def calibrate(*, n_strong_medium: int, ti_verified: int, benign_hits: Optional[int],
              static_ok: bool, static_problems: Optional[list[str]] = None,
              lab_passed: Optional[bool] = None) -> tuple[str, str]:
    """benign_hits None = not tested on clean files. lab_passed None = no lab
    test has been run yet (always the case before Phase 3B)."""
    if not static_ok:
        problems = "; ".join(static_problems or []) or "a static check failed"
        return "low", f"Low: static validation failed ({problems})."
    missing = []
    if ti_verified < 1:
        missing.append("no IOC verified by threat intel for the target family")
    if benign_hits is None:
        missing.append("not scanned against clean files")
    elif benign_hits:
        missing.append(f"matches {benign_hits} clean file(s)")
    if n_strong_medium < MIN_STRONG_MEDIUM_FOR_HIGH:
        missing.append(f"only {n_strong_medium} strong/medium string(s) "
                       f"(needs {MIN_STRONG_MEDIUM_FOR_HIGH})")
    if lab_passed is None:
        missing.append("not tested in the SIEM lab yet")
    elif not lab_passed:
        return "low", "Low: the SIEM-lab test failed."
    if not missing:
        return "high", ("High: verified family IOC, no clean-file hits, "
                        f"{n_strong_medium} strong/medium strings and a passing lab test.")
    return "medium", "Medium: static checks pass, but " + "; ".join(missing) + "."
