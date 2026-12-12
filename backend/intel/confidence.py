"""Confidence of a rule, decided by code (never taken from the model).

  high   - at least 1 IOC that threat intel verifies for the target family,
           0 clean-file hits, at least 3 strong/medium strings, AND a passing
           real-sample test: Environment 1 (Kali analysis lab, labelled
           dataset, Phase 3D) or Environment 2 (Ubuntu SIEM (Wazuh), Phase
           3B). A rule never tested on real samples can't be high, whatever
           else is true.
  medium - static validation passes (no FAIL), but there is no passing
           environment test yet (or only an inconclusive one)
  low    - otherwise (also when the SIEM test failed or the Kali lab test
           matched clean files)

calibrate() returns (level, reason); the reason lists what is missing.
"""
from typing import Optional

MIN_STRONG_MEDIUM_FOR_HIGH = 3

def calibrate(*, n_strong_medium: int, ti_verified: int, benign_hits: Optional[int],
              static_ok: bool, static_problems: Optional[list[str]] = None,
              siem_passed: Optional[bool] = None,
              kali_lab_status: Optional[str] = None) -> tuple[str, str]:
    """benign_hits None = not tested on clean files. siem_passed None = no
    Environment 2 (Ubuntu SIEM) test yet. kali_lab_status None = no
    Environment 1 (Kali analysis lab) test yet, otherwise "pass" | "warn" |
    "fail" (fail = it matched clean files)."""
    if not static_ok:
        problems = "; ".join(static_problems or []) or "a static check failed"
        return "low", f"Low: static validation failed ({problems})."
    if siem_passed is False:
        return "low", "Low: the Environment 2 (Ubuntu SIEM) test failed."
    if kali_lab_status == "fail":
        return "low", "Low: the Kali analysis lab test matched clean files."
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
    tested = ("a passing Ubuntu SIEM test" if siem_passed
              else "a passing Kali analysis lab test")
    if not siem_passed and kali_lab_status != "pass":
        missing.append("not tested in the Kali analysis lab or the Ubuntu SIEM yet"
                       if kali_lab_status is None else
                       "the Kali analysis lab test did not pass (recall too low or "
                       "other-family matches)")
    if not missing:
        return "high", ("High: verified family IOC, no clean-file hits, "
                        f"{n_strong_medium} strong/medium strings and {tested}.")
    return "medium", "Medium: static checks pass, but " + "; ".join(missing) + "."
