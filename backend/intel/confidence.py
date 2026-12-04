"""Confidence of a rule, decided by code (never taken from the model).

  high   - at least 1 IOC that threat intel verifies for the target family,
           0 clean-file hits, at least 3 strong/medium strings, AND a passing
           real-sample test: the SIEM lab (Phase 3B) or the labelled dataset
           (Phase 3D). A rule never tested on real samples can't be high,
           whatever else is true.
  medium - the static checks pass (Environment 1 has no FAIL), but there is
           no passing lab or dataset test yet
  low    - otherwise (also when the lab test failed or the dataset test
           matched clean files)

calibrate() returns (level, reason); the reason lists what is missing.
"""
from typing import Optional

MIN_STRONG_MEDIUM_FOR_HIGH = 3

def calibrate(*, n_strong_medium: int, ti_verified: int, benign_hits: Optional[int],
              static_ok: bool, static_problems: Optional[list[str]] = None,
              lab_passed: Optional[bool] = None,
              dataset_status: Optional[str] = None) -> tuple[str, str]:
    """benign_hits None = not tested on clean files. lab_passed None = no lab
    test yet. dataset_status None = no labelled-dataset test yet, otherwise
    "pass" | "warn" | "fail" (fail = it matched clean files)."""
    if not static_ok:
        problems = "; ".join(static_problems or []) or "a static check failed"
        return "low", f"Low: static validation failed ({problems})."
    if lab_passed is False:
        return "low", "Low: the SIEM-lab test failed."
    if dataset_status == "fail":
        return "low", "Low: the labelled-dataset test matched clean files."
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
    tested = "a passing lab test" if lab_passed else "a passing labelled-dataset test"
    if not lab_passed and dataset_status != "pass":
        missing.append("not tested in the SIEM lab or on the labelled dataset yet"
                       if dataset_status is None else
                       "the labelled-dataset test did not pass (recall too low or "
                       "other-family matches)")
    if not missing:
        return "high", ("High: verified family IOC, no clean-file hits, "
                        f"{n_strong_medium} strong/medium strings and {tested}.")
    return "medium", "Medium: static checks pass, but " + "; ".join(missing) + "."
