"""Names of the validation steps, in one place.

"Environment" only ever means a test VM:

  static       Static validation (inside SmartYARA): compile, lint, strength,
               clean-file scan, threat intel, ATT&CK. Not an environment.
  kali-lab     Environment 1: Kali analysis lab (labelled malware dataset,
               validation/kali.py + sample_scan.py; needs LAB_ENABLED=true).
  ubuntu-siem  Environment 2: Ubuntu SIEM (Wazuh) (Phase 3B): approved rules
               are deployed to Wazuh and must fire as SIEM alerts
               (validation/ubuntu_siem.py; POST /rules/{id}/deploy).

These keys are stored in rule_validations.environment. Databases from before
the rename hold 'env1' / 'dataset'; init_db() converts them, and canonical()
maps them anywhere they still arrive (old API clients, old eval outputs).
Audit log entries are append-only and keep the names they were written with.
"""
from typing import Optional

STATIC = "static"
KALI_LAB = "kali-lab"
UBUNTU_SIEM = "ubuntu-siem"

NAMES = {
    STATIC: "Static validation",
    KALI_LAB: "Environment 1: Kali analysis lab",
    UBUNTU_SIEM: "Environment 2: Ubuntu SIEM (Wazuh)",
}
RUNNABLE = (STATIC, KALI_LAB)        # UBUNTU_SIEM runs through POST /rules/{id}/deploy

# deprecated names (before the rename) -> current key
DEPRECATED = {"env1": STATIC, "dataset": KALI_LAB}

# checklist row ids: deprecated -> current (old stored reports, approval
# snapshots and justification keys from old clients)
ROW_KALI_LAB = "kali_lab"
ROW_UBUNTU_SIEM = "ubuntu_siem"
DEPRECATED_ROWS = {"dataset": ROW_KALI_LAB, "siem_lab": ROW_UBUNTU_SIEM}
ROW_LABELS = {
    ROW_KALI_LAB: "Tested in Environment 1: Kali analysis lab",
    ROW_UBUNTU_SIEM: "Tested in Environment 2: Ubuntu SIEM (Wazuh)",
}

def canonical(name: Optional[str]) -> Optional[str]:
    """The current key for an environment name, old or new."""
    return DEPRECATED.get(name, name)

def canonical_row(row_id: Optional[str]) -> Optional[str]:
    return DEPRECATED_ROWS.get(row_id, row_id)

def normalize_rows(rows: Optional[list]) -> list:
    """Checklist rows stored before the rename, with today's ids and labels."""
    out = []
    for r in rows or []:
        rid = canonical_row(r.get("id"))
        if rid != r.get("id"):
            r = dict(r, id=rid, label=ROW_LABELS[rid])
        out.append(r)
    return out

def normalize_report(report: dict) -> dict:
    """A stored validation report (static or Kali lab) with today's names."""
    report = dict(report)
    if "environment" in report:
        report["environment"] = canonical(report["environment"])
    if "dataset" in report and "kali_lab" not in report:
        report["kali_lab"] = report.pop("dataset")
    if "checklist" in report:
        report["checklist"] = normalize_rows(report["checklist"])
    return report
