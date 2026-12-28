"""What the review checklist shows to a user who can't use a test lab.

Decided on the server, separately for each lab (checklist rows "kali_lab"
and "ubuntu_siem"), for every response that shows or uses the checklist
(GET /artifacts/{id}/rule, GET /rules/{id}/validation, re-validate, approve):

  user can use the lab              nothing changes: same rows, same names
                                    ("Tested in Environment 1: Kali analysis
                                    lab", ...), same approval rules.
  user can't use it, no result      the row is left out: not counted in the
                                    overall status, no justification asked.
                                    One neutral note is shown instead (NOTE).
  user can't use it, stored result  the row stays, with a plain name
                                    ("Malware sample test", "SIEM test").
                                    FAIL still blocks approval, WARN still
                                    needs a justification.

"Can't use" means LAB_ENABLED=false or LAB_ACCESS doesn't include the user
(validation/lab.py denied_reason). A lab that is enabled for the user but
unreachable right now is not "can't use": its row stays as before.

The confidence level is never changed here (high still needs a passing lab
test, see intel/confidence.py); only its wording is made plain.
"""
import re
from typing import Callable, Optional

from validation import environments as envs

NOTE = ("This rule has not been tested on real malware. Test it in your own "
        "environment before relying on it.")

# checklist row id -> environment key, and the plain names for users without a lab
ROW_ENVS = {envs.ROW_KALI_LAB: envs.KALI_LAB, envs.ROW_UBUNTU_SIEM: envs.UBUNTU_SIEM}
PLAIN_LABELS = {envs.ROW_KALI_LAB: "Malware sample test",
                envs.ROW_UBUNTU_SIEM: "SIEM test"}
LAB_NAMES = {envs.ROW_KALI_LAB: envs.NAMES[envs.KALI_LAB],
             envs.ROW_UBUNTU_SIEM: envs.NAMES[envs.UBUNTU_SIEM]}

# most specific first; the last ones catch anything left
_PLAIN = [
    ("not tested in the Kali analysis lab or the Ubuntu SIEM yet",
     "not tested on real malware"),
    ("Tested in Environment 1: Kali analysis lab", "Malware sample test"),
    ("Tested in Environment 2: Ubuntu SIEM (Wazuh)", "SIEM test"),
    ("Environment 1: Kali analysis lab", "Malware sample test"),
    ("Environment 2: Ubuntu SIEM (Wazuh)", "SIEM test"),
    ("Environment 2 (Ubuntu SIEM) test", "SIEM test"),
    ("Kali analysis lab test", "malware sample test"),
    ("Ubuntu SIEM test", "SIEM test"),
    ("with YARA on Kali", "with YARA in the test lab"),
    ("in Wazuh (level 12, group yara)", "in the SIEM"),
    ("Wazuh FIM", "The SIEM's file monitor"),
    ("did not match on the VM either", "did not match in a direct scan either"),
]
_PLAIN_RE = [(re.compile(r"\bWazuh\b"), "the SIEM"),
             (re.compile(r"\bUbuntu SIEM\b"), "SIEM"),
             (re.compile(r"\bKali analysis lab\b"), "test lab"),
             (re.compile(r"\bKali\b"), "test lab"),
             (re.compile(r"\bVMs?\b"), "test lab")]

def plain(text):
    """The same text without VM names (Kali, Ubuntu, Wazuh, VM)."""
    if not isinstance(text, str):
        return text
    for old, new in _PLAIN:
        text = text.replace(old, new)
    for rx, new in _PLAIN_RE:
        text = rx.sub(new, text)
    return text.replace("the the SIEM", "the SIEM")

def _plain_report(obj):
    """Every "...reason" text in the report in plain words. Only explanations
    are touched, never rule strings or indicators (which come from the report
    and must stay exact)."""
    if isinstance(obj, dict):
        return {k: plain(v) if k.endswith("reason") and isinstance(v, str) else _plain_report(v)
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_plain_report(v) for v in obj]
    return obj

def _plain_row(row: dict, rid: str) -> dict:
    return dict(row, label=PLAIN_LABELS[rid], reason=plain(row.get("reason")),
                details=[dict(d, check=plain(d.get("check")), reason=plain(d.get("reason")))
                         for d in row.get("details") or []])

def apply(out: dict, can_use: dict, status_of: Callable[[list], str]) -> dict:
    """out: main.latest_validation()'s dict (checklist, report, kali_lab,
    ubuntu_siem). can_use: {row id: bool} for this user. Returns it with the
    rows this user can't run and has no result for left out, plain names on
    the rest, and "lab_view" saying what was done."""
    has_result = {envs.ROW_KALI_LAB: bool(out.get("kali_lab")),
                  envs.ROW_UBUNTU_SIEM: bool(out.get("ubuntu_siem"))}
    view = {"lab_user": all(can_use.values()), "note": None, "hidden": []}
    rows = []
    for r in out.get("checklist") or []:
        rid = r.get("id")
        if rid in ROW_ENVS and not can_use.get(rid, False):
            if not has_result[rid]:
                view["hidden"].append(rid)
                continue
            r = _plain_row(r, rid)
        rows.append(r)
    for rid in ROW_ENVS:
        usable = can_use.get(rid, False)
        view[rid] = {"can_use": usable, "shown": usable or has_result[rid],
                     "name": LAB_NAMES[rid] if usable else PLAIN_LABELS[rid]}
    if view["lab_user"]:
        return dict(out, lab_view=view)         # unchanged for lab users
    if envs.ROW_KALI_LAB in view["hidden"]:
        # no real-malware result and this user can't get one
        view["note"] = NOTE
    out = dict(out, checklist=rows, lab_view=view)
    out["checklist_status"] = status_of(rows) if rows else None
    out["report"] = dict(_plain_report(out.get("report") or {}), checklist=rows)
    for key in ("kali_lab", "ubuntu_siem"):
        if out.get(key):
            out[key] = dict(out[key], reason=plain(out[key].get("reason")))
    return out

def plain_snapshot_rows(rows: Optional[list], can_use: dict) -> list:
    """An approval snapshot's rows with plain names for a user without a lab."""
    return [_plain_row(r, r["id"]) if r.get("id") in ROW_ENVS and not can_use.get(r["id"])
            else r for r in rows or []]
