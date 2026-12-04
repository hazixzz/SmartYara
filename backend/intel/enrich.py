"""Optional threat-intel enrichment (TI_ENRICH, default OFF).

When on, family_suggestions() asks ThreatFox for recent IOCs of the rule's
target family and returns the ones that are NOT in the artifact, labelled
"suggested, not in the artifact". They are shown to the analyst only: they
are never added to a rule automatically (the analyst can add one by editing).

Why it is off by default:
  - feed IOCs are mostly network indicators (C2 IPs, domains, URLs) that
    often do not appear inside the malware file at all (they come from
    configs, traffic or sandbox runs), so a YARA rule gains little from them
  - a rule built from feed IOCs and then "verified" by the same feed would be
    circular: the threat-intel check would only confirm where the strings
    came from, not that they belong in the file
MalwareBazaar is not used for suggestions: its records are whole-file hashes
and sample names, which are not useful YARA strings.
"""
import os, time
from typing import Optional

import httpx

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
CACHE_TTL = 6 * 3600
_cache: dict[str, tuple[float, dict]] = {}

def enabled() -> bool:
    return os.getenv("TI_ENRICH", "false").strip().lower() in ("1", "true", "yes", "on")

def _not_in_artifact(value: str, artifact_text: str) -> bool:
    v = (value or "").strip().lower()
    host = v.split(":")[0] if v.count(":") == 1 else v
    text = (artifact_text or "").lower()
    return bool(v) and v not in text and host not in text

async def _threatfox(family: str, key: str, limit: int, timeout: float) -> list[dict]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        for body in ({"query": "malwareinfo", "malware": family, "limit": limit},
                     {"query": "taginfo", "tag": family, "limit": limit}):
            r = await client.post(THREATFOX_URL, json=body, headers={"Auth-Key": key})
            if r.status_code != 200:
                continue
            data = r.json()
            if data.get("query_status") == "ok" and isinstance(data.get("data"), list):
                return data["data"]
    return []

async def family_suggestions(family: Optional[str], artifact_text: str, *, key: str,
                             limit: int = 50, timeout: float = 8.0, fetch=None) -> dict:
    """{"enabled", "family", "source", "suggestions": [...], "note"}. Never
    raises; never changes a rule. fetch(family, key, limit, timeout) can be
    replaced in tests."""
    base = {"enabled": enabled(), "family": family, "source": "ThreatFox", "suggestions": [],
            "note": "Suggested, not in the artifact: shown for the analyst only and never added "
                    "to the rule automatically. Add one by editing the rule if it really "
                    "belongs in the file."}
    if not base["enabled"]:
        return dict(base, note="TI_ENRICH is off (default)")
    if not family:
        return dict(base, note="no target family")
    if not key:
        return dict(base, note="ABUSECH_AUTH_KEY is not set")
    cached = _cache.get(family.lower())
    if cached and time.time() - cached[0] < CACHE_TTL:
        records = cached[1]["records"]
    else:
        try:
            records = await (fetch or _threatfox)(family, key, limit, timeout)
        except (httpx.HTTPError, ValueError) as e:
            return dict(base, note=f"ThreatFox lookup failed: {type(e).__name__}")
        _cache[family.lower()] = (time.time(), {"records": records})
    seen, out = set(), []
    for rec in records:
        value = str(rec.get("ioc") or "").strip()
        if not value or value.lower() in seen or not _not_in_artifact(value, artifact_text):
            continue
        seen.add(value.lower())
        out.append({"value": value, "type": rec.get("ioc_type"),
                    "threat_type": rec.get("threat_type"),
                    "malware": rec.get("malware_printable"),
                    "first_seen": rec.get("first_seen"),
                    "confidence": rec.get("confidence_level"),
                    "reference": f"https://threatfox.abuse.ch/ioc/{rec['id']}/" if rec.get("id")
                    else None,
                    "status": "suggested, not in the artifact"})
    return dict(base, suggestions=out[:limit])
