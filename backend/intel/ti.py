"""Threat-intelligence lookups for rule strings, with a SQLite cache.

Providers (each optional; a missing key means "skipped", with a note):
  threatfox / urlhaus / malwarebazaar  abuse.ch, one free ABUSECH_AUTH_KEY
  otx                                  AlienVault OTX, OTX_API_KEY
  virustotal                           VT_API_KEY, off unless VT_ENABLED=true;
                                       at most 4 requests/minute (free tier)

Only the indicator value (a domain, IP, URL, hash, file name or mutex) is
sent, never the uploaded file. Every call has a timeout and any failure
becomes a note: a lookup never raises.

lookup_strings() returns, per string, a verdict:
  verified_family        a source links it to the rule's target family
  verified_other_family  a source links it to a DIFFERENT family (warn)
  malicious_unattributed known malicious, family not given
  unknown                not found, or no provider could check it (see "checked")
  not_applicable         behavioural strings (APIs, commands, ...) can't be
                         confirmed by IOC feeds
with the sources (provider, family, reference link) as evidence.
"""
import asyncio, base64, json, re, sqlite3, time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote

import httpx

from intel.classify import TI_KINDS, classify_string

VERDICTS = ("verified_family", "verified_other_family", "malicious_unattributed", "unknown",
            "not_applicable")

TI_CACHE_SCHEMA = """
CREATE TABLE IF NOT EXISTS ti_cache (
    indicator  TEXT NOT NULL,      -- lower-cased value
    kind       TEXT NOT NULL,
    provider   TEXT NOT NULL,
    result     TEXT NOT NULL,      -- JSON: status, malicious, families, reference, detail
    fetched_at REAL NOT NULL,      -- unix time
    PRIMARY KEY (indicator, provider)
);
"""

@dataclass
class TIConfig:
    enabled: bool = True
    abusech_key: str = ""
    otx_key: str = ""
    vt_key: str = ""
    vt_enabled: bool = False
    timeout: float = 8.0          # per request
    cache_ttl_hours: float = 24.0
    db_path: Optional[str] = None  # where ti_cache lives

    def providers(self) -> list[str]:
        if not self.enabled:
            return []
        names = ["threatfox", "urlhaus", "malwarebazaar", "otx"]
        if self.vt_enabled:
            names.append("virustotal")
        return names

# ── Family names ─────────────────────────────────────────────────────────────
_GENERIC_LABELS = {"win", "win32", "win64", "w32", "w64", "elf", "linux", "trojan", "ransom",
                   "ransomware", "malware", "generic", "agent", "heur", "unknown", "msil",
                   "backdoor", "downloader", "dropper", "worm", "virus", "riskware", "apt",
                   "the", "and", "ransomlocker",
                   # categories, not families
                   "infostealer", "stealer", "rat", "loader", "keylogger", "banker",
                   "miner", "coinminer", "rootkit", "spyware", "botnet", "bot", "stealc2",
                   "credential", "credentials", "infostealers", "c2", "payload"}

def family_key(name: Optional[str]) -> Optional[str]:
    """A comparable key for a family name: "LockBit 2.0", "win.lockbit",
    "Ransom.LockBit/abc" and "LockBit Black" all become "lockbit"."""
    if not name:
        return None
    for token in re.split(r"[^a-z0-9]+", name.lower()):
        token = re.sub(r"\d+$", "", token)
        if len(token) >= 3 and token not in _GENERIC_LABELS and not token.isdigit():
            return token
    return None

def same_family(a: Optional[str], b: Optional[str]) -> bool:
    ka, kb = family_key(a), family_key(b)
    return bool(ka and kb and (ka == kb or ka.startswith(kb) or kb.startswith(ka)))

# ── Cache ────────────────────────────────────────────────────────────────────
def _cache_get(cfg: TIConfig, value: str, provider: str) -> Optional[dict]:
    if not cfg.db_path:
        return None
    conn = sqlite3.connect(cfg.db_path)
    try:
        conn.executescript(TI_CACHE_SCHEMA)
        row = conn.execute("SELECT result, fetched_at FROM ti_cache WHERE indicator=? AND "
                           "provider=?", (value.lower(), provider)).fetchone()
    finally:
        conn.close()
    if row and time.time() - row[1] < cfg.cache_ttl_hours * 3600:
        result = json.loads(row[0])
        result["cached"] = True
        return result
    return None

def _cache_put(cfg: TIConfig, value: str, kind: str, provider: str, result: dict):
    # errors and skips are not cached, so the next refresh tries again
    if not cfg.db_path or result.get("status") not in ("found", "not_found"):
        return
    conn = sqlite3.connect(cfg.db_path)
    try:
        conn.executescript(TI_CACHE_SCHEMA)
        conn.execute("INSERT OR REPLACE INTO ti_cache (indicator, kind, provider, result, "
                     "fetched_at) VALUES (?,?,?,?,?)",
                     (value.lower(), kind, provider, json.dumps(result), time.time()))
        conn.commit()
    finally:
        conn.close()

# ── Providers ────────────────────────────────────────────────────────────────
def _result(status, malicious=False, families=(), reference=None, detail=None) -> dict:
    return {"status": status, "malicious": malicious,
            "families": [f for f in dict.fromkeys(families) if f],
            "reference": reference, "detail": detail}

def _host(value: str) -> str:
    return re.sub(r"^[a-z]+://", "", value, flags=re.I).split("/")[0].split(":")[0]

def _http_problem(provider: str, r) -> Optional[dict]:
    """An error result for a rejected key, rate limit or server failure.
    Errors are never cached, so a bad key can't leave "not found" behind."""
    code = r.status_code
    if code in (401, 403):
        return _result("error", detail=f"{provider} rejected the API key (HTTP {code})")
    if code == 429:
        return _result("error", detail=f"{provider} rate limit reached (HTTP 429)")
    if code >= 500:
        return _result("error", detail=f"{provider} server error (HTTP {code})")
    return None

# abuse.ch answers HTTP 200 with one of these when it simply has no record
_ABUSECH_NOT_FOUND = {"no_result", "no_results", "hash_not_found"}

def _abusech_status(provider: str, r) -> tuple[Optional[dict], dict]:
    """(error result or None, JSON). Any query_status other than ok or a
    plain "no record" (e.g. unknown_auth_key, illegal_hash) is an error."""
    problem = _http_problem(provider, r)
    if problem:
        return problem, {}
    data = r.json()
    status = data.get("query_status")
    if status != "ok" and status not in _ABUSECH_NOT_FOUND:
        return _result("error", detail=f"{provider} answered {status!r}"), data
    return None, data

async def _threatfox(client, value, kind, cfg):
    if not cfg.abusech_key:
        return _result("skipped", detail="no ABUSECH_AUTH_KEY")
    if kind == "hash":
        body = {"query": "search_hash", "hash": value}
    else:
        body = {"query": "search_ioc", "search_term": value, "exact_match": True}
    r = await client.post("https://threatfox-api.abuse.ch/api/v1/", json=body,
                          headers={"Auth-Key": cfg.abusech_key})
    problem, data = _abusech_status("threatfox", r)
    if problem:
        return problem
    if data.get("query_status") != "ok" or not data.get("data"):
        return _result("not_found")
    hits = data["data"] if isinstance(data["data"], list) else []
    first = hits[0] if hits else {}
    return _result("found", True, [h.get("malware_printable") for h in hits],
                   f"https://threatfox.abuse.ch/ioc/{first.get('id')}/",
                   f"{len(hits)} ThreatFox IOC(s), threat type {first.get('threat_type')}")

_URLHAUS_NOISE = {"automated", "cowrie", "honeypot", "dionaea", "opendir", "payload", "exe",
                  "dll", "elf", "zip", "rar", "doc", "xls", "js", "vbs", "hta", "sh", "bash",
                  "arm", "arm7", "mips", "mipsel", "x86", "x86-64", "i686", "powerpc", "sparc",
                  "m68k", "botnet", "c2", "malware", "malspam", "phishing", "geofenced",
                  "encrypted", "dropped", "ascii", "script", "bat", "ps1", "mozi-like"}

async def _urlhaus(client, value, kind, cfg):
    if not cfg.abusech_key:
        return _result("skipped", detail="no ABUSECH_AUTH_KEY")
    if kind not in ("url", "domain", "ip"):
        return _result("skipped", detail=f"URLhaus does not index {kind}")
    if kind == "url":
        endpoint, form = "url", {"url": value}
    else:
        endpoint, form = "host", {"host": _host(value)}
    r = await client.post(f"https://urlhaus-api.abuse.ch/v1/{endpoint}/", data=form,
                          headers={"Auth-Key": cfg.abusech_key})
    problem, data = _abusech_status("urlhaus", r)
    if problem:
        return problem
    if data.get("query_status") != "ok":
        return _result("not_found")
    families = [p.get("signature") for p in data.get("payloads") or []]
    if kind == "url":
        # one URL's tags often carry its family (Mozi, Emotet), mixed with
        # labels like "honeypot" or "32-bit". A host lookup merges hundreds
        # of URLs whose tags are mostly campaign names, so it uses only the
        # payload signatures
        tags = data.get("tags") or []
        families += [t for t in tags if t and family_key(t) and t.lower() not in _URLHAUS_NOISE]
    return _result("found", True, families, data.get("urlhaus_reference"),
                   f"URLhaus: {data.get('threat') or str(len(data.get('urls') or [])) + ' URL(s)'}")

async def _malwarebazaar(client, value, kind, cfg):
    if not cfg.abusech_key:
        return _result("skipped", detail="no ABUSECH_AUTH_KEY")
    if kind != "hash":
        return _result("skipped", detail="MalwareBazaar only looks up hashes")
    r = await client.post("https://mb-api.abuse.ch/api/v1/",
                          data={"query": "get_info", "hash": value},
                          headers={"Auth-Key": cfg.abusech_key})
    problem, data = _abusech_status("malwarebazaar", r)
    if problem:
        return problem
    if data.get("query_status") != "ok" or not data.get("data"):
        return _result("not_found")
    s = data["data"][0]
    return _result("found", True, [s.get("signature")] + (s.get("tags") or []),
                   f"https://bazaar.abuse.ch/sample/{s.get('sha256_hash')}/",
                   f"MalwareBazaar sample, signature {s.get('signature')}")

_OTX_TYPES = {"domain": "domain", "ip": "IPv4", "hash": "file", "url": "url"}

async def _otx(client, value, kind, cfg):
    if not cfg.otx_key:
        return _result("skipped", detail="no OTX_API_KEY")
    if kind not in _OTX_TYPES:
        return _result("skipped", detail=f"OTX does not index {kind}")
    target = value.split(":")[0] if kind == "ip" else value
    otype = _OTX_TYPES[kind]
    r = await client.get(f"https://otx.alienvault.com/api/v1/indicators/{otype}/"
                         f"{quote(target, safe='')}/general",
                         headers={"X-OTX-API-KEY": cfg.otx_key})
    if r.status_code == 404:
        return _result("not_found")
    problem = _http_problem("otx", r)
    if problem:
        return problem
    data = r.json()
    # OTX attaches pulses even to example.com; its own whitelist and accepted
    # false-positive reports say the indicator is benign
    whitelist = [v.get("message") or v.get("name") for v in data.get("validation") or []
                 if "whitelist" in f"{v.get('name')} {v.get('source')}".lower()]
    if whitelist or any(fp.get("assessment") == "accepted"
                        for fp in data.get("false_positive") or []):
        result = _result("not_found", detail=f"OTX: {whitelist[0] if whitelist else 'accepted false positive'}")
        result["benign"] = True
        return result
    pulses = (data.get("pulse_info") or {}).get("pulses") or []
    if not pulses:
        return _result("not_found")
    families = [m.get("display_name") for p in pulses for m in (p.get("malware_families") or [])]
    return _result("found", True, families,
                   f"https://otx.alienvault.com/indicator/{otype.lower()}/{quote(target, safe='')}",
                   f"in {len(pulses)} OTX pulse(s)")

_VT_CALLS: list[float] = []
VT_PER_MINUTE = 4

async def _virustotal(client, value, kind, cfg):
    if not cfg.vt_key:
        return _result("skipped", detail="no VT_API_KEY")
    now = time.time()
    _VT_CALLS[:] = [t for t in _VT_CALLS if now - t < 60]
    if len(_VT_CALLS) >= VT_PER_MINUTE:
        return _result("skipped", detail="VirusTotal free-tier limit (4/min) reached")
    if kind == "hash":
        path, gui = f"files/{value}", f"file/{value}"
    elif kind == "domain":
        path, gui = f"domains/{value}", f"domain/{value}"
    elif kind == "ip":
        ip = value.split(":")[0]
        path, gui = f"ip_addresses/{ip}", f"ip-address/{ip}"
    elif kind == "url":
        vid = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
        path, gui = f"urls/{vid}", f"url/{vid}"
    else:
        return _result("skipped", detail=f"VirusTotal lookup for {kind} not supported")
    _VT_CALLS.append(now)
    r = await client.get(f"https://www.virustotal.com/api/v3/{path}",
                         headers={"x-apikey": cfg.vt_key})
    if r.status_code == 404:
        return _result("not_found")
    problem = _http_problem("virustotal", r)
    if problem:
        return problem
    attrs = (r.json().get("data") or {}).get("attributes") or {}
    malicious = (attrs.get("last_analysis_stats") or {}).get("malicious", 0)
    label = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
    return _result("found" if malicious else "not_found", bool(malicious), [label],
                   f"https://www.virustotal.com/gui/{gui}",
                   f"{malicious} VirusTotal engines flag it")

PROVIDERS = {"threatfox": _threatfox, "urlhaus": _urlhaus, "malwarebazaar": _malwarebazaar,
             "otx": _otx, "virustotal": _virustotal}

MAX_CONCURRENT = 8   # requests in flight at once, over all providers

async def _ask(provider: str, value: str, kind: str, cfg: TIConfig, use_cache: bool,
               cache_only: bool = False, limit: Optional[asyncio.Semaphore] = None) -> dict:
    if use_cache:
        cached = _cache_get(cfg, value, provider)
        if cached:
            return cached
    if cache_only:
        return _result("skipped", detail="not in the threat-intel cache yet (use refresh)")
    try:
        async with (limit or asyncio.Semaphore(1)):
            async with httpx.AsyncClient(timeout=cfg.timeout) as client:
                result = await PROVIDERS[provider](client, value, kind, cfg)
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
        result = _result("error", detail=f"{provider} failed: {type(e).__name__}")
    _cache_put(cfg, value, kind, provider, result)
    return result

# ── Verdicts ─────────────────────────────────────────────────────────────────
SHARED_FAMILY_THRESHOLD = 3   # distinct families on one IOC -> shared infrastructure

def verdict_for(kind: str, results: dict[str, dict], target_family: Optional[str]) -> dict:
    """Combine provider results into one verdict with evidence."""
    if kind not in TI_KINDS:
        return {"verdict": "not_applicable", "checked": False, "families": [], "sources": [],
                "notes": [f"{kind.replace('_', ' ')} strings can't be checked by threat-intel "
                          f"feeds (they describe behaviour, not a known bad item)"]}
    answered = {p: r for p, r in results.items() if r["status"] in ("found", "not_found")}
    found = {p: r for p, r in answered.items() if r["status"] == "found"}
    notes = [f"{p}: {r['detail']}" for p, r in results.items()
             if r["status"] in ("skipped", "error") and r.get("detail")]
    benign = [r["detail"] for r in answered.values() if r.get("benign")]
    sources = [{"provider": p, "families": r["families"], "reference": r["reference"],
                "detail": r["detail"], "cached": r.get("cached", False)}
               for p, r in found.items()]
    families = sorted({f for r in found.values() for f in r["families"] if family_key(f)},
                      key=str.lower)
    if not answered:
        verdict = "unknown"
        notes.append("no provider could check this indicator")
    elif benign:
        # whitelisted: a legitimate service. Feeds may still list it because
        # malware abuses it (api.telegram.org) or honeypots logged it
        # (example.com), but legitimate software contains it too
        verdict = "known_benign"
        notes.append(f"{benign[0]}: a common legitimate indicator, risky in a rule")
        if found:
            notes.append("malware abuses this legitimate service"
                         + (f" ({', '.join(families[:4])})" if families else "")
                         + ", so it is not evidence of a family")
    elif not found:
        verdict = "unknown"
    elif target_family and any(same_family(f, target_family) for f in families):
        verdict = "verified_family"
    elif len({family_key(f) for f in families} - {None}) >= SHARED_FAMILY_THRESHOLD:
        # linked to many unrelated families (e.g. a public download page that
        # ransom notes of many families point to): shared infrastructure, not
        # evidence for any one other family
        verdict = "malicious_unattributed"
        notes.append(f"linked to {len(families)} different families ("
                     f"{', '.join(families[:3])}, ...): shared or public infrastructure, "
                     "not evidence of one family")
    elif families and target_family:
        verdict = "verified_other_family"
        notes.append(f"linked to {', '.join(families[:3])}, not {target_family}")
    else:
        # known malicious, but no family given (or no target family to compare with)
        verdict = "malicious_unattributed"
    return {"verdict": verdict, "checked": bool(answered), "families": families,
            "sources": sources, "notes": notes}

async def lookup_strings(values: list[str], cfg: TIConfig, *, target_family: Optional[str] = None,
                         use_cache: bool = True, budget: Optional[float] = None,
                         kinds: Optional[dict[str, str]] = None,
                         cache_only: bool = False) -> dict[str, dict]:
    """{value: verdict dict}. With `budget` (seconds), lookups still running
    when it ends are reported as pending (verdict unknown, "pending": True);
    their results still land in the cache when they finish. cache_only
    answers from the cache and never calls a provider."""
    kinds = kinds or {}
    out, jobs = {}, {}
    limit = asyncio.Semaphore(MAX_CONCURRENT)
    for value in dict.fromkeys(values):
        kind = kinds.get(value) or classify_string(value)
        if kind not in TI_KINDS:
            out[value] = verdict_for(kind, {}, target_family)
            continue
        if not cfg.enabled:
            out[value] = {"verdict": "unknown", "checked": False, "families": [], "sources": [],
                          "notes": ["threat-intel lookups are turned off on this server"]}
            continue
        for p in cfg.providers():
            jobs[(value, p)] = asyncio.ensure_future(
                _ask(p, value, kind, cfg, use_cache, cache_only, limit))
        out[value] = None
    if jobs:
        done, pending = await asyncio.wait(jobs.values(), timeout=budget)
    for value, v in out.items():
        if v is not None:
            continue
        kind = kinds.get(value) or classify_string(value)
        results, waiting = {}, False
        for (val, p), task in jobs.items():
            if val != value:
                continue
            if task.done():
                results[p] = task.result()
            else:
                waiting = True
        verdict = verdict_for(kind, results, target_family)
        if waiting:
            verdict["pending"] = True
            verdict["notes"].append("some lookups were still running; refresh later")
        out[value] = verdict
    return out

def providers_status(cfg: TIConfig) -> dict[str, str]:
    """Which providers will run, for the UI and README."""
    keys = {"threatfox": cfg.abusech_key, "urlhaus": cfg.abusech_key,
            "malwarebazaar": cfg.abusech_key, "otx": cfg.otx_key, "virustotal": cfg.vt_key}
    status = {}
    for p in PROVIDERS:
        if not cfg.enabled:
            status[p] = "off on this server"
        elif p == "virustotal" and not cfg.vt_enabled:
            status[p] = "off on this server"
        else:
            status[p] = "ready" if keys[p] else "skipped: no key"
    return status
