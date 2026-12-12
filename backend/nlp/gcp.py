"""Optional: Google Cloud Natural Language entities (NLP_MODE=spacy+gcp).

Used ONLY when NLP_MODE=spacy+gcp AND GCP_NLP_API_KEY is set; otherwise no
call is ever made. The key goes in the x-goog-api-key header, never in the
URL (URLs end up in proxy and server logs). Google's entity names are
mapped with the same IOC patterns as the local pipeline: a name that is
one whole indicator becomes that indicator; a gazetteer family becomes a
family; everything else is ignored (no "OTHER -> string" guessing).
"""
import httpx

from nlp.patterns import find_iocs

URL = "https://language.googleapis.com/v1/documents:analyzeEntities"
MAX_CHARS = 5000

async def analyze(text: str, key: str, known_families: set[str] = frozenset()) -> dict:
    """{"indicators": [...], "families": [...], "error": None | str}."""
    body = {"document": {"type": "PLAIN_TEXT", "content": text[:MAX_CHARS]},
            "encodingType": "UTF8"}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.post(URL, json=body, headers={"x-goog-api-key": key})
    except httpx.HTTPError as e:
        return {"indicators": [], "families": [], "error": type(e).__name__}
    if r.status_code != 200:
        return {"indicators": [], "families": [], "error": f"HTTP {r.status_code}"}
    indicators, families = [], []
    for ent in r.json().get("entities", []):
        name = str(ent.get("name", "")).strip()
        whole = [i for i in find_iocs(name) if i["start"] == 0 and i["end"] == len(name)
                 and not i.get("derived")]
        if whole:
            indicators.append({"type": whole[0]["type"], "value": whole[0]["value"],
                               "defanged": whole[0]["defanged"]})
        elif name.lower() in known_families:
            families.append(name)
    return {"indicators": indicators, "families": families, "error": None}
