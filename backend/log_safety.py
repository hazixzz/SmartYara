"""Keep secrets out of logs and error messages.

mask(text)          hides API keys, tokens, passwords, Authorization headers,
                    SSH key paths and the lab host
mask_values(text)   only the exact secret values from the environment (safe
                    for messages that quote a user's own rule text)
SecretFilter        a logging.Filter that masks records and tracebacks
install()           puts the filter on every log handler (uvicorn, httpx, ...)
log_line(text)      print() for the app's own messages, masked
"""
import logging, os, re

HIDDEN = "***"
MIN_VALUE_LENGTH = 6      # shorter values would blank out ordinary words

# environment variables whose VALUES must never be shown
_SECRET_NAME = re.compile(r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)$", re.I)
_LAB_NAME = re.compile(r"^(?:KALI|LAB|WAZUH)_.*(?:HOST|IP|URL|SUBNET)$|^LAB_SUBNET$", re.I)

_VALUE = r"""(?:"[^"\n]*"|'[^'\n]*'|[^\s"'&,;}]+)"""
_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
                re.S), HIDDEN),
    # Authorization: Bearer xyz   'Authorization': 'Basic xyz'
    (re.compile(r"""(authorization["']?\s*[:=]\s*)["']?(?:(?:bearer|basic)\s+)?[^\s"',;}]+["']?""",
                re.I), r"\1" + HIDDEN),
    (re.compile(r"\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1 " + HIDDEN),
    # x-goog-api-key: xyz   GEMINI_API_KEY=xyz   "password": "xyz"   ?key=xyz
    (re.compile(r"""([\w-]*(?:api[-_]?key|auth[-_]?key|secret[-_]?key|encryption[-_]?key|"""
                r"""token|password|passwd|secret)["']?\s*[:=]\s*)""" + _VALUE, re.I),
     r"\1" + HIDDEN),
    (re.compile(r"([?&]key=)[^&\s\"']+", re.I), r"\1" + HIDDEN),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"), HIDDEN),        # JWT
    (re.compile(r"\bAIza[\w-]{20,}"), HIDDEN),                          # Google API key
    (re.compile(r"""(?:[A-Za-z]:)?[^\s"'<>|=]*[\\/]\.ssh[\\/][^\s"',;)]+"""), HIDDEN),
]

def _secret_values() -> list[str]:
    values = set()
    for name, value in os.environ.items():
        value = (value or "").strip()
        if len(value) >= MIN_VALUE_LENGTH and (_SECRET_NAME.search(name)
                                               or _LAB_NAME.search(name)):
            values |= {value, value.replace("/", "\\"), value.replace("\\", "/")}
    return sorted(values, key=len, reverse=True)      # longest first

def mask_values(text: str) -> str:
    for value in _secret_values():
        if value in text:
            # an IP address must not match inside a longer one
            text = re.sub(r"(?<![\w.])" + re.escape(value) + r"(?!\d)", HIDDEN, text) \
                if re.fullmatch(r"[\d.]+", value) else text.replace(value, HIDDEN)
    return text

def mask(text) -> str:
    text = mask_values(str(text))
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text

class SecretFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.name == "uvicorn.access" and isinstance(record.args, tuple):
                # its formatter reads the separate arguments, so keep them
                record.args = tuple(mask(a) if isinstance(a, str) else a for a in record.args)
            else:
                record.msg, record.args = mask(record.getMessage()), ()
                if hasattr(record, "color_message"):      # uvicorn's coloured copy
                    record.color_message = record.msg
            if record.exc_info:
                record.exc_text = mask(logging.Formatter().formatException(record.exc_info))
                record.exc_info = None
            elif record.exc_text:
                record.exc_text = mask(record.exc_text)
            if record.stack_info:
                record.stack_info = mask(record.stack_info)
        except Exception:       # never lose the request over a log line, or log it unmasked
            record.msg, record.args = "[log message hidden: it could not be masked]", ()
            record.exc_info = record.exc_text = record.stack_info = None
        return True

_FILTER = SecretFilter()

def install():
    """Filter every log handler, and the loggers our libraries use (a filter on
    a logger alone would miss records that reach a handler from its children)."""
    loggers = [logging.getLogger()] + [
        logging.getLogger(n) for n in set(logging.root.manager.loggerDict)
        | {"uvicorn", "uvicorn.error", "uvicorn.access", "httpx", "httpcore", "fastapi"}]
    targets = list(loggers)
    for logger in loggers:
        targets += logger.handlers
    if logging.lastResort:
        targets.append(logging.lastResort)
    for t in targets:
        if _FILTER not in t.filters:
            t.addFilter(_FILTER)

def log_line(text):
    print(mask(text), flush=True)
