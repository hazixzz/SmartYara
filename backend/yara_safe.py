"""The only way SmartYARA compiles YARA rules (yara-python and YARA-X).

YARA `include "file"` makes the compiler read a file from this machine, and
the error it gives back quotes that file (YARA-X prints its first line;
yara-python its path). Rule text comes from users and models, so:
  - has_include(text) finds an include directive (outside strings, comments
    and regexes); callers reject such text before anything else
  - safe_compile() refuses that text too and always passes includes=False
  - yara_x_compiler() returns a YARA-X compiler with includes switched off
  - clean_error() keeps only the line number and message of a YARA error
test_yara_includes.py checks that no other module calls yara.compile or
yara_x.Compiler directly.
"""
import re

INCLUDE_MESSAGE = "include directives are not allowed"

class IncludeNotAllowed(ValueError):
    pass

# strings, comments and regexes are blanked first, so the words they contain
# can't look like a directive (e.g. $a = "include \"x\"" is a plain string)
_SKIP = re.compile(r'''"(?:\\.|[^"\\\n])*"'''           # "text"
                   r"|//[^\n]*|/\*.*?(?:\*/|\Z)"          # comments
                   r"|(?:(?<==)|(?<=matches))\s*/(?:\\.|[^/\\\n])+/[is]*",   # /regex/
                   re.S)
_DIRECTIVE = re.compile(r'(?<![\w$#@!])include\s*""')

def has_include(text: str) -> bool:
    blanked = _SKIP.sub(lambda m: '""' if m.group().startswith('"') else " ", text or "")
    return bool(_DIRECTIVE.search(blanked))

def safe_compile(**kwargs):
    """yara.compile(source=...) without includes. Raises yara.SyntaxError
    with INCLUDE_MESSAGE for text that has an include directive."""
    import yara
    if "source" not in kwargs and "sources" not in kwargs:
        raise ValueError("safe_compile compiles rule text (source=...) only")
    texts = [kwargs["source"]] if "source" in kwargs else list(kwargs["sources"].values())
    if any(has_include(t) for t in texts):
        raise yara.SyntaxError(INCLUDE_MESSAGE)
    return yara.compile(includes=False, **kwargs)

def yara_x_compiler():
    """A yara_x.Compiler that refuses include statements."""
    import yara_x
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    return compiler

_LOCATION = re.compile(r"^.*?\((\d+)\):\s*")      # C:/some/file.yar(3): message

def clean_error(error) -> str:
    """The message of a YARA error, without any file name in front of it."""
    text = str(error).strip()
    if text.startswith("line "):
        return text
    return _LOCATION.sub(lambda m: f"line {m.group(1)}: ", text, count=1)
