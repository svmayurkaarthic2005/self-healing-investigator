"""Mask secrets, tokens, credentials and personal data."""
import re

_VALUE = r"""(?!\[MASKED)("(?:""|[^"\n])*"|'(?:''|[^'\n])*'|[^\s&;,"']+)"""
_QUOTED = r"""(?P<q>["'])(?!\[MASKED)(?:(?P=q){2}|(?!(?P=q))[^\n])*(?P=q)"""
# the names whose values are secret, also used for the fields of a JSON record
NAMES = {"password": r"password|passwd|pwd", "token": r"token", "key": r"api[_-]?key|secret"}
# Order matters: whole blocks and URLs first, so later rules never see their insides.
# ponytail: pattern list only; a bare secret with no known prefix or "name=" gets through.
_RULES = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", ""),
    ("password", r"(\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*:)(?!\[MASKED)[^\s/]+(?=@)", r"\1"),
    ("api_key", r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{10,}|AKIA[0-9A-Z]{8,})", ""),
    ("token", r"(\bBearer\s+)(?!\[MASKED)[A-Za-z0-9._~+/=-]+", r"\1"),
    ("password", rf"""((?i:{NAMES['password']})["']?\s*[=:]\s*)""" + _VALUE, r"\1"),
    ("token", rf"""((?i:{NAMES['token']})["']?\s*[=:]\s*)""" + _VALUE, r"\1"),
    # a bare "key:" is left alone: "primary key: customer_id" names a column
    ("key", rf"""((?i:key)\s*=\s*|(?i:{NAMES['key']})["']?\s*[=:]\s*)""" + _VALUE, r"\1"),
    ("email", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", ""),
    # a leading + or a 3-3-4 layout; timestamps and plain numbers have neither
    ("phone", r"(?<![\w:.+-])(?:\+\d[\d ()-]{7,}\d|(?:\(\d{3}\) ?|\d{3}[-.])\d{3}[-.]\d{4})(?![\w-])", ""),
]


def mask(text, counts=None, code=False):
    """Replace sensitive parts of text with [MASKED:<kind>], adding to counts[kind]."""
    for kind, pattern, keep in _RULES:
        new = f"{keep}[MASKED:{kind}]"
        if code and _VALUE in pattern:  # in SQL, "a_key = b.a_key" is a join; only a quoted literal is a secret
            pattern = pattern.replace(_VALUE, _QUOTED)
            new = rf"{keep}\g<q>[MASKED:{kind}]\g<q>"  # the quotes stay, or the SQL no longer parses
        text, n = re.subn(pattern, new, text)
        if n and counts is not None:
            counts[kind] = counts.get(kind, 0) + n
    return text


# whichever opens first wins, so "--" inside a literal is text and a quote inside a comment is comment
SQL_LITERAL = (r"""(?<![\w$])[eE]'(?:\\.|''|[^'\\])*'"""  # E'a\'b'
               r"""|\$(?P<tag>(?:[A-Za-z_]\w*)?)\$.*?\$(?P=tag)\$"""  # $$a$$, $x$a$x$
               r"""|'(?:[^']|'')*'|"(?:[^"]|"")*\"""")
SQL_COMMENT = r"--[^\n]*|/\*.*?(?:\*/|\Z)"


def mask_sql(text, counts=None):
    """SQL: in code only a quoted value is a secret; comments and the inside of a literal get every rule."""
    def inside(match):
        part = match.group()
        if part.startswith(("--", "/*")):
            return mask(part, counts)
        edge = len(part) - len(part.lstrip("eE"))  # keep the E prefix and both quotes
        return part[:edge + 1] + mask(part[edge + 1:-1], counts) + part[-1]

    return re.sub(rf"{SQL_LITERAL}|{SQL_COMMENT}", inside, mask(text, counts, code=True), flags=re.S)
