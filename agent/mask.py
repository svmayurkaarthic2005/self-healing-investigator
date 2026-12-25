"""Mask secrets, tokens, credentials and personal data."""
import re

# A quoted value ends only at a clean closing quote. Anything else falls through to "the rest of the line",
# so a form nobody thought of hides too much rather than too little.
# "passwd: pwd= x": when the first word holds another name, everything up to the real value goes too.
# There is only one way to match the words in between, or long input would hang the backtracking.
_VALUE = (r"""((?:(?=[^\s&;,"']*(?i:password|passwd|pwd|token|secret|key)(?:\\*["'])?\s*[=:])"""
          r"""(?:[^\s&;,"'=:]*["']?\s*[=:]\s*(?!\s))+)?"""
          r"""(?!(?:[eE]?\\*["']|\$\w*\$)?\[MASKED)(?:"""
          r"""(?P<esc>\\+["'])(?:(?!(?<!\\)(?P=esc)(?![\w'"\\]))(?:(?<=[=:])\s*\n|[^\n]))*(?:(?<!\\)(?P=esc))?"""  # \"x\" in a log line
          r"""|"(?:""|\\[^"\n]|[^"\\\n])*"(?![\w'"\\])|'(?:''|\\[^'\n]|[^'\\\n])*'(?![\w'"\\])"""  # \" or \' is ambiguous
          r"""|[eE]'(?s:\\.|''|[^'\\])*'(?:(?<![=:]')(?![\w'"\\])|(?:(?<=[=:])\s*\n|[^\n])*)"""  # these two may span lines
          r"""|\$(?P<dq>(?:[A-Za-z_]\w*)?)\$(?s:.*?)\$(?P=dq)\$(?:(?![^\s&;,])|(?:(?<=[=:])\s*\n|[^\n])*)"""
          r"""|(?:[eE]?["']|\$(?:[A-Za-z_]\w*)?\$)(?:(?<=[=:])\s*\n|[^\n])*"""  # E'..', $$..$$, anything unclosed
          r"""|[^\s&;,"']+))""")
# the names whose values are secret, also used for the fields of a JSON record
NAMES = {"password": r"password|passwd|pwd", "token": r"token", "key": r"api[_-]?key|(?:secret|access|private)[_-]?key|secret"}
# Order matters: whole blocks and URLs first, so later rules never see their insides.
# ponytail: pattern list only; a bare secret with no known prefix or "name=" gets through.
_RULES = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", ""),
    ("password", r"(\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*:)(?!\[MASKED)[^\s/]+(?=@)", r"\1"),
    ("api_key", r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{10,}|AKIA[0-9A-Z]{8,})", ""),
    ("token", r"(\bBearer\s+)(?!\[MASKED)[A-Za-z0-9._~+/=-]+", r"\1"),
    ("password", rf"""((?i:{NAMES['password']})(?:\\*["'])?\s*[=:]\s*)""" + _VALUE, r"\1"),
    ("token", rf"""((?i:{NAMES['token']})(?:\\*["'])?\s*[=:]\s*)""" + _VALUE, r"\1"),
    # a bare "key:" is left alone: "primary key: customer_id" names a column
    ("key", rf"""((?i:key)\s*=\s*|(?i:{NAMES['key']})(?:\\*["'])?\s*[=:]\s*)""" + _VALUE, r"\1"),
    ("email", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", ""),
    # a leading + or a 3-3-4 layout; timestamps and plain numbers have neither
    ("phone", r"(?<![\w:.+-])(?:\+\d[\d ()-]{7,}\d|(?:\(\d{3}\) ?|\d{3}[-.])\d{3}[-.]\d{4})(?![\w-])", ""),
]


def _keep_quotes(kind):
    def new(match):  # the delimiters stay, or the SQL no longer parses
        opening = re.match(r"""[eE]?["']|\$\w*\$""", match["lit"]).group()
        return f"{match[1]}{opening}[MASKED:{kind}]{opening.lstrip('eE')}"
    return new


def mask(text, counts=None, code=False):
    """Replace sensitive parts of text with [MASKED:<kind>], adding to counts[kind]."""
    for kind, pattern, keep in _RULES:
        new = f"{keep}[MASKED:{kind}]"
        if code and _VALUE in pattern:  # in SQL, "a_key = b.a_key" is a join; only a quoted literal is a secret
            pattern = pattern.replace(_VALUE, rf"""(?![eE]?["']\[MASKED|\$\w*\$\[MASKED)(?P<lit>(?s:{SQL_LITERAL})(?:(?![\w'"\\])|[^\n]*)|(?:[eE]?["']|\$(?:[A-Za-z_]\w*)?\$)[^\n]*)""")
            new = _keep_quotes(kind)
        text, n = re.subn(pattern, new, text)
        if n and counts is not None:
            counts[kind] = counts.get(kind, 0) + n
    return text


# whichever opens first wins, so "--" inside a literal is text and a quote inside a comment is comment
SQL_LITERAL = (r"""(?<![\w$])[eE]'(?:\\.|''|[^'\\])*'"""  # E'a\'b'
               r"""|\$(?P<tag>(?:[A-Za-z_]\w*)?)\$.*?\$(?P=tag)\$"""  # $$a$$, $x$a$x$
               r"""|'(?:[^']|'')*'|"(?:[^"]|"")*\"""")
SQL_COMMENT = r"--[^\n]*|/\*.*?(?:\*/|\Z)"


def nested_comment(sql):
    found = re.finditer(rf"{SQL_LITERAL}|{SQL_COMMENT}", sql, flags=re.S)
    return any(m.group().startswith("/*") and "/*" in m.group()[2:] for m in found)


def mask_sql(text, counts=None):
    """SQL: in code only a quoted value is a secret; comments and the inside of a literal get every rule."""
    def inside(match):
        part = match.group()
        if part.startswith(("--", "/*")):
            return mask(part, counts)
        edge = len(part) - len(part.lstrip("eE"))  # keep the E prefix and both quotes
        return part[:edge + 1] + mask(part[edge + 1:-1], counts) + part[-1]

    if nested_comment(text):  # mask everything as prose, even if the replay then fails
        return mask(mask(text, counts, code=True), counts)
    text = re.sub(rf"{SQL_LITERAL}|{SQL_COMMENT}", inside, mask(text, counts, code=True), flags=re.S)
    if not re.search(r"\$\w*\$|[eE]'", text):  # without these, both readings below find the same comments
        return text
    # read again knowing only '..' and "..": "/*" or "--" inside $$..$$ then opens a comment, and is masked as prose too
    plain = r"""'(?:[^']|'')*'|"(?:[^"]|"")*\""""
    return re.sub(rf"({plain})|{SQL_COMMENT}", lambda m: m[1] or mask(m[0], counts), text, flags=re.S)
