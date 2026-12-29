"""Mask secrets, tokens, credentials and personal data."""
import re

# A quoted value ends only at a clean closing quote. Anything else falls through to "the rest of the line",
# so a form nobody thought of hides too much rather than too little.
# "passwd: pwd= x": when the first word holds another name, everything up to the real value goes too.
# There is only one way to match the words in between, or long input would hang the backtracking.
_VALUE = (r"""((?:(?=[^\s&;,"']*(?i:password|passwd|pwd|token|secret|key)(?:\\*["'])?\s*[=:])"""
          r"""(?:[^\s&;,"'=:]*["']?\s*[=:]\s*(?!\s))+)?"""
          r"""(?!(?:[eE]?\\*["']|\$\w*\$)?\[MASKED|\d{4}-\d\d-\d\dT)(?:"""  # a log line's own time is not a value
          r"""(?P<esc>\\+["'])(?:(?!(?<!\\)(?P=esc)(?![\w'"\\]))(?:(?<=[=:])\s*\n|[^\n]))*(?:(?<!\\)(?P=esc))?"""  # \"x\" in a log line
          r"""|"(?:""|\\[^"\n]|[^"\\\n])*"(?![\w'"\\])|'(?:''|\\[^'\n]|[^'\\\n])*'(?![\w'"\\])"""  # \" or \' is ambiguous
          r"""|[eE]'(?s:\\.|''|[^'\\])*'(?:(?<![=:]')(?![\w'"\\])|(?:(?<=[=:])\s*\n|[^\n])*)"""  # these two may span lines
          r"""|\$(?P<dq>(?:[A-Za-z_]\w*)?)\$(?s:.*?)\$(?P=dq)\$(?:(?![^\s&;,])|(?:(?<=[=:])\s*\n|[^\n])*)"""
          r"""|(?:[eE]?["']|\$(?:[A-Za-z_]\w*)?\$)(?:(?<=[=:])\s*\n|[^\n])*"""  # E'..', $$..$$, anything unclosed
          r"""|[^\s&;,"']+))""")
# the names whose values are secret, also used for the fields of a JSON record
NAMES = {"password": r"password|passwd|pwd", "token": r"token", "key": r"api[_-]?key|(?:secret|access|private)[_-]?key|secret"}
# a log line's time and level; what follows them is the message
_STAMP = r"\d{4}-\d\d-\d\dT\S+ +\S+ +"
# a number that says it is an id or a quantity is not a phone number
_LABELLED = "".join(rf"(?<!(?<![A-Za-z]){word}[ =:#])(?<!(?<![A-Za-z]){word}[=:] )"
                    for word in ("id", "rows", "total", "count", "bytes", "size"))
# Order matters: whole blocks and URLs first, so later rules never see their insides.
# ponytail: pattern list only; a bare secret with no known prefix or "name=" gets through.
_RULES = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", ""),
    ("password", r"(://[^\s/:@]*:)(?!\[MASKED)[^\s/]+(?=@)", r"\1"),
    ("api_key", r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{10,}|AKIA[0-9A-Z]{8,})", ""),
    ("token", r"(\bBearer\s+)(?!\[MASKED)[A-Za-z0-9._~+/=-]+", r"\1"),
    ("token", r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+", ""),  # a JSON web token, named or not
    # "password=" ends one log line and the value is the message of the next
    ("password", rf"""((?:(?i:{'|'.join(NAMES.values())})(?:\\*["'])?[ \t]*[=:]|(?i:key)[ \t]*=)[ \t]*\n{_STAMP})(?!\[MASKED)[^\n]+""", r"\1"),
    ("password", rf"""((?i:{NAMES['password']})(?:\\*["'])?\s*[=:]\s*)""" + _VALUE, r"\1"),
    ("token", rf"""((?i:{NAMES['token']})(?:\\*["'])?\s*[=:]\s*)""" + _VALUE, r"\1"),
    # a bare "key:" is left alone: "primary key: customer_id" names a column
    ("key", rf"""((?i:key)\s*=\s*|(?i:{NAMES['key']})(?:\\*["'])?\s*[=:]\s*)""" + _VALUE, r"\1"),
    ("email", r"[\w.+-]+(@[\w-]+(?:\.[\w-]+)+)?", ""),
    # a leading + or a 3-3-4 layout; timestamps and plain numbers have neither
    ("phone", r"(?<![\w:.+-])(?:\+\d[\d ()-]{7,}\d|(?:\(\d{3}\) ?|\d{3}[-.])\d{3}[-.]\d{4})(?![\w-])", ""),
    # ten digits starting 6 to 9, the Indian mobile layout. An unlabelled count or id of that shape is hidden too.
    ("phone", rf"(?<![\w.:+-]){_LABELLED}[6-9]\d{{9}}(?![\w-]|\.\d)", ""),
    # a lone letters-and-digits word on the line after a masked secret is taken as its second half
    # ponytail: a secret split in the middle of a line, or before a line holding other words, gets through
    ("token", rf"""(\[MASKED:(?:api_key|token|password|key)\][ \t"']*\n(?:{_STAMP})?[ \t]*)(?=[\w+/=-]*\d)(?=[\w+/=-]*[A-Za-z])"""
              r"""[\w+/=-]{6,}(?=[ \t]*(?:$|\n|["';]|\*/))""", r"\1"),
]


def _keep_quotes(kind):
    def new(match):  # the delimiters stay, or the SQL no longer parses
        opening = re.match(r"""[eE]?["']|\$\w*\$""", match["lit"]).group()
        return f"{match[1]}{opening}[MASKED:{kind}]{opening.lstrip('eE')}"
    return new


def _closed_up(kind):
    """A value found on the line after its name joins it; the line breaks follow, so line numbers hold."""
    def new(match):
        name, breaks = match[1], match[1].count("\n")
        return f"{name.rstrip() if breaks else name}[MASKED:{kind}]" + "\n" * breaks
    return new


_SCHEME = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")
_SCHEME_START = re.compile(r"\b[A-Za-z]")


def mask(text, counts=None, code=False):
    """Replace sensitive parts of text with [MASKED:<kind>], adding to counts[kind]."""
    for kind, pattern, keep in _RULES:
        new = _closed_up(kind) if _VALUE in pattern else f"{keep}[MASKED:{kind}]"
        if code and _VALUE in pattern:  # in SQL, "a_key = b.a_key" is a join; only a quoted literal is a secret
            pattern = pattern.replace(_VALUE, rf"""(?![eE]?["']\[MASKED|\$\w*\$\[MASKED)(?P<lit>(?s:{SQL_LITERAL})(?:(?![\w'"\\])|[^\n]*)|(?:[eE]?["']|\$(?:[A-Za-z_]\w*)?\$)[^\n]*)""")
            new = _keep_quotes(kind)
        if kind == "email":  # matches a whole run even with no "@" after it, so a long run is not read over and over
            found = []
            text = re.sub(pattern, lambda hit: (found.append(1) or "[MASKED:email]") if hit[1] else hit[0], text)
            n = len(found)
        elif pattern.startswith("(://"):  # a password in a link: found at "://", then the scheme is looked for behind
            found = []

            def link(hit):
                start = hit.start()
                while start and hit.string[start - 1] in _SCHEME:
                    start -= 1
                if not _SCHEME_START.search(hit.string, start, hit.start()):
                    return hit[0]
                found.append(1)
                return f"{hit[1]}[MASKED:password]"

            text = re.sub(pattern, link, text)
            n = len(found)
        else:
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
