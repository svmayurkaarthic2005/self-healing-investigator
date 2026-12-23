"""Mask secrets, tokens, credentials and personal data."""
import re

_VALUE = r"""(?!\[MASKED)("[^"\n]*"|'[^'\n]*'|[^\s&;,"']+)"""
_QUOTED = r"""("[^"\n]*"|'(?!\[MASKED)[^'\n]*')"""
# Order matters: whole blocks and URLs first, so later rules never see their insides.
# ponytail: pattern list only; a bare secret with no known prefix or "name=" gets through.
_RULES = [
    ("private_key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", ""),
    ("password", r"(\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*:)(?!\[MASKED)[^\s/]+(?=@)", r"\1"),
    ("api_key", r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{10,}|AKIA[0-9A-Z]{8,})", ""),
    ("token", r"(\bBearer\s+)(?!\[MASKED)[A-Za-z0-9._~+/=-]+", r"\1"),
    ("password", r"((?i:password|passwd|pwd)\s*=\s*)" + _VALUE, r"\1"),
    ("token", r"((?i:token)\s*=\s*)" + _VALUE, r"\1"),
    ("key", r"((?i:key)\s*=\s*)" + _VALUE, r"\1"),
    ("email", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", ""),
    # a leading + or a 3-3-4 layout; timestamps and plain numbers have neither
    ("phone", r"(?<![\w:.+-])(?:\+\d[\d ()-]{7,}\d|(?:\(\d{3}\) ?|\d{3}[-.])\d{3}[-.]\d{4})(?![\w-])", ""),
]


def mask(text, counts=None, code=False):
    """Replace sensitive parts of text with [MASKED:<kind>], adding to counts[kind]."""
    for kind, pattern, keep in _RULES:
        if code:  # in SQL, "a_key = b.a_key" is a join; only a quoted literal is a secret
            pattern = pattern.replace(_VALUE, _QUOTED)
        text, n = re.subn(pattern, f"{keep}[MASKED:{kind}]", text)
        if n and counts is not None:
            counts[kind] = counts.get(kind, 0) + n
    return text
