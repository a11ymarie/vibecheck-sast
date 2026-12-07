"""Masks secrets in findings: the one step every finding passes through before anything is written.

Each check copies a line of the app's code into its finding, and any of those lines can hold a
secret, whatever the check was looking for. So masking happens here, once, for all of them,
instead of being left to each check. When in doubt it masks: a report that hides a harmless
string is still useful, and one that leaks a password isn't.
"""
from __future__ import annotations

import re

from .model import Finding
from .secrets import DETECTORS, Detector

MASK = "…[redacted]"
MAX_SNIPPET = 160
MAX_LINE = 4000          # minified lines can be megabytes long; only the start is ever shown
MIN_KNOWN = 6            # don't blank out every "a" in a file because a secret was "a"

# Findings about hard-coded credentials: every string in the flagged code may be the secret.
CREDENTIAL_CWE = re.compile(r"CWE-(?:259|321|547|798)\b")
# [^\\], not ".": if a backslash could match both ways, a crafted line could hang the scan.
STRING = re.compile(r"""(['"`])((?:\\.|(?!\1)[^\\])*)\1""", re.S)
# A quoted value next to a secret-looking name: password = '...', process.env.JWT_SECRET || '...'.
# Looser than the detectors on purpose: this decides what to hide, not what to report.
NAMED = re.compile(
    r"""(?i)(?:secret|passw(?:or)?d|passwd|pwd|token|api[_-]?key|private[_-]?key|credential|salt)"""
    r"""[\w.\-]*['"\]]{0,2}\s*(?:[!=]==?|[:=]|\|\||\?\?)\s*(['"`])((?:\\.|(?!\1)[^\\])+)\1""")
# A key written on one line keeps its body after the header, so hide the rest of the line too.
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.*", re.S)


def _hide_named(m: re.Match) -> str:
    value = m.group(2)
    # Not a literal: '${password}', or the gap between quotes in "... = '" + password + "'".
    if MASK in value or re.fullmatch(r"\$\{[^}]*\}", value) or value[0] in "'\"`":
        return m.group(0)
    return m.group(0)[:m.start(2) - m.start(0)] + MASK + m.group(1)


def _hide_detected(text: str, detectors: list[Detector]) -> str:
    for d in detectors:
        for m in list(d.pattern.finditer(text)):
            value = (m.group(d.group) if d.group and m.lastindex else None) or m.group(0)
            if value and MASK not in value:
                text = text.replace(value, MASK)
    return text


def _is_credential(f: Finding) -> bool:
    return f.source in ("custom", "community", "review") and \
        (f.kind == "rotate" or bool(CREDENTIAL_CWE.search(f.cwe or "")))


def _known_secrets(findings: list[Finding]) -> dict[str, set[str]]:
    """File -> secret values its findings point at, so other findings there don't repeat them."""
    known: dict[str, set[str]] = {}
    for f in findings:
        if f.source == "secrets":
            values = [f.match_text.split(":", 1)[-1]]
        elif _is_credential(f):
            values = [m.group(2) for m in STRING.finditer(f.match_text)]
        else:
            continue
        # A snippet is one line, so a value that spans lines has to be matched line by line.
        parts = {p.strip() for v in values for p in v.splitlines()}
        known.setdefault(f.path or "", set()).update(p for p in parts if len(p) >= MIN_KNOWN)
    return known


def redact(findings: list[Finding], extra: list[Detector] | None = None) -> None:
    """Mask secrets in every finding's snippet and message, then shorten the snippet.

    The order matters: shortening first could cut a secret in half, and half a secret no longer
    matches anything. Ids come from match_text, so masking doesn't change them.
    """
    detectors = [*(extra or []), *DETECTORS]
    known = _known_secrets(findings)

    for f in findings:
        if f.source == "deps":
            continue
        values = sorted(known.get(f.path or "", ()), key=len, reverse=True)

        def clean(text: str) -> str:
            text = PRIVATE_KEY.sub(MASK, text)
            for v in values:
                text = text.replace(v, MASK)
            return NAMED.sub(_hide_named, _hide_detected(text, detectors))

        snippet = f.snippet[:MAX_LINE]
        if _is_credential(f):
            snippet = STRING.sub(lambda m: m.group(1) + MASK + m.group(1), snippet)
        f.snippet = clean(snippet)[:MAX_SNIPPET]
        # vibecheck's own messages are fixed text. Other rules' messages can quote the code.
        if f.source in ("community", "review") or f.extra.get("project_rule"):
            f.message = clean(f.message)
