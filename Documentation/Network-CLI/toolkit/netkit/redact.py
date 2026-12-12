"""Best-effort redaction of secrets in configuration text shown to people.

Redaction is for display and review only. It is pattern based and cannot
recognise every secret format, so treat redacted output as still sensitive.
Stored backups are never redacted: a redacted file cannot restore a device.
"""
from __future__ import annotations

import re

MASK = "<redacted>"
# Everything after a secret keyword is masked to the end of the line. Formats such as
# "pre-shared-key ascii-text VALUE" put the secret several tokens later, so masking a
# single token would leak it; losing trailing non-secret words is the safer error.
_KEYWORD = re.compile(
    r"(?i)(\b(?:password|passphrase|secret|key-string|pre-shared-key|psk|community|token|"
    r"private-key|auth(?:entication)?-key|key)\b[ \t]+(?:[0-9][ \t]+)?)(\S.*)$")
_ASSIGN = re.compile(r"(?i)(\b(?:password|passphrase|secret|psk|token|private_?key|api_?key)\b\s*[=:]\s*)(\S.*)$")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]+-----")


def redact_line(line: str) -> str:
    line = _KEYWORD.sub(lambda m: m.group(1) + MASK, line)
    return _ASSIGN.sub(lambda m: m.group(1) + MASK, line)


def redact_lines(lines: list[str]) -> list[str]:
    out, in_pem = [], False
    for line in lines:
        if in_pem:
            if _PEM_END.search(line):
                in_pem = False
            continue
        if _PEM_BEGIN.search(line):
            in_pem = not _PEM_END.search(line)
            out.append(MASK + " (PEM block)")
            continue
        out.append(redact_line(line))
    return out
