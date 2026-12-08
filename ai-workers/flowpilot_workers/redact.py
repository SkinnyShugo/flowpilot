# Ported from the Sentry Autofix Pipeline module (sentry_autofix/redact.py);
# Sentry token formats updated per docs.sentry.io/security-legal-pii/security/token-formats/.
"""Redact secrets and PII from issue context before it reaches any LLM
(POPIA / GDPR data minimisation). Deterministic, offline, stdlib only.

Strategy: (1) drop values under sensitive keys, (2) regex-scrub free text,
(3) report counts (never the matched values) for the audit log."""
from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, Tuple

SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "password", "passwd",
    "secret", "token", "access_token", "refresh_token", "api_key", "apikey", "client_secret",
    "private_key", "ip_address", "email", "username", "phone", "id_number", "ssn",
}

_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    # Sentry: sntryu_/sntrys_/sntryc_/sntryh_ (+ reserved sntrya_/sntryi_), verified against docs.sentry.io
    ("token", re.compile(r"\bsntry[uschai]_[A-Za-z0-9+/=_\-]{20,}")),
    ("token", re.compile(r"\b(?:ghp_|gho_|ghs_|ghu_|ghr_|github_pat_|xox[baprs]-|sk-|xai-|AKIA|ASIA)[A-Za-z0-9_\-]{8,}")),
    ("url_credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")),
    ("kv_secret", re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token|access[_-]?key)(\s*[=:]\s*)(['\"]?)[^\s'\",;&]{4,}\3")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]
_LONG_DIGITS = re.compile(r"\b\d{13,19}\b")  # PAN candidates (Luhn) and 13-digit SA ID numbers (Luhn)


def _luhn(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


class Redactor:
    def __init__(self) -> None:
        self.counts: Counter = Counter()

    def text(self, s: str) -> str:
        for name, pat in _PATTERNS:
            if name == "kv_secret":
                s, n = pat.subn(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", s)
            elif name == "url_credentials":
                s, n = pat.subn(lambda m: f"{m.group(1)}[REDACTED]@", s)
            else:
                s, n = pat.subn(f"[REDACTED:{name}]", s)
            self.counts[name] += n

        def _digits(m: "re.Match[str]") -> str:
            v = m.group(0)
            if _luhn(v):
                self.counts["id_or_card_number"] += 1
                return "[REDACTED:id_or_card_number]"
            return v

        return _LONG_DIGITS.sub(_digits, s)

    def value(self, v: Any, key: str = "") -> Any:
        if key.lower() in SENSITIVE_KEYS and v not in (None, "", [], {}):
            self.counts["sensitive_key"] += 1
            return "[REDACTED]"
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, dict):
            return {k: self.value(x, str(k)) for k, x in v.items()}
        if isinstance(v, list):
            return [self.value(x, key) for x in v]
        return v


def redact_json(obj: Any) -> Tuple[Any, Dict[str, int]]:
    """Return (redacted deep copy, {category: count}) for any JSON-like value."""
    r = Redactor()
    out = r.value(obj)
    return out, dict(r.counts)
