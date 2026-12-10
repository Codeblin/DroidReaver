"""Redaction of secrets and personal data before text leaves for a model provider.

Applied by :class:`~droidreaver.assessment.llm.AccountedModel` to every message
it sends, so no agent code path can skip it. Patterns favor recall over
precision: a redacted false positive costs the model a little context, a missed
secret is sent to a third party.

Evidence on disk is never rewritten; only the outgoing copy is redacted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private-key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("url-credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")),
    (
        "assigned-secret",
        re.compile(
            r"""(?ix)
            \b([a-z0-9_.-]*(?:api[_-]?key|secret|passw(?:or)?d|access[_-]?token|auth[_-]?token|client[_-]?secret)
               [a-z0-9_.-]*)
            (["']?\s*[:=]\s*["']?)
            ([^\s"'<>,;]{8,})
            """
        ),
    ),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


@dataclass(frozen=True)
class Redaction:
    text: str
    counts: dict[str, int]

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact(text: str) -> Redaction:
    counts: dict[str, int] = {}
    for kind, pattern in _PATTERNS:
        placeholder = f"[REDACTED:{kind}]"

        def sub(m: re.Match[str], kind: str = kind, placeholder: str = placeholder) -> str:
            counts[kind] = counts.get(kind, 0) + 1
            if kind == "assigned-secret":
                return m.group(1) + m.group(2) + placeholder
            if kind == "url-credentials":
                return m.group(1) + placeholder + "@"
            return placeholder

        text = pattern.sub(sub, text)
    return Redaction(text, counts)
