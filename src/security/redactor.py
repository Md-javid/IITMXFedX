"""Centralized Secret, Credential, and PII Redaction Middleware.

All untrusted data retrieved from tools passes through this middleware BEFORE
reaching the LLM, reasoning traces, evidence store, or output approval packages.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from src.config import RedactionPolicyConfig


@dataclass
class RedactionResult:
    """Result of applying secret/PII redaction to a text or structure."""

    redacted_text: str
    total_redactions: int = 0
    counts_by_category: dict[str, int] = field(default_factory=dict)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class SecretPIIRedactor:
    """Regex + Shannon-entropy redactor for secrets, credentials, and PII."""

    # Ordered from highest specificity / multi-line blocks to general patterns
    _PRIVATE_KEY_RE = re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        re.MULTILINE,
    )
    _JWT_RE = re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
    )
    _CONN_STRING_RE = re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://"
        r"[^\s:@\"'`]+:[^\s@\"'`]+@[^\s\"'`]+",
        re.IGNORECASE,
    )
    _PROVIDER_KEY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
        ("API_KEY", re.compile(r"\bsk-(?:proj-|ant-api\d*-|live-|test-)?[A-Za-z0-9_-]{18,}\b")),
        ("API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
        ("API_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
        ("API_KEY", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b")),
        ("API_KEY", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{24,}\b")),
        ("API_KEY", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
        ("API_KEY", re.compile(r"\b(?:rk_live|rk_test|pk_live|whsec)_[0-9A-Za-z]{16,}\b")),
        ("API_KEY", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ]
    _BEARER_RE = re.compile(
        r"(?i)(\b(?:authorization\s*[:=]\s*)?bearer\s+)([A-Za-z0-9._~+/=-]{12,})"
    )
    _KV_SECRET_RE = re.compile(
        r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
        r"client[_-]?secret|private[_-]?key|password|passwd|pwd|db_pass|signing_secret|webhook_secret)"
        r"\s*[:=]\s*[\"']?)([^\"'\s,;}\]]{6,})([\"']?)"
    )
    _EMAIL_RE = re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    )
    _SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
    _PHONE_RE = re.compile(
        r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
    )
    _CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
    _IPV4_RE = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    )
    # Candidate tokens for entropy check (avoiding paths, URLs, pure hex hashes, UUIDs)
    _ENTROPY_TOKEN_RE = re.compile(
        r"(?<=[\s=:\"'(])([A-Za-z0-9+/_-]{20,128})(?=[\s\"',;)\]}]|$)"
    )
    _UUID_RE = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    _HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
    _SAFE_PATH_OR_ID_RE = re.compile(r"^(?:[a-z0-9]+[-_])+[a-z0-9]+$")

    def __init__(self, policy: RedactionPolicyConfig | None = None) -> None:
        self.policy = policy or RedactionPolicyConfig()

    def redact_text(self, text: str) -> RedactionResult:
        """Apply all configured secret and PII masks to a text string."""
        if not self.policy.enabled or not text:
            return RedactionResult(redacted_text=text)

        counts: dict[str, int] = {}
        current = text

        def _bump(category: str, n: int = 1) -> None:
            if n > 0:
                counts[category] = counts.get(category, 0) + n

        # 1. Private key blocks
        if self.policy.mask_private_keys:
            current, n = self._PRIVATE_KEY_RE.subn("[REDACTED:PRIVATE_KEY]", current)
            _bump("PRIVATE_KEY", n)

        # 2. Connection strings with embedded credentials
        if self.policy.mask_connection_strings:
            current, n = self._CONN_STRING_RE.subn("[REDACTED:CONN_STRING]", current)
            _bump("CONN_STRING", n)

        # 3. JWTs
        if self.policy.mask_api_keys_and_tokens:
            current, n = self._JWT_RE.subn("[REDACTED:JWT]", current)
            _bump("JWT", n)

            # 4. Known provider API keys
            for category, pattern in self._PROVIDER_KEY_PATTERNS:
                current, n = pattern.subn(f"[REDACTED:{category}]", current)
                _bump(category, n)

            # 5. Bearer tokens
            def _mask_bearer(match: re.Match[str]) -> str:
                if "[REDACTED:" in match.group(2):
                    return match.group(0)
                _bump("BEARER_TOKEN", 1)
                return f"{match.group(1)}[REDACTED:BEARER_TOKEN]"

            current = self._BEARER_RE.sub(_mask_bearer, current)

            # 6. Generic secret / password key-value pairs
            def _mask_kv(match: re.Match[str]) -> str:
                val = match.group(2)
                if val.startswith("[REDACTED:"):
                    return match.group(0)
                key_lower = match.group(1).lower()
                category = "PASSWORD" if any(k in key_lower for k in ("pass", "pwd")) else "SECRET"
                _bump(category, 1)
                return f"{match.group(1)}[REDACTED:{category}]{match.group(3)}"

            current = self._KV_SECRET_RE.sub(_mask_kv, current)

        # 7. Emails (preserve non-human GCP/cloud service account identifiers)
        if self.policy.mask_emails:
            def _mask_email(match: re.Match[str]) -> str:
                addr = match.group(0)
                if addr.lower().endswith(".iam.gserviceaccount.com"):
                    return addr
                _bump("EMAIL", 1)
                return "[REDACTED:EMAIL]"

            current = self._EMAIL_RE.sub(_mask_email, current)

        # 8. SSN / Gov IDs
        if self.policy.mask_ssn_gov_ids:
            current, n = self._SSN_RE.subn("[REDACTED:SSN]", current)
            _bump("SSN", n)

        # 9. Credit card numbers (Luhn validated)
        if self.policy.mask_credit_cards:
            def _mask_cc(match: re.Match[str]) -> str:
                raw = match.group(0)
                digits = re.sub(r"\D", "", raw)
                if _luhn_valid(digits):
                    _bump("CREDIT_CARD", 1)
                    return "[REDACTED:CREDIT_CARD]"
                return raw

            current = self._CC_CANDIDATE_RE.sub(_mask_cc, current)

        # 10. Phone numbers
        if self.policy.mask_phone_numbers:
            current, n = self._PHONE_RE.subn("[REDACTED:PHONE]", current)
            _bump("PHONE", n)

        # 11. IPv4 addresses
        if self.policy.mask_ip_addresses:
            def _mask_ip(match: re.Match[str]) -> str:
                ip = match.group(0)
                if self.policy.preserve_loopback_ips and ip.startswith("127."):
                    return ip
                _bump("IP_ADDR", 1)
                return "[REDACTED:IP_ADDR]"

            current = self._IPV4_RE.sub(_mask_ip, current)

        # 12. High-entropy secret detector (mixed character classes)
        if self.policy.entropy_detection_enabled:
            def _mask_entropy(match: re.Match[str]) -> str:
                token = match.group(1)
                if len(token) < self.policy.entropy_min_length:
                    return token
                if token.startswith("[REDACTED:") or "REDACTED" in token:
                    return token
                if self._UUID_RE.match(token) or self._HEX_HASH_RE.match(token):
                    return token
                if self._SAFE_PATH_OR_ID_RE.match(token):
                    return token
                if "/" in token and not token.endswith("=="):
                    # Avoid false positives on filesystem paths unless base64-like
                    if token.count("/") >= 2 and all(
                        seg.replace("-", "").replace("_", "").replace(".", "").isalnum()
                        for seg in token.split("/")
                        if seg
                    ):
                        return token
                has_upper = any(c.isupper() for c in token)
                has_lower = any(c.islower() for c in token)
                has_digit = any(c.isdigit() for c in token)
                if sum([has_upper, has_lower, has_digit]) < 3:
                    return token
                if _shannon_entropy(token) >= self.policy.entropy_threshold:
                    _bump("HIGH_ENTROPY_SECRET", 1)
                    return "[REDACTED:HIGH_ENTROPY_SECRET]"
                return token

            current = self._ENTROPY_TOKEN_RE.sub(_mask_entropy, current)

        total = sum(counts.values())
        return RedactionResult(
            redacted_text=current,
            total_redactions=total,
            counts_by_category=counts,
        )

    def redact_structure(self, data: Any) -> tuple[Any, int, dict[str, int]]:
        """Recursively redact strings inside nested dicts, lists, and tuples."""
        total = 0
        merged_counts: dict[str, int] = {}

        def _merge(counts: dict[str, int]) -> None:
            nonlocal total
            for k, v in counts.items():
                merged_counts[k] = merged_counts.get(k, 0) + v
                total += v

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                res = self.redact_text(node)
                _merge(res.counts_by_category)
                return res.redacted_text
            if isinstance(node, dict):
                return {k: _walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(v) for v in node]
            if isinstance(node, tuple):
                return tuple(_walk(v) for v in node)
            return node

        cleaned = _walk(data)
        return cleaned, total, merged_counts
