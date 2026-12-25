"""Shared text analysis: message templates, distinctive identifiers and name matching."""

from __future__ import annotations

import re

_TEMPLATE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F-]{22,27}\b"), "<uuid>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\b"), "<time>"),
    (re.compile(r"\b[0-9a-fA-F]{12,64}\b"), "<hex>"),
    (re.compile(r"(?<![A-Za-z_])\d+(?:\.\d+)?(?=(?:ms|s|m|h|%|MB|GB|MiB|GiB|KB|B)?\b)"), "<n>"),
)

_IDENTIFIER_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[_./:@-][A-Za-z0-9]+)+|[a-z]+[A-Z][A-Za-z0-9]+|[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+")

# Tokens that look distinctive but occur in unrelated changes and errors alike.
_COMMON_IDENTIFIERS = frozenset(
    """
    us-central1 us-east1 us-west1 europe-west1 asia-south1 asia-southeast1 end-to-end read-only
    dead-letter retry-after content-type user-agent application/json text/plain error_code status_code
    exit_code run_id batch_id request_id trace_id span_id job_id task_id event_id service_name rate-limit
    time-out follow-up up-to-date back-off non-zero n/a i/o and/or http/1.1 http/2 api_core google.api_core
    exceptions.forbidden config.yaml values.yaml main.tf readme.md permission_denied invalid_argument
    not_found resource_exhausted deadline_exceeded internal_error failed_precondition too-many-requests
    """.split()
)


def message_template(message: str) -> str:
    """Collapse variable parts so repeated errors group together."""
    out = message
    for pattern, token in _TEMPLATE_RULES:
        out = pattern.sub(token, out)
    return re.sub(r"\s+", " ", out).strip()[:300]


_SCOPED_NAME_RE = re.compile(r"(?:projects|regions|zones|locations|organizations|folders)/[^/\s\"']+", re.IGNORECASE)
_FILE_SUFFIX_RE = re.compile(r"\.(?:py|java|js|ts|tsx|go|rb|scala|kt|cs|sql|ya?ml|json|tf|toml|cfg|ini|sh|avsc|proto|txt|env)$")


def identifiers(text: str) -> set[str]:
    """Extract distinctive technical identifiers: field names, paths, roles, config keys, class names.

    Container names such as a project or region are dropped, because unrelated resources share them.
    """
    found: set[str] = set()
    for raw in _IDENTIFIER_RE.findall(_SCOPED_NAME_RE.sub(" ", text or "")):
        token = raw.strip("./:-@_").lower()
        pieces = {token}
        if not token.startswith("roles/"):
            pieces |= {p for p in re.split(r"[/:@]", token) if re.search(r"[_.-]", p)}
            pieces |= {p for p in re.split(r"[/:@.]", token) if "_" in p or "-" in p}
        for piece in list(pieces):
            stem = _FILE_SUFFIX_RE.sub("", piece)
            if stem != piece:
                pieces.add(stem.rsplit("/", 1)[-1])
        for camel in re.findall(r"[a-z]+[A-Z]\w+|[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+", raw):
            pieces.add(camel.lower())
        for piece in pieces:
            if len(piece) < 5 or piece in _COMMON_IDENTIFIERS or "redacted" in piece or "neutralized" in piece:
                continue
            if piece.endswith("gserviceaccount.com") and "@" not in piece:
                continue
            if re.fullmatch(r"[\d.:/_-]+", piece) or re.match(r"^\d{4}-\d{2}", piece):
                continue
            found.add(piece)
    return found


def product_versions(text: str) -> set[str]:
    """Names followed by a version, such as `tls 1.2` or `python 3.12`."""
    return {f"{name.lower()} {number}" for name, number in re.findall(r"\b([A-Za-z][A-Za-z+#-]{1,20})[ /]v?(\d+\.\d+(?:\.\d+)?)\b", text or "") if name.lower() not in {"http", "version", "at", "of", "to", "in", "than", "is", "and", "or"}}


def resource_name(path: str) -> str:
    """The resource itself, without the containers before it: `projects/p/instances/main-db` → `main-db`."""
    parts = re.sub(r"\s*\(.*\)$", "", path or "").rstrip("/").split("/")
    if len(parts) > 2 and re.fullmatch(r"v?\d+|latest", parts[-1]):  # …/secrets/db-password/versions/3
        parts = parts[:-2]
    return parts[-1].split(":")[-1]


def shared_identifiers(left: set[str], right: set[str]) -> set[str]:
    """Identifiers present on both sides, allowing one to embed the other (`allow-archive-db` and `archive-db`)."""
    shared = left & right
    for a in left:
        for b in right:
            short, long = (a, b) if len(a) <= len(b) else (b, a)
            if len(short) >= 6 and short != long and re.search(rf"(?<![a-z0-9]){re.escape(short)}(?![a-z0-9])", long):
                shared.add(short)
    return shared


def name_tokens(name: str) -> set[str]:
    """Split a service or resource name into comparable words."""
    generic = {
        "service", "svc", "job", "api", "app", "prod", "production", "the", "and", "worker", "server",
        "pipeline", "daily", "nightly", "hourly", "data", "system", "main", "core", "task", "dag", "etl",
        "loader", "gcp", "cloud", "platform", "staging", "dev", "test", "v1", "v2", "v3", "com", "iam",
        "gserviceaccount", "project", "processor", "handler", "manager", "batch", "stream", "streaming",
    }
    words = re.split(r"[^a-z0-9]+", re.sub(r"([a-z])([A-Z])", r"\1 \2", name or "").lower())
    return {w for w in words if len(w) >= 3 and w not in generic}


def mentions(name: str, text: str) -> bool:
    """True when the text names the service, allowing for separators (`order-api`, `order_api`, `orderApi`)."""
    if not name or len(name) < 3:
        return False
    parts = [re.escape(p) for p in re.split(r"[^A-Za-z0-9]+", name) if p]
    if not parts:
        return False
    return re.search(r"(?<![A-Za-z0-9])" + r"[^A-Za-z0-9]?".join(parts) + r"(?![A-Za-z0-9])", text or "", re.IGNORECASE) is not None


def similar_names(a: str, b: str) -> bool:
    """True when two component names refer to the same thing after removing generic words."""
    if not a or not b:
        return False
    if mentions(a, b) or mentions(b, a):
        return True
    ta, tb = name_tokens(a), name_tokens(b)
    if not ta or not tb:
        return False
    shared = ta & tb
    return len(shared) >= 2 or (shared == ta == tb)
