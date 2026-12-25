"""Protections applied to every request, before any route runs."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import threading
import time
import uuid
from typing import Any
from urllib.parse import urlsplit

from src.service.auth import ApiKeys
from src.service.gate import Identity
from src.service.observability import RequestMetrics
from src.service.settings import ServiceSettings

log = logging.getLogger("incident.http")
LOCAL = Identity("local-user", "admin", "unauthenticated_local")
_OPEN = {"/", "/healthz", "/readyz", "/api/health", "/docs", "/openapi.json", "/favicon.ico"}
_HEADERS = [(b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"SAMEORIGIN"), (b"referrer-policy", b"no-referrer"), (b"cache-control", b"no-store")]


def is_loopback(host: str) -> bool:
    name = host.strip("[]").lower()
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


class RateLimiter:
    """Token bucket per caller, kept in memory. Behind several instances, also limit at the load balancer."""

    def __init__(self, per_minute: int) -> None:
        self.rate, self.capacity = per_minute / 60.0, float(max(1, per_minute // 4))
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def wait_seconds(self, caller: str) -> float:
        """0 when the request may proceed, otherwise the time until it may."""
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > 10_000:
                self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < 120}
            tokens, last = self._buckets.get(caller, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            allowed = tokens >= 1
            self._buckets[caller] = (tokens - 1 if allowed else tokens, now)
            return 0.0 if allowed else (1 - tokens) / self.rate


class Refused(Exception):
    def __init__(self, status: int, message: str, headers: list[tuple[bytes, bytes]] | None = None) -> None:
        super().__init__(message)
        self.status, self.headers = status, headers or []


class Protection:
    """Authentication, host and origin checks, rate and size limits, response headers, metrics and access log."""

    def __init__(self, app: Any, *, settings: ServiceSettings, keys: ApiKeys, metrics: RequestMetrics) -> None:
        self.app, self.settings, self.keys, self.metrics = app, settings, keys, metrics
        self.limiter = RateLimiter(settings.requests_per_minute)

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        given = headers.get("x-request-id", "")
        request_id = given if re.fullmatch(r"[\w.-]{8,64}", given) else uuid.uuid4().hex
        started, status = time.perf_counter(), 0
        state = scope.setdefault("state", {})
        state["request_id"] = request_id

        async def respond(message: dict) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                present = {k.lower() for k, _ in message.get("headers", [])}
                message = {**message, "headers": [*message.get("headers", []), *[h for h in _HEADERS if h[0] not in present], (b"x-request-id", request_id.encode())]}
            await send(message)

        try:
            state["identity"] = self._admit(scope, headers)
            receive = await self._limited_body(headers, receive)
            await self.app(scope, receive, respond)
        except Refused as exc:
            await self._reply(respond, exc.status, str(exc), exc.headers)
        except Exception:
            log.exception("request failed", extra={"request_id": request_id})
            if status == 0:
                await self._reply(respond, 500, "Internal error. Quote the request id when reporting it.")
        finally:
            seconds = time.perf_counter() - started
            route = getattr(scope.get("route"), "path", None) or ("refused" if status in {401, 403, 413, 421, 429} else "unmatched")
            self.metrics.observe(scope["method"], route, status, seconds)
            identity = state.get("identity")
            log.info("request", extra={"request_id": request_id, "method": scope["method"], "route": route, "status": status, "duration_ms": round(seconds * 1000, 1), "actor": identity.name if identity else ""})

    # ------------------------------------------------------------------ checks

    def _admit(self, scope: dict, headers: dict[str, str]) -> Identity | None:
        path, client = scope["path"], (scope.get("client") or ("unknown", 0))[0]
        host = headers.get("host", "")
        name = (urlsplit(f"//{host}").hostname or "").lower()
        secured = self.keys.configured()
        if self.settings.allowed_hosts and name not in self.settings.allowed_hosts and path not in {"/healthz", "/readyz"}:
            raise Refused(421, "This host name is not served here.")
        if not secured:
            # No keys: usable from this machine only. The host check also stops DNS rebinding from a web page.
            if not is_loopback((scope.get("server") or ("", 0))[0] or "") or not is_loopback(name):
                raise Refused(403, "No API keys are configured, so this service only answers on the local machine.")
        origin = headers.get("origin")
        if origin and origin != "null" and urlsplit(origin).netloc.lower() != host.lower() or origin == "null":
            raise Refused(403, "Requests from other web sites are not accepted.")
        if path in _OPEN:
            return None if secured else LOCAL
        identity = LOCAL if not secured else self._identify(headers, client)
        if wait := self.limiter.wait_seconds(identity.name if secured else client):
            raise Refused(429, "Too many requests.", [(b"retry-after", str(int(wait) + 1).encode())])
        return identity

    def _identify(self, headers: dict[str, str], client: str) -> Identity:
        scheme, _, token = headers.get("authorization", "").partition(" ")
        identity = self.keys.authenticate(token) if scheme.lower() == "bearer" else None
        if identity is None:
            if wait := self.limiter.wait_seconds(f"failed:{client}"):
                raise Refused(429, "Too many failed attempts.", [(b"retry-after", str(int(wait) + 1).encode())])
            raise Refused(401, "A valid API key is needed: Authorization: Bearer <key>.", [(b"www-authenticate", b"Bearer")])
        return identity

    async def _limited_body(self, headers: dict[str, str], receive: Any) -> Any:
        """Read the body up to the limit, whatever the declared length says, and hand it on."""
        limit = self.settings.max_body_bytes
        declared = headers.get("content-length", "0")
        if declared.isdigit() and int(declared) > limit:
            raise Refused(413, f"The request is larger than {limit} bytes.")
        messages, size = [], 0
        while True:
            message = await receive()
            messages.append(message)
            size += len(message.get("body", b""))
            if size > limit:
                raise Refused(413, f"The request is larger than {limit} bytes.")
            if message["type"] != "http.request" or not message.get("more_body"):
                break

        async def replay() -> dict:
            return messages.pop(0) if messages else await receive()

        return replay

    @staticmethod
    async def _reply(send: Any, status: int, message: str, headers: list[tuple[bytes, bytes]] | None = None) -> None:
        body = json.dumps({"detail": message}).encode()
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()), *(headers or [])]})
        await send({"type": "http.response.body", "body": body})
