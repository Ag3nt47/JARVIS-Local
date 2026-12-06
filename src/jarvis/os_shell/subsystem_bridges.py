"""Bounded, reconnect-capable subsystem bridges for Angerona, Consilium, and Cicero."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import re
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, Self, TypeVar
from urllib.parse import parse_qs, urlsplit

import httpx

from ..angerona import AngeronaAdapter
from ..audit import AuditLog
from ..privacy import redact_sensitive_text
from ..services import ApprovalService
from .guardrails import GuardrailBoundary, GuardrailError

T = TypeVar("T")

OverflowPolicy = Literal["drop_oldest", "reject"]

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,126}[A-Za-z0-9])?$")
_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:api_?key|credential|passphrase|password|private_?key|secret|token)(?:$|_)",
    re.IGNORECASE,
)


class SubsystemBridgeError(RuntimeError):
    """Base failure raised by subsystem bridges."""


class BridgeDisabledError(SubsystemBridgeError):
    """Raised when a bridge operation is attempted while disabled."""


class BridgeBackpressureError(SubsystemBridgeError):
    """Raised when a bridge buffer or in-flight capacity limit is saturated."""


class BridgeConnectionError(SubsystemBridgeError):
    """Raised when a subsystem endpoint is unreachable or its circuit breaker is open."""


class BridgeApprovalError(SubsystemBridgeError):
    """Raised when an approval, confirmation channel, or security boundary fails."""


def _require_positive_int(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _require_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"{label} must be a bounded alphanumeric identifier")
    return value


def _contains_secret_field(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and _SECRET_KEY_RE.search(key):
                return True
            if _contains_secret_field(item):
                return True
    elif isinstance(value, (list, tuple)):
        return any(_contains_secret_field(item) for item in value)
    return False


def _validate_parameters(
    parameters: Mapping[str, Any], *, max_bytes: int = 16_384
) -> dict[str, Any]:
    if not isinstance(parameters, Mapping):
        raise TypeError("parameters must be a JSON object")
    normalized = dict(parameters)
    if _contains_secret_field(normalized):
        raise BridgeApprovalError("Bridge payloads must not include credential or secret fields")
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > max_bytes:
        raise BridgeBackpressureError("Bridge payload exceeds maximum allowed size")
    return normalized


def _validate_loopback_url(
    url: str,
    *,
    forbidden_ports: frozenset[int] = frozenset(),
    forbidden_substrings: tuple[str, ...] = (),
) -> tuple[str, str, int]:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Bridge base_url must be a non-empty URL")
    lowered = url.casefold()
    for blocked in forbidden_substrings:
        if blocked in lowered:
            raise BridgeApprovalError(f"Bridge URL must not reference {blocked}")
    parsed = urlsplit(url.strip())
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError("Bridge base_url must use http or https")
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Bridge base_url must be a bare origin without credentials or path")
    try:
        is_loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback:
        raise BridgeApprovalError("Bridge base_url must target loopback only")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if port <= 0 or port > 65_535:
        raise ValueError("Bridge port must be between 1 and 65535")
    if port in forbidden_ports:
        raise BridgeApprovalError(f"Port {port} is reserved and forbidden for this bridge")
    return f"{parsed.scheme}://{parsed.netloc}", host, port


def _require_bearer_token(token: str, label: str) -> str:
    if not isinstance(token, str) or len(token.encode("utf-8")) < 32:
        raise BridgeApprovalError(f"{label} requires a 32-byte-or-longer bearer token")
    return token


@dataclass(frozen=True, slots=True)
class ReconnectPolicy:
    """Exponential backoff and circuit-breaker parameters for bridge reconnects."""

    initial_delay_seconds: float = 0.25
    max_delay_seconds: float = 10.0
    backoff_factor: float = 2.0
    max_consecutive_failures: int = 5
    cooldown_seconds: float = 30.0

    def __post_init__(self) -> None:
        for name, value in (
            ("initial_delay_seconds", self.initial_delay_seconds),
            ("max_delay_seconds", self.max_delay_seconds),
            ("backoff_factor", self.backoff_factor),
            ("cooldown_seconds", self.cooldown_seconds),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{name} must be a positive finite number")
        if self.max_delay_seconds < self.initial_delay_seconds:
            raise ValueError("max_delay_seconds must be >= initial_delay_seconds")
        if self.backoff_factor < 1.0:
            raise ValueError("backoff_factor must be >= 1.0")
        _require_positive_int(self.max_consecutive_failures, "max_consecutive_failures")

    def delay_for_attempt(self, attempt: int) -> float:
        _require_positive_int(attempt, "attempt")
        raw = self.initial_delay_seconds * (self.backoff_factor ** (attempt - 1))
        return min(self.max_delay_seconds, raw)


class ReconnectTracker:
    """Track disconnect recovery, exponential backoff delays, and circuit-breaker state."""

    def __init__(
        self,
        policy: ReconnectPolicy | None = None,
        *,
        enabled: bool = True,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self.policy = policy or ReconnectPolicy()
        self._clock = clock
        self._sleep = sleep
        self.state = "disconnected" if enabled else "disabled"
        self.consecutive_failures = 0
        self.total_failures = 0
        self.total_reconnects = 0
        self.last_error: str | None = None
        self.last_connected_at: float | None = None
        self.circuit_opened_at: float | None = None
        self.backoff_history: list[float] = []

    def set_enabled(self, enabled: bool) -> None:
        if not enabled:
            self.state = "disabled"
            self.circuit_opened_at = None
        elif self.state == "disabled":
            self.state = "disconnected"

    def before_attempt(self) -> None:
        if self.state == "disabled":
            raise BridgeDisabledError("Bridge is disabled")
        if self.state == "circuit_open":
            assert self.circuit_opened_at is not None
            elapsed = self._clock() - self.circuit_opened_at
            if elapsed < self.policy.cooldown_seconds:
                raise BridgeConnectionError("Bridge circuit breaker is open")
            self.state = "reconnecting"
            self.consecutive_failures = 0
            self.circuit_opened_at = None
        elif self.consecutive_failures > 0:
            self.state = "reconnecting"
        else:
            self.state = "connecting"

    def record_success(self) -> None:
        if self.consecutive_failures > 0 or self.state == "reconnecting":
            self.total_reconnects += 1
        self.consecutive_failures = 0
        self.last_error = None
        self.last_connected_at = self._clock()
        self.circuit_opened_at = None
        self.state = "connected"

    def record_failure(self, error: str) -> float | None:
        self.consecutive_failures += 1
        self.total_failures += 1
        self.last_error = error[:300]
        if self.consecutive_failures >= self.policy.max_consecutive_failures:
            self.state = "circuit_open"
            self.circuit_opened_at = self._clock()
            return None
        self.state = "reconnecting"
        return self.policy.delay_for_attempt(self.consecutive_failures)

    async def execute_with_reconnect(
        self,
        operation: Callable[[], Awaitable[T]],
        *,
        max_attempts: int | None = None,
    ) -> T:
        attempts = (
            _require_positive_int(max_attempts, "max_attempts")
            if max_attempts is not None
            else self.policy.max_consecutive_failures
        )
        last_exc: BridgeConnectionError | None = None
        for index in range(attempts):
            self.before_attempt()
            try:
                result = await operation()
            except BridgeConnectionError as exc:
                last_exc = exc
                delay = self.record_failure(str(exc))
                if delay is None or index + 1 >= attempts:
                    raise
                self.backoff_history.append(delay)
                await self._sleep(delay)
            else:
                self.record_success()
                return result
        assert last_exc is not None
        raise last_exc

    def snapshot(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "consecutive_failures": self.consecutive_failures,
            "total_failures": self.total_failures,
            "total_reconnects": self.total_reconnects,
            "last_error": self.last_error,
            "last_connected_at": self.last_connected_at,
            "circuit_opened_at": self.circuit_opened_at,
            "backoff_history": list(self.backoff_history),
        }


class BoundedEventBuffer:
    """Thread-safe bounded event queue with configurable overflow backpressure."""

    def __init__(
        self,
        *,
        max_events: int = 128,
        max_event_bytes: int = 65_536,
        overflow_policy: OverflowPolicy = "drop_oldest",
    ) -> None:
        self.max_events = _require_positive_int(max_events, "max_events")
        self.max_event_bytes = _require_positive_int(max_event_bytes, "max_event_bytes")
        if overflow_policy not in {"drop_oldest", "reject"}:
            raise ValueError("overflow_policy must be 'drop_oldest' or 'reject'")
        self.overflow_policy = overflow_policy
        self._queue: deque[dict[str, Any]] = deque()
        self._lock = threading.Lock()
        self.enqueued = 0
        self.delivered = 0
        self.dropped = 0
        self.rejected = 0
        self.high_water_mark = 0

    def push(self, event: Mapping[str, Any]) -> None:
        payload = dict(event)
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > self.max_event_bytes:
            with self._lock:
                self.rejected += 1
            raise BridgeBackpressureError("Bridge event exceeds maximum allowed byte size")
        with self._lock:
            if len(self._queue) >= self.max_events:
                if self.overflow_policy == "reject":
                    self.rejected += 1
                    raise BridgeBackpressureError("Bridge event buffer is saturated")
                self._queue.popleft()
                self.dropped += 1
            self._queue.append(payload)
            self.enqueued += 1
            self.high_water_mark = max(self.high_water_mark, len(self._queue))

    def pop(self) -> dict[str, Any] | None:
        with self._lock:
            if not self._queue:
                return None
            self.delivered += 1
            return self._queue.popleft()

    def drain(self, limit: int = 50) -> list[dict[str, Any]]:
        _require_positive_int(limit, "limit")
        items: list[dict[str, Any]] = []
        with self._lock:
            while self._queue and len(items) < limit:
                items.append(self._queue.popleft())
                self.delivered += 1
        return items

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            return {
                "depth": len(self._queue),
                "max_events": self.max_events,
                "overflow_policy": self.overflow_policy,
                "enqueued": self.enqueued,
                "delivered": self.delivered,
                "dropped": self.dropped,
                "rejected": self.rejected,
                "high_water_mark": self.high_water_mark,
            }


class InFlightLimiter:
    """Non-blocking concurrency gate enforcing per-bridge in-flight backpressure."""

    def __init__(self, max_in_flight: int = 4) -> None:
        self.max_in_flight = _require_positive_int(max_in_flight, "max_in_flight")
        self.active = 0
        self.peak = 0
        self.rejected = 0
        self.completed = 0

    async def __aenter__(self) -> Self:
        if self.active >= self.max_in_flight:
            self.rejected += 1
            raise BridgeBackpressureError("Bridge in-flight request limit reached")
        self.active += 1
        self.peak = max(self.peak, self.active)
        return self

    async def __aexit__(self, *_args: object) -> None:
        self.active = max(0, self.active - 1)
        self.completed += 1

    def metrics(self) -> dict[str, int]:
        return {
            "active": self.active,
            "max_in_flight": self.max_in_flight,
            "peak": self.peak,
            "rejected": self.rejected,
            "completed": self.completed,
        }


class _BaseHttpBridge:
    """Shared loopback validation, backpressure, reconnects, and client lifecycle."""

    name: str = "bridge"

    def __init__(
        self,
        *,
        base_url: str,
        token: str = "",
        enabled: bool = False,
        audit: AuditLog | None = None,
        reconnect_policy: ReconnectPolicy | None = None,
        max_events: int = 128,
        max_event_bytes: int = 65_536,
        overflow_policy: OverflowPolicy = "drop_oldest",
        max_in_flight: int = 4,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
        forbidden_ports: frozenset[int] = frozenset(),
        forbidden_substrings: tuple[str, ...] = (),
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        normalized_url, host, port = _validate_loopback_url(
            base_url,
            forbidden_ports=forbidden_ports,
            forbidden_substrings=forbidden_substrings,
        )
        self.base_url = normalized_url
        self.host = host
        self.port = port
        self.enabled = bool(enabled)
        self.token = token
        if self.enabled:
            _require_bearer_token(self.token, self.name)
        self.audit = audit
        self.reconnect = ReconnectTracker(
            reconnect_policy, enabled=self.enabled, clock=clock, sleep=sleep
        )
        self.event_buffer = BoundedEventBuffer(
            max_events=max_events,
            max_event_bytes=max_event_bytes,
            overflow_policy=overflow_policy,
        )
        self.in_flight = InFlightLimiter(max_in_flight=max_in_flight)
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            transport=transport,
            timeout=timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        )

    async def close(self) -> None:
        await self._client.aclose()

    def _audit_event(self, actor: str, action: str, resource: str, details: dict[str, Any]) -> None:
        if self.audit is not None:
            self.audit.append(actor, action, resource, details)

    def _require_enabled(self) -> None:
        if not self.enabled:
            raise BridgeDisabledError(f"{self.name} bridge is disabled")
        _require_bearer_token(self.token, self.name)

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Host": self.host,
            "Authorization": f"Bearer {self.token}",
        }
        if extra:
            headers.update(extra)
        return headers

    async def _request_json_once(
        self,
        method: str,
        path: str,
        *,
        json_body: Mapping[str, Any] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        self._require_enabled()
        async with self.in_flight:
            try:
                response = await self._client.request(
                    method,
                    path,
                    headers=self._headers(extra_headers),
                    json=dict(json_body) if json_body is not None else None,
                )
            except httpx.HTTPError as exc:
                raise BridgeConnectionError(f"{self.name} transport failed: {exc}") from exc
            if response.status_code in {401, 403}:
                raise BridgeApprovalError(f"{self.name} rejected authentication")
            if response.status_code == 429:
                raise BridgeBackpressureError(f"{self.name} upstream signaled backpressure")
            if response.status_code >= 500:
                raise BridgeConnectionError(f"{self.name} returned HTTP {response.status_code}")
            if response.status_code >= 400:
                raise SubsystemBridgeError(
                    f"{self.name} rejected request: HTTP {response.status_code}"
                )
            try:
                payload = response.json()
            except ValueError as exc:
                raise SubsystemBridgeError(f"{self.name} returned invalid JSON") from exc
            if not isinstance(payload, dict):
                raise SubsystemBridgeError(f"{self.name} response must be a JSON object")
            return payload

    async def _read_json(self, path: str, *, max_attempts: int | None = None) -> dict[str, Any]:
        self._require_enabled()
        return await self.reconnect.execute_with_reconnect(
            lambda: self._request_json_once("GET", path),
            max_attempts=max_attempts,
        )

    async def _stream_sse_events(
        self,
        path: str,
        *,
        max_events: int,
        normalize: Callable[[str, dict[str, Any]], dict[str, Any] | None],
        max_reconnect_cycles: int | None = None,
    ) -> list[dict[str, Any]]:
        _require_positive_int(max_events, "max_events")
        self._require_enabled()
        collected: list[dict[str, Any]] = []

        async def _consume_once() -> list[dict[str, Any]]:
            async with self.in_flight:
                try:
                    async with self._client.stream("GET", path, headers=self._headers()) as stream:
                        if stream.status_code in {401, 403}:
                            raise BridgeApprovalError(f"{self.name} rejected stream authentication")
                        if stream.status_code == 429:
                            raise BridgeBackpressureError(
                                f"{self.name} stream signaled backpressure"
                            )
                        if stream.status_code >= 500:
                            raise BridgeConnectionError(
                                f"{self.name} stream failed: HTTP {stream.status_code}"
                            )
                        stream.raise_for_status()
                        event_name = "message"
                        data_lines: list[str] = []
                        async for line in stream.aiter_lines():
                            if line.startswith("event:"):
                                event_name = line[6:].strip() or "message"
                            elif line.startswith("data:"):
                                data_lines.append(line[5:].strip())
                            elif not line and data_lines:
                                try:
                                    raw = json.loads("\n".join(data_lines))
                                except json.JSONDecodeError as exc:
                                    raise SubsystemBridgeError(
                                        f"{self.name} emitted malformed SSE JSON"
                                    ) from exc
                                data_lines = []
                                if not isinstance(raw, dict):
                                    event_name = "message"
                                    continue
                                normalized = normalize(event_name, raw)
                                event_name = "message"
                                if normalized is not None:
                                    self.event_buffer.push(normalized)
                                    collected.append(normalized)
                                    if len(collected) >= max_events:
                                        return collected
                except httpx.HTTPError as exc:
                    raise BridgeConnectionError(f"{self.name} stream disconnected: {exc}") from exc
                if len(collected) < max_events:
                    raise BridgeConnectionError(f"{self.name} stream closed before limit")
                return collected

        return await self.reconnect.execute_with_reconnect(
            _consume_once, max_attempts=max_reconnect_cycles
        )

    def bridge_metrics(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "endpoint": self.base_url,
            "reconnect": self.reconnect.snapshot(),
            "buffer": self.event_buffer.metrics(),
            "in_flight": self.in_flight.metrics(),
        }


class AngeronaBridge(_BaseHttpBridge):
    """Reconnectable, backpressure-aware Angerona MCP observer and guarded action gate."""

    name = "Angerona"
    ALLOWED_TOOLS = AngeronaAdapter.ALLOWED_TOOLS
    ALLOWED_ACTIONS = frozenset(
        {
            "focus",
            "move_to_control",
            "invoke",
            "set_text",
            "send_keys",
            "scroll",
            "tactic.enable",
            "tactic.disable",
        }
    )

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:47923",
        token: str = "",
        enabled: bool = True,
        approvals: ApprovalService | None = None,
        audit: AuditLog | None = None,
        action_executor: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            base_url=base_url,
            token=token,
            enabled=enabled,
            audit=audit,
            **kwargs,
        )
        self.approvals = approvals
        self._action_executor = action_executor

    async def status(self) -> dict[str, Any]:
        if not self.enabled:
            return {
                "name": self.name,
                "enabled": False,
                "status": "disabled",
                "metrics": self.bridge_metrics(),
            }
        try:
            payload = await self._read_json("/health", max_attempts=1)
        except BridgeConnectionError as exc:
            return {
                "name": self.name,
                "enabled": True,
                "status": "offline",
                "error": str(exc),
                "metrics": self.bridge_metrics(),
            }
        ready = payload == {"status": "ok", "server": "angerona-mcp"}
        return {
            "name": self.name,
            "enabled": True,
            "status": "active" if ready else "degraded",
            "mcp_ready": ready,
            "control_mode": "read_only_mcp" if self._action_executor is None else "guarded_execute",
            "metrics": self.bridge_metrics(),
        }

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        max_attempts: int | None = None,
    ) -> Any:
        self._require_enabled()
        if name not in self.ALLOWED_TOOLS:
            raise BridgeApprovalError("Angerona MCP tool is outside the read-only allowlist")
        validated_args = _validate_parameters(arguments or {})

        async def _invoke_once() -> Any:
            async with self.in_flight:
                try:
                    async with self._client.stream(
                        "GET", "/sse", headers=self._headers()
                    ) as stream:
                        if stream.status_code in {401, 403}:
                            raise BridgeApprovalError("Angerona rejected authentication")
                        if stream.status_code == 429:
                            raise BridgeBackpressureError("Angerona signaled backpressure")
                        if stream.status_code >= 500:
                            raise BridgeConnectionError(
                                f"Angerona returned HTTP {stream.status_code}"
                            )
                        stream.raise_for_status()
                        event_name = ""
                        data_lines: list[str] = []
                        requested = False
                        async for line in stream.aiter_lines():
                            if line.startswith("event:"):
                                event_name = line[6:].strip()
                            elif line.startswith("data:"):
                                data_lines.append(line[5:].strip())
                            elif not line and data_lines:
                                try:
                                    payload = json.loads("\n".join(data_lines))
                                except json.JSONDecodeError as exc:
                                    raise SubsystemBridgeError(
                                        "Angerona returned invalid MCP JSON"
                                    ) from exc
                                data_lines = []
                                if not isinstance(payload, dict):
                                    raise SubsystemBridgeError(
                                        "Angerona returned invalid MCP payload"
                                    )
                                if event_name == "endpoint":
                                    endpoint = str(payload.get("uri", ""))
                                    parsed = urlsplit(endpoint)
                                    session_id = parse_qs(parsed.query).get("sessionId", [""])[0]
                                    if (
                                        parsed.scheme != "http"
                                        or parsed.hostname != self.host
                                        or (parsed.port or 80) != self.port
                                        or parsed.path != "/message"
                                        or not session_id
                                    ):
                                        raise BridgeApprovalError(
                                            "Angerona returned an unsafe MCP endpoint"
                                        )
                                    rpc = {
                                        "jsonrpc": "2.0",
                                        "id": 1,
                                        "method": "tools/call",
                                        "params": {"name": name, "arguments": validated_args},
                                    }
                                    reply = await self._client.post(
                                        f"{parsed.path}?{parsed.query}",
                                        headers=self._headers(),
                                        json=rpc,
                                    )
                                    reply.raise_for_status()
                                    requested = True
                                elif event_name == "message" and requested:
                                    if payload.get("id") != 1:
                                        continue
                                    if "error" in payload:
                                        raise SubsystemBridgeError(
                                            "Angerona rejected the read-only MCP request"
                                        )
                                    content = payload.get("result", {}).get("content", [])
                                    text = content[0].get("text") if content else None
                                    if not isinstance(text, str) or len(text) > 1_000_000:
                                        raise SubsystemBridgeError(
                                            "Angerona returned an invalid MCP result"
                                        )
                                    return json.loads(text)
                                event_name = ""
                except httpx.HTTPError as exc:
                    raise BridgeConnectionError(f"Angerona MCP disconnected: {exc}") from exc
                raise BridgeConnectionError("Angerona MCP closed before returning a result")

        return await self.reconnect.execute_with_reconnect(_invoke_once, max_attempts=max_attempts)

    async def poll_events(self, limit: int = 50) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 200))
        result = await self.call_tool("get_recent_alerts", {"limit": bounded})
        if not isinstance(result, list):
            raise SubsystemBridgeError("Angerona returned an invalid alert list")
        events: list[dict[str, Any]] = []
        for raw in result[:bounded]:
            if not isinstance(raw, dict):
                continue
            event = {
                "id": str(raw.get("id", ""))[:100],
                "timestamp": raw.get("ts"),
                "module": str(raw.get("module", "unknown"))[:200],
                "severity": str(raw.get("severity", "unknown"))[:50],
                "message": redact_sensitive_text(str(raw.get("message", ""))[:1000]),
                "integrity_verified": raw.get("integrity_verified") is True,
            }
            self.event_buffer.push(event)
            events.append(event)
        return events

    def request_action(
        self,
        action: str,
        arguments: Mapping[str, Any],
        *,
        actor: str = "assistant",
    ) -> dict[str, Any]:
        self._require_enabled()
        if self.approvals is None:
            raise BridgeApprovalError("Angerona action approvals are not configured")
        if action not in self.ALLOWED_ACTIONS:
            raise BridgeApprovalError("Angerona action is outside the guarded allowlist")
        validated = _validate_parameters(arguments)
        request = self.approvals.create(
            actor,
            "angerona.bridge_action",
            {"action": action, "arguments": validated},
            f"Execute guarded Angerona action '{action}'",
        )
        return {"status": "approval_required", "action": action, "approval": request}

    async def execute_action(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str,
    ) -> dict[str, Any]:
        self._require_enabled()
        if self.approvals is None:
            raise BridgeApprovalError("Angerona action approvals are not configured")
        if self._action_executor is None:
            raise BridgeApprovalError("Angerona action executor is not configured")
        if confirmation_channel not in {"hud", "voice"}:
            raise BridgeApprovalError("Angerona actions require HUD or voice confirmation")
        pending = self.approvals.get(request_id)
        if pending is None:
            raise BridgeApprovalError("Approval request not found")
        if pending.get("tool_name") != "angerona.bridge_action":
            raise BridgeApprovalError("Approval belongs to a different capability")
        payload = pending.get("arguments")
        if (
            not isinstance(payload, dict)
            or payload.get("action") not in self.ALLOWED_ACTIONS
            or not isinstance(payload.get("arguments"), dict)
        ):
            raise BridgeApprovalError("Approval payload is invalid for Angerona action")
        claimed = self.approvals.claim_for_execution(request_id, actor)
        try:
            action = claimed["arguments"]["action"]
            action_args = claimed["arguments"]["arguments"]
            async with self.in_flight:
                result = self._action_executor(action, dict(action_args))
                if not isinstance(result, dict):
                    raise SubsystemBridgeError("Angerona action executor must return a dict")
        except (Exception, asyncio.CancelledError) as exc:
            self.approvals.record_execution(
                request_id,
                succeeded=False,
                actor=actor,
                result={"error": str(exc), "error_type": type(exc).__name__},
            )
            raise
        self.approvals.record_execution(request_id, succeeded=True, actor=actor, result=result)
        self._audit_event(
            actor,
            "bridge.angerona.action_executed",
            f"angerona:{action}",
            {"approval_id": request_id, "confirmation_channel": confirmation_channel},
        )
        return result


def _participant_names(value: Any) -> list[str]:
    """Up to 16 short participant names; anything that is not a list of strings is dropped."""
    if not isinstance(value, list):
        return []
    names = [item.strip()[:80] for item in value if isinstance(item, str) and item.strip()]
    return names[:16]


class ConsiliumBridge(_BaseHttpBridge):
    """Narrow authenticated Consilium bridge; never reads state files or PeerLink 8470."""

    name = "Consilium"
    PEERLINK_PORT = 8470
    ALLOWED_EVENT_TYPES = frozenset(
        {
            "deliberation.status",
            "deliberation.message",
            "deliberation.task_update",
            "deliberation.proposal",
        }
    )

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8788",
        token: str = "",
        enabled: bool = False,
        approvals: ApprovalService | None = None,
        audit: AuditLog | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            base_url=base_url,
            token=token,
            enabled=enabled,
            audit=audit,
            forbidden_ports=frozenset({self.PEERLINK_PORT}),
            forbidden_substrings=("peerlink",),
            **kwargs,
        )
        self.approvals = approvals

    async def status(self) -> dict[str, Any]:
        if not self.enabled:
            return {
                "name": self.name,
                "enabled": False,
                "council_bar_enabled": False,
                "status": "disabled",
                "metrics": self.bridge_metrics(),
            }
        payload = await self._read_json("/api/integration/status")
        return {
            "name": self.name,
            "enabled": True,
            "council_bar_enabled": True,
            "status": str(payload.get("status", "unknown")),
            "participants": _participant_names(payload.get("participants")),
            "metrics": self.bridge_metrics(),
        }

    def _normalize_deliberation(
        self, event_name: str, raw: dict[str, Any]
    ) -> dict[str, Any] | None:
        event_type = str(raw.get("type") or event_name)
        if event_type not in self.ALLOWED_EVENT_TYPES:
            return None
        if _contains_secret_field(raw):
            return None
        return {
            "type": event_type,
            "author": str(raw.get("author", "unknown"))[:80],
            "conversation_id": str(raw.get("conversation_id", ""))[:128],
            "summary": redact_sensitive_text(str(raw.get("summary", ""))[:2000]),
            "timestamp": raw.get("timestamp"),
        }

    async def stream_deliberation(
        self, *, max_events: int = 10, max_reconnect_cycles: int | None = None
    ) -> list[dict[str, Any]]:
        return await self._stream_sse_events(
            "/api/integration/events",
            max_events=max_events,
            normalize=self._normalize_deliberation,
            max_reconnect_cycles=max_reconnect_cycles,
        )

    def request_broadcast(
        self,
        conversation_id: str,
        message: str,
        *,
        actor: str = "assistant",
    ) -> dict[str, Any]:
        self._require_enabled()
        if self.approvals is None:
            raise BridgeApprovalError("Consilium broadcast approvals are not configured")
        conv = _require_identifier(conversation_id, "conversation_id")
        if not isinstance(message, str) or not message.strip() or len(message) > 4000:
            raise ValueError("Broadcast message must be 1-4000 characters")
        sanitized = redact_sensitive_text(message.strip())
        request = self.approvals.create(
            actor,
            "consilium.broadcast",
            {"conversation_id": conv, "message": sanitized},
            f"Submit broadcast message to Consilium conversation {conv}",
        )
        return {"status": "approval_required", "action": "consilium.broadcast", "approval": request}

    async def execute_broadcast(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str,
    ) -> dict[str, Any]:
        self._require_enabled()
        if self.approvals is None:
            raise BridgeApprovalError("Consilium broadcast approvals are not configured")
        if confirmation_channel not in {"hud", "voice"}:
            raise BridgeApprovalError("Consilium broadcasts require HUD or voice confirmation")
        pending = self.approvals.get(request_id)
        if pending is None:
            raise BridgeApprovalError("Approval request not found")
        if pending.get("tool_name") != "consilium.broadcast":
            raise BridgeApprovalError("Approval belongs to a different capability")
        payload = pending.get("arguments")
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("conversation_id"), str)
            or not isinstance(payload.get("message"), str)
        ):
            raise BridgeApprovalError("Approval payload is invalid for Consilium broadcast")
        claimed = self.approvals.claim_for_execution(request_id, actor)
        try:
            args = claimed["arguments"]
            # Never auto-retry a broadcast POST so ambiguous transport loss cannot duplicate posts.
            result = await self._request_json_once(
                "POST",
                "/api/integration/broadcast",
                json_body={
                    "conversation_id": args["conversation_id"],
                    "message": args["message"],
                },
                extra_headers={"X-Idempotency-Key": request_id},
            )
        except (Exception, asyncio.CancelledError) as exc:
            self.approvals.record_execution(
                request_id,
                succeeded=False,
                actor=actor,
                result={"error": str(exc), "error_type": type(exc).__name__},
            )
            raise
        self.approvals.record_execution(request_id, succeeded=True, actor=actor, result=result)
        self._audit_event(
            actor,
            "bridge.consilium.broadcast_sent",
            f"consilium:{args['conversation_id']}",
            {"approval_id": request_id, "confirmation_channel": confirmation_channel},
        )
        return result


class CiceroBridge(_BaseHttpBridge):
    """Loopback Cicero bridge enforcing Tier 2 GuardrailBoundary live mutations."""

    name = "Cicero"
    ALLOWED_MUTATIONS = frozenset(
        {
            "set_policy",
            "toggle_rule",
            "deploy_profile",
            "acknowledge_alert",
            "update_threshold",
        }
    )

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8790",
        token: str = "",
        enabled: bool = False,
        guardrails: GuardrailBoundary | None = None,
        audit: AuditLog | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            base_url=base_url,
            token=token,
            enabled=enabled,
            audit=audit or (guardrails.audit if guardrails is not None else None),
            **kwargs,
        )
        self.guardrails = guardrails

    async def status(self) -> dict[str, Any]:
        if not self.enabled:
            return {
                "name": self.name,
                "enabled": False,
                "status": "disabled",
                "metrics": self.bridge_metrics(),
            }
        payload = await self._read_json("/api/status")
        return {
            "name": self.name,
            "enabled": True,
            "status": str(payload.get("status", "unknown")),
            "version": str(payload.get("version", ""))[:64],
            "metrics": self.bridge_metrics(),
        }

    async def read_state(self, resource: str) -> dict[str, Any]:
        ident = _require_identifier(resource, "resource")
        return await self._read_json(f"/api/state/{ident}")

    def _normalize_event(self, event_name: str, raw: dict[str, Any]) -> dict[str, Any] | None:
        if _contains_secret_field(raw):
            return None
        return {
            "type": str(raw.get("type") or event_name)[:80],
            "resource": str(raw.get("resource", ""))[:128],
            "summary": redact_sensitive_text(str(raw.get("summary", ""))[:2000]),
            "timestamp": raw.get("timestamp"),
        }

    async def stream_events(
        self, *, max_events: int = 10, max_reconnect_cycles: int | None = None
    ) -> list[dict[str, Any]]:
        return await self._stream_sse_events(
            "/api/events",
            max_events=max_events,
            normalize=self._normalize_event,
            max_reconnect_cycles=max_reconnect_cycles,
        )

    def preview_mutation(self, operation: str, parameters: Mapping[str, Any]) -> dict[str, Any]:
        if operation not in self.ALLOWED_MUTATIONS:
            raise BridgeApprovalError("Cicero mutation operation is outside the allowlist")
        validated = _validate_parameters(parameters)
        return {
            "operation": operation,
            "parameters": validated,
            "tier": 2,
            "requires_confirmation_channel": ["hud", "voice"],
            "mutated": False,
        }

    def request_live_mutation(
        self,
        operation: str,
        parameters: Mapping[str, Any],
        *,
        actor: str = "assistant",
    ) -> dict[str, Any]:
        self._require_enabled()
        if self.guardrails is None:
            raise BridgeApprovalError("GuardrailBoundary is required for live Cicero mutations")
        if operation not in self.ALLOWED_MUTATIONS:
            raise BridgeApprovalError("Cicero mutation operation is outside the allowlist")
        validated = _validate_parameters(parameters)
        return self.guardrails.request(
            "cicero.live_mutation",
            {"operation": operation, "parameters": validated},
            actor=actor,
        )

    async def execute_live_mutation(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str,
    ) -> dict[str, Any]:
        self._require_enabled()
        if self.guardrails is None:
            raise BridgeApprovalError("GuardrailBoundary is required for live Cicero mutations")

        async def _dispatch(_action: str, arguments: dict[str, Any]) -> dict[str, Any]:
            operation = arguments.get("operation")
            parameters = arguments.get("parameters")
            if operation not in self.ALLOWED_MUTATIONS or not isinstance(parameters, dict):
                raise GuardrailError("Approved Cicero mutation payload is invalid")
            validated = _validate_parameters(parameters)
            # Never auto-retry live mutations so ambiguous failures cannot double-mutate state.
            response = await self._request_json_once(
                "POST",
                "/api/mutations",
                json_body={"operation": operation, "parameters": validated},
                extra_headers={"X-Idempotency-Key": request_id},
            )
            return {
                "verified": True,
                "operation": operation,
                "response": response,
            }

        return await self.guardrails.execute_approval_async(
            request_id,
            actor=actor,
            confirmation_channel=confirmation_channel,
            handler=_dispatch,
        )


class SubsystemBridgeRegistry:
    """Coordinate lifecycle and bounded metrics across Angerona, Consilium, and Cicero."""

    def __init__(
        self,
        *,
        angerona: AngeronaBridge | None = None,
        consilium: ConsiliumBridge | None = None,
        cicero: CiceroBridge | None = None,
    ) -> None:
        self.angerona = angerona
        self.consilium = consilium
        self.cicero = cicero

    def metrics(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, bridge in (
            ("angerona", self.angerona),
            ("consilium", self.consilium),
            ("cicero", self.cicero),
        ):
            if bridge is not None:
                result[key] = bridge.bridge_metrics()
        return result

    async def close(self) -> None:
        for bridge in (self.angerona, self.consilium, self.cicero):
            if bridge is not None:
                await bridge.close()
