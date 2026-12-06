"""Signed text-only chat over an explicitly enrolled federation endpoint.

The owner supplies the signing key, certificate trust and a live enrollment
check binding peer_id to the canonical endpoint. This client neither enrolls
peers nor changes trust. Request signatures authenticate this node to the
server; HTTPS authenticates the configured server endpoint.

The existing capability returns a buffered response. stream_chat emits one
terminal fragment marked buffered=True; it does not offer token streaming.
Remote inference controls retain the semantics of the existing server.
"""

from __future__ import annotations

import ipaddress
import json
import math
import secrets
import ssl
import time
import uuid
from collections.abc import AsyncGenerator, Callable, Sequence
from typing import Any

import httpx

from ..federation import (
    FederationError,
    parse_capability,
    sign_request,
    sign_request_with_signer,
)
from .generation_options import GenerationOptions
from .ollama import OllamaError, OllamaUnavailable

_PATH = "/api/federation/v1/capabilities"
_HEADER = "X-Jarvis-Federation-Envelope"
_MAX_RESPONSE_BYTES = 1024 * 1024
_MAX_ENVELOPE_BYTES = 8192


def _endpoint(value: str, allow_loopback_http: bool) -> str:
    try:
        if not isinstance(value, str) or not value or value != value.strip():
            raise ValueError
        url = httpx.URL(value)
        if (
            not url.is_absolute_url
            or not url.host
            or url.userinfo
            or url.query
            or url.fragment
            or url.raw_path != b"/"
        ):
            raise ValueError
        if url.scheme != "https":
            if not allow_loopback_http or url.scheme != "http":
                raise ValueError
            if not ipaddress.ip_address(url.host).is_loopback:
                raise ValueError
        return str(url).rstrip("/")
    except (ValueError, TypeError, httpx.InvalidURL) as exc:
        raise ValueError("Use an HTTPS origin, or explicitly enable literal loopback HTTP") from exc


def _check_tls(context: ssl.SSLContext) -> None:
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("Federation TLS must verify certificates and hostnames")


def _tls_failure(error: BaseException) -> bool:
    visited: set[int] = set()
    pending = [error]
    while pending:
        current = pending.pop()
        if id(current) in visited:
            continue
        visited.add(id(current))
        if isinstance(current, ssl.SSLError):
            return True
        for linked in (current.__cause__, current.__context__):
            if linked is not None:
                pending.append(linked)
    return False


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate response field")
        result[key] = value
    return result


class FederatedProvider:
    """Borrow an owner-managed signing source and consult current enrollment.

    authorize(peer_id, origin, model) must return exactly True only while this
    endpoint remains enrolled and permitted for compute.chat on model. It must
    also account for local signing-key revocation. The receiving service
    independently verifies the signature, scope and its current key allowlist.

    Loopback HTTP is for an explicitly managed local endpoint or secure tunnel.
    This class does not establish or authenticate a tunnel.
    """

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        peer_id: str,
        local_peer_id: str,
        key_id: str,
        private_key: Any = None,
        authorize: Callable[[str, str, str], bool],
        signer: Callable[[bytes], bytes] | None = None,
        timeout_seconds: float = 120,
        max_tokens: int = 1024,
        temperature: float = 0.2,
        ssl_context: ssl.SSLContext | None = None,
        allow_loopback_http: bool = False,
    ) -> None:
        if (private_key is None) == (signer is None):
            raise ValueError("Exactly one signing source is required")
        if signer is not None and not callable(signer):
            raise TypeError("signer must be callable")
        self.origin = _endpoint(base_url, allow_loopback_http)
        for identifier in (peer_id, local_peer_id, key_id):
            if (
                not isinstance(identifier, str)
                or not identifier
                or identifier != identifier.strip()
            ):
                raise ValueError("Federation identifiers must be nonempty")
        if peer_id == "local" or not callable(authorize):
            raise ValueError("A peer identity and enrollment check are required")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("Timeout must be finite and positive")

        self._tls = ssl_context or ssl.create_default_context()
        _check_tls(self._tls)
        self.model = model
        self.peer_id = peer_id
        self._local_peer_id = local_peer_id
        self._key_id = key_id
        self._private_key = private_key
        self._signer = signer
        self._authorize = authorize
        self._max_tokens = max_tokens
        self._temperature = temperature
        # Reuse the server's strict payload validation at construction time.
        self._body([{"role": "user", "content": "validate"}], model)
        self._client = httpx.AsyncClient(
            base_url=self.origin,
            timeout=timeout_seconds,
            verify=self._tls,
            follow_redirects=False,
            trust_env=False,
        )

    def _require_authorized(self, model: str) -> None:
        try:
            _check_tls(self._tls)
            permitted = self._authorize(self.peer_id, self.origin, model)
        except Exception as exc:
            raise OllamaError("Peer enrollment check failed") from exc
        if permitted is not True:
            raise OllamaError("Peer inference is not currently authorized")

    def _body(
        self,
        messages: Sequence[dict[str, Any]],
        model: str,
        *,
        options: GenerationOptions | None = None,
    ) -> bytes:
        try:
            if isinstance(messages, (str, bytes)) or not isinstance(messages, Sequence):
                raise TypeError("Messages must be a sequence")
            payload = {
                "capability": "compute.chat",
                "payload": {
                    "model": model,
                    "messages": list(messages),
                    "max_tokens": self._max_tokens
                    if options is None or options.max_tokens is None
                    else options.max_tokens,
                    "temperature": self._temperature
                    if options is None or options.temperature is None
                    else options.temperature,
                },
            }
            raw = json.dumps(
                payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
            parse_capability(raw)
            return raw
        except (ValueError, TypeError, FederationError) as exc:
            raise OllamaError("Unsupported federated chat payload") from exc

    @staticmethod
    def _response(raw: bytes, request_id: str, model: str) -> dict[str, Any]:
        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        except (ValueError, RecursionError) as exc:
            raise OllamaError("Invalid federated JSON response") from exc
        required = {"status", "capability", "request_id", "model", "message"}
        if (
            not isinstance(value, dict)
            or not required.issubset(value)
            or set(value) - required - {"idempotent"}
            or value["status"] != "completed"
            or value["capability"] != "compute.chat"
            or value["request_id"] != request_id
            or value["model"] != model
            or ("idempotent" in value and not isinstance(value["idempotent"], bool))
        ):
            raise OllamaError("Federated response identity or status is invalid")
        message = value["message"]
        if (
            not isinstance(message, dict)
            or set(message) != {"role", "content"}
            or message["role"] != "assistant"
            or not isinstance(message["content"], str)
            or not message["content"].strip()
        ):
            raise OllamaError("Invalid federated text response")
        return {
            "model": model,
            "message": dict(message),
            "done": True,
            "done_reason": "completed",
            "buffered": True,
        }

    async def chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        options: GenerationOptions | None = None,
    ) -> dict[str, Any]:
        if tools is not None and tools != [] and tools != ():
            raise OllamaError("Federated compute.chat does not support tools")
        selected = self.model if model is None else model
        raw = self._body(messages, selected, options=options)
        self._require_authorized(selected)
        request_id = uuid.uuid4().hex
        try:
            signing_fn = sign_request if self._signer is None else sign_request_with_signer
            signing_source = self._private_key if self._signer is None else self._signer
            envelope = signing_fn(
                signing_source,
                peer_id=self._local_peer_id,
                key_id=self._key_id,
                method="POST",
                path_query=_PATH,
                timestamp=int(time.time()),
                nonce=secrets.token_urlsafe(24),
                request_id=request_id,
                raw_body=raw,
            )
        except Exception as exc:
            raise OllamaError("Federated request signing failed") from exc
        headers = {
            _HEADER: json.dumps(envelope.to_mapping(), separators=(",", ":")),
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if len(headers[_HEADER].encode("utf-8")) > _MAX_ENVELOPE_BYTES:
            raise OllamaError("Federated request envelope exceeds size limit")
        self._require_authorized(selected)
        received_response = False
        try:
            async with self._client.stream("POST", _PATH, content=raw, headers=headers) as response:
                received_response = True
                self._require_authorized(selected)
                if response.status_code != 200:
                    raise OllamaError(f"Federated request rejected: HTTP {response.status_code}")
                media_type = (
                    response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                )
                if media_type != "application/json":
                    raise OllamaError("Federated response must be JSON")
                chunks = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=65536):
                    self._require_authorized(selected)
                    if len(chunks) + len(chunk) > _MAX_RESPONSE_BYTES:
                        raise OllamaError("Federated response exceeds size limit")
                    chunks.extend(chunk)
                result = self._response(bytes(chunks), request_id, selected)
            self._require_authorized(selected)
            return result
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
            if received_response:
                self._require_authorized(selected)
                raise OllamaError(
                    "Federated response connection failed; request outcome is unknown"
                ) from exc
            if _tls_failure(exc):
                raise OllamaError("Federated TLS authentication failed") from exc
            self._require_authorized(selected)
            raise OllamaUnavailable("Federated connection unavailable") from exc
        except httpx.HTTPError as exc:
            # No retry after an ambiguous dispatch, HTTP rejection or bad reply.
            raise OllamaError("Federated transport failed; request outcome is unknown") from exc

    async def stream_chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        selected = self.model if model is None else model
        result = await self.chat(messages, model=selected)
        self._require_authorized(selected)
        yield {
            "model": result["model"],
            "content": result["message"]["content"],
            "done": True,
            "done_reason": result["done_reason"],
            "buffered": True,
        }

    async def close(self) -> None:
        await self._client.aclose()
