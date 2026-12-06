from __future__ import annotations

import asyncio
import base64
import json
import ssl
from contextlib import suppress
from dataclasses import replace

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from jarvis import federation as enrolled_signing
from jarvis.api import create_app
from jarvis.config import Settings
from jarvis.federation import (
    FederationVerifier,
    PeerPublicKey,
    PublicKeyAllowlist,
    SignedRequestEnvelope,
    SQLiteReplayStore,
    verify_capability_request,
)
from jarvis.os_shell.inference_router import (
    InferenceRoute,
    InferenceRouter,
    PeerInferenceTarget,
)
from jarvis.providers import federated as federated_module
from jarvis.providers.federated import FederatedProvider
from jarvis.providers.generation_options import GenerationOptions
from jarvis.providers.ollama import OllamaError, OllamaUnavailable

MODEL = "llama3:latest"
ORIGIN = "https://peer.example"
MESSAGES = [{"role": "user", "content": "hello \u2603"}]


@pytest.fixture
def identity():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    replay = SQLiteReplayStore()
    verifier = FederationVerifier(
        PublicKeyAllowlist(
            [
                PeerPublicKey(
                    peer_id="client",
                    key_id="key1",
                    public_key=public_key,
                    scopes=frozenset({"compute.chat"}),
                )
            ]
        ),
        replay,
    )
    state = {"authorized": True, "seen": [], "checked": []}
    yield private_key, verifier, state
    replay.close()


def authorize(identity, peer_id, origin, model):
    state = identity[2]
    state["checked"].append((peer_id, origin, model))
    return state["authorized"]


async def provider_for(identity, handler, *, signer=None):
    provider = FederatedProvider(
        ORIGIN,
        MODEL,
        peer_id="peer",
        local_peer_id="client",
        key_id="key1",
        private_key=identity[0] if signer is None else None,
        authorize=lambda peer, origin, model: authorize(identity, peer, origin, model),
        signer=signer,
    )
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(
        base_url=ORIGIN,
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        trust_env=False,
    )
    return provider


def completed(request, identity):
    envelope = SignedRequestEnvelope.from_mapping(
        json.loads(request.headers["X-Jarvis-Federation-Envelope"])
    )
    verified, capability = verify_capability_request(
        identity[1],
        envelope,
        method=request.method,
        path_query=request.url.raw_path.decode("ascii"),
        raw_body=request.content,
    )
    assert request.url == httpx.URL(ORIGIN + "/api/federation/v1/capabilities")
    assert verified.peer_id == "client"
    assert capability.name == "compute.chat"
    identity[2]["seen"].append((envelope, json.loads(request.content)))
    return {
        "status": "completed",
        "capability": capability.name,
        "request_id": verified.request_id,
        "model": capability.payload.model,
        "message": {"role": "assistant", "content": "hello \u2603"},
    }


def test_signed_chat_and_fresh_request_identity(identity):
    async def exercise():
        def handler(request):
            return httpx.Response(200, json=completed(request, identity))

        provider = await provider_for(identity, handler)
        try:
            for _ in range(2):
                result = await provider.chat(MESSAGES)
                assert result["message"]["content"] == "hello \u2603"
                assert result["done"] is True
                assert result["buffered"] is True
            seen = identity[2]["seen"]
            assert seen[0][0].nonce != seen[1][0].nonce
            assert seen[0][0].request_id != seen[1][0].request_id
            assert seen[0][1]["payload"]["messages"] == MESSAGES
            assert seen[0][1]["payload"]["max_tokens"] == 1024
            assert seen[0][1]["payload"]["temperature"] == 0.2
            assert all(entry == ("peer", ORIGIN, MODEL) for entry in identity[2]["checked"])
        finally:
            await provider.close()

    asyncio.run(exercise())


def test_buffered_stream_is_one_terminal_fragment(identity):
    async def exercise():
        provider = await provider_for(
            identity,
            lambda request: httpx.Response(200, json=completed(request, identity)),
        )
        try:
            fragments = [part async for part in provider.stream_chat(MESSAGES)]
            assert fragments == [
                {
                    "model": MODEL,
                    "content": "hello \u2603",
                    "done": True,
                    "done_reason": "completed",
                    "buffered": True,
                }
            ]
        finally:
            await provider.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "messages,tools",
    [
        (MESSAGES, [{"type": "function"}]),
        ([{"role": "tool", "content": "result"}], None),
        ([{"role": "assistant", "content": "x", "tool_calls": []}], None),
        ([{"role": "user", "content": ""}], None),
        ("not messages", None),
    ],
)
def test_unsupported_requests_make_no_network_call(identity, messages, tools):
    async def exercise():
        def unexpected(request):
            pytest.fail("Unsupported request reached the network")

        provider = await provider_for(identity, unexpected)
        try:
            with pytest.raises(OllamaError):
                await provider.chat(messages, tools=tools)
        finally:
            await provider.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "url,allow",
    [
        ("http://peer.example", False),
        ("http://peer.example", True),
        ("http://localhost", True),
        ("https://user:password@peer.example", False),
        ("https://peer.example/prefix", False),
        ("https://peer.example?token=secret", False),
        ("https://peer.example#fragment", False),
    ],
)
def test_endpoint_requires_explicit_safe_origin(identity, url, allow):
    with pytest.raises(ValueError):
        FederatedProvider(
            url,
            MODEL,
            peer_id="peer",
            local_peer_id="client",
            key_id="key1",
            private_key=identity[0],
            authorize=lambda *_: True,
            allow_loopback_http=allow,
        )


def test_loopback_requires_explicit_opt_in(identity):
    async def exercise():
        with pytest.raises(ValueError):
            FederatedProvider(
                "http://127.0.0.1:9931",
                MODEL,
                peer_id="peer",
                local_peer_id="client",
                key_id="key1",
                private_key=identity[0],
                authorize=lambda *_: True,
            )
        provider = FederatedProvider(
            "http://127.0.0.1:9931",
            MODEL,
            peer_id="peer",
            local_peer_id="client",
            key_id="key1",
            private_key=identity[0],
            authorize=lambda *_: True,
            allow_loopback_http=True,
        )
        await provider.close()

    asyncio.run(exercise())


def test_disabled_certificate_verification_is_rejected(identity):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError):
        FederatedProvider(
            ORIGIN,
            MODEL,
            peer_id="peer",
            local_peer_id="client",
            key_id="key1",
            private_key=identity[0],
            authorize=lambda *_: True,
            ssl_context=context,
        )


@pytest.mark.parametrize("during_request", [False, True])
def test_revocation_blocks_delivery(identity, during_request):
    async def exercise():
        def handler(request):
            assert during_request
            body = completed(request, identity)
            identity[2]["authorized"] = False
            return httpx.Response(200, json=body)

        provider = await provider_for(identity, handler)
        if not during_request:
            identity[2]["authorized"] = False
        try:
            with pytest.raises(OllamaError) as caught:
                await provider.chat(MESSAGES)
            assert not isinstance(caught.value, OllamaUnavailable)
            assert len(identity[2]["seen"]) == int(during_request)
        finally:
            await provider.close()

    asyncio.run(exercise())


def test_enrollment_callback_fails_closed(identity):
    async def exercise():
        provider = await provider_for(identity, lambda request: pytest.fail("Unexpected dispatch"))

        def broken(*arguments):
            raise RuntimeError("Enrollment store unavailable")

        provider._authorize = broken
        try:
            with pytest.raises(OllamaError) as caught:
                await provider.chat(MESSAGES)
            assert not isinstance(caught.value, OllamaUnavailable)
        finally:
            await provider.close()

    asyncio.run(exercise())


class LocalProvider:
    def __init__(self):
        self.calls = 0

    async def chat(self, messages, *, model=None, tools=None):
        self.calls += 1
        return {
            "model": model,
            "done": True,
            "message": {"role": "assistant", "content": "local"},
        }


def router_for(provider, local):
    return InferenceRouter(
        local,
        default_model=MODEL,
        peers=(PeerInferenceTarget("peer", provider, frozenset({MODEL})),),
        authorized_peer_ids=("peer",),
        default_route=InferenceRoute(("peer", "local")),
    )


def test_connect_failure_permits_configured_fallback(identity):
    async def exercise():
        def handler(request):
            raise httpx.ConnectError("Connection refused", request=request)

        provider = await provider_for(identity, handler)
        local = LocalProvider()
        try:
            reply = await router_for(provider, local).chat(MESSAGES)
            assert reply["message"]["content"] == "local"
            assert local.calls == 1
        finally:
            await provider.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "kind",
    [
        "tls",
        "read_timeout",
        "unauthorized",
        "forbidden",
        "redirect",
        "server_error",
        "wrong_request",
        "wrong_model",
        "extra_tools",
        "invalid_json",
        "duplicate_field",
        "wrong_media_type",
    ],
)
def test_unsafe_failures_never_trigger_fallback(identity, kind):
    async def exercise():
        calls = []

        def handler(request):
            calls.append(request)
            if kind == "tls":
                try:
                    raise ssl.SSLCertVerificationError(1, "Certificate verification failed")
                except ssl.SSLError as exc:
                    raise httpx.ConnectError("TLS failed", request=request) from exc
            if kind == "read_timeout":
                raise httpx.ReadTimeout("Timed out", request=request)
            statuses = {
                "unauthorized": 401,
                "forbidden": 403,
                "redirect": 307,
                "server_error": 503,
            }
            if kind in statuses:
                return httpx.Response(statuses[kind], headers={"location": "https://other.example"})
            body = completed(request, identity)
            if kind == "wrong_request":
                body["request_id"] = "another-request"
            elif kind == "wrong_model":
                body["model"] = "another-model"
            elif kind == "extra_tools":
                body["message"]["tool_calls"] = []
            elif kind == "invalid_json":
                return httpx.Response(
                    200, content=b"{", headers={"content-type": "application/json"}
                )
            elif kind == "duplicate_field":
                raw = json.dumps(body)[:-1] + ',"status":"completed"}'
                return httpx.Response(
                    200,
                    content=raw.encode(),
                    headers={"content-type": "application/json"},
                )
            elif kind == "wrong_media_type":
                return httpx.Response(200, text=json.dumps(body))
            return httpx.Response(200, json=body)

        provider = await provider_for(identity, handler)
        local = LocalProvider()
        try:
            with pytest.raises(OllamaError) as caught:
                await router_for(provider, local).chat(MESSAGES)
            assert not isinstance(caught.value, OllamaUnavailable)
            assert local.calls == 0
            assert len(calls) == 1
        finally:
            await provider.close()

    asyncio.run(exercise())


class TrackedStream(httpx.AsyncByteStream):
    def __init__(self, *, block=False):
        self.block = block
        self.started = asyncio.Event()
        self.closed = False

    async def __aiter__(self):
        self.started.set()
        if self.block:
            await asyncio.Event().wait()
        for _ in range(18):
            yield b"x" * 65536

    async def aclose(self):
        self.closed = True


def test_oversized_response_is_closed_without_fallback(identity):
    async def exercise():
        stream = TrackedStream()
        provider = await provider_for(
            identity,
            lambda request: httpx.Response(
                200,
                stream=stream,
                headers={"content-type": "application/json"},
            ),
        )
        local = LocalProvider()
        try:
            with pytest.raises(OllamaError, match="size limit"):
                await router_for(provider, local).chat(MESSAGES)
            assert stream.closed
            assert local.calls == 0
        finally:
            await provider.close()

    asyncio.run(exercise())


def test_cancellation_closes_inflight_response(identity):
    async def exercise():
        stream = TrackedStream(block=True)
        provider = await provider_for(
            identity,
            lambda request: httpx.Response(
                200,
                stream=stream,
                headers={"content-type": "application/json"},
            ),
        )
        pending = asyncio.create_task(provider.chat(MESSAGES))
        try:
            await asyncio.wait_for(stream.started.wait(), timeout=2)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            assert stream.closed
        finally:
            if not pending.done():
                pending.cancel()
            with suppress(asyncio.CancelledError):
                await pending
            await provider.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "failure",
    [httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout],
)
def test_revocation_during_connect_failure_prevents_fallback(identity, failure):
    async def exercise():
        def handler(request):
            identity[2]["authorized"] = False
            raise failure("Connection failed after revocation", request=request)

        provider = await provider_for(identity, handler)
        local = LocalProvider()
        try:
            with pytest.raises(OllamaError) as caught:
                await router_for(provider, local).chat(MESSAGES)
            assert not isinstance(caught.value, OllamaUnavailable)
            assert local.calls == 0
        finally:
            await provider.close()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    "failure",
    [httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout],
)
@pytest.mark.parametrize("phase", ["body", "close"])
def test_connection_error_after_headers_never_falls_back(identity, failure, phase):
    async def exercise():
        class FailingStream(httpx.AsyncByteStream):
            def __init__(self):
                self.payload = b""
                self.closed = False

            async def __aiter__(self):
                if phase == "body":
                    raise failure("Connection failure while reading response")
                yield self.payload

            async def aclose(self):
                self.closed = True
                if phase == "close":
                    raise failure("Connection failure while closing response")

        stream = FailingStream()

        def handler(request):
            stream.payload = json.dumps(completed(request, identity)).encode("utf-8")
            return httpx.Response(
                200,
                stream=stream,
                headers={"content-type": "application/json"},
            )

        provider = await provider_for(identity, handler)
        local = LocalProvider()
        try:
            with pytest.raises(OllamaError) as caught:
                await router_for(provider, local).chat(MESSAGES)
            assert not isinstance(caught.value, OllamaUnavailable)
            assert local.calls == 0
            assert stream.closed
        finally:
            await provider.close()

    asyncio.run(exercise())


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["completed", "unconfigured_alias", "denied_scope"])
@pytest.mark.parametrize("backend", ["ollama", "llama_cpp"])
async def test_signed_router_against_real_federation_endpoint(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, outcome: str, backend: str
):
    signing_key = Ed25519PrivateKey.generate()
    public_bytes = signing_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    public_text = base64.urlsafe_b64encode(public_bytes).rstrip(b"=").decode("ascii")
    scopes = ["data.list"] if outcome == "denied_scope" else ["compute.chat"]
    monkeypatch.setenv("JARVIS_FEDERATION_ENABLED", "true")
    monkeypatch.setenv("JARVIS_FEDERATION_NODE_ID", "windows.node")
    monkeypatch.setenv(
        "JARVIS_FEDERATION_PEERS",
        json.dumps(
            [
                {
                    "peer_id": "macbook.peer",
                    "key_id": "macbook.primary",
                    "public_key": public_text,
                    "scopes": scopes,
                }
            ]
        ),
    )
    monkeypatch.setenv(
        "JARVIS_FEDERATION_ROOTS",
        json.dumps({"workspace": str(settings.allowed_roots[0])}),
    )

    app = create_app(replace(settings, inference_backend=backend))
    backend_calls = []
    endpoint = "https://127.0.0.1"

    async def backend_chat(messages, *, model=None, tools=None, options=None):
        backend_calls.append((messages, model, tools, options.max_tokens, options.temperature))
        return {
            "model": "llama3" if outcome == "unconfigured_alias" else model,
            "message": {"role": "assistant", "content": "signed reply"},
        }

    class FallbackProbe(LocalProvider):
        async def stream_chat(self, messages, *, model=None):
            self.calls += 1
            yield {"content": "local", "model": model, "done": True}

    async with app.router.lifespan_context(app):
        assert app.state.services.federation.enabled
        services = app.state.services
        assert services.federation.provider is services.provider
        assert services.federation.chat_provider is services.inference.local
        assert (services.inference.local is services.provider) == (backend == "ollama")

        async def forbidden_dispatch(*args, **kwargs):
            raise AssertionError("Inbound chat reached an unintended provider or outward router")

        async def unavailable_health():
            return False

        monkeypatch.setattr(services.inference.router, "chat", forbidden_dispatch)
        monkeypatch.setattr(services.inference.router, "stream_chat", forbidden_dispatch)
        if backend == "llama_cpp":
            monkeypatch.setattr(services.provider, "chat", forbidden_dispatch)
            monkeypatch.setattr(services.provider, "embed", forbidden_dispatch)
            monkeypatch.setattr(services.provider, "health", unavailable_health)
        monkeypatch.setattr(services.inference.local, "chat", backend_chat)
        provider = FederatedProvider(
            endpoint,
            MODEL,
            peer_id="windows.node",
            local_peer_id="macbook.peer",
            key_id="macbook.primary",
            authorize=lambda peer, origin, model: (
                peer == "windows.node" and origin == endpoint and model == MODEL
            ),
            signer=signing_key.sign,
        )
        await provider._client.aclose()
        provider._client = httpx.AsyncClient(
            base_url=endpoint,
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 44001)),
            follow_redirects=False,
            trust_env=False,
        )
        local = FallbackProbe()
        router = InferenceRouter(
            local,
            default_model=MODEL,
            peers=(PeerInferenceTarget("windows.node", provider, frozenset({MODEL})),),
            authorized_peer_ids=("windows.node",),
            default_route=InferenceRoute(("windows.node", "local")),
        )

        async def collect_stream():
            return [fragment async for fragment in router.stream_chat(MESSAGES)]

        try:
            if outcome == "completed":
                reply = await router.chat(
                    MESSAGES,
                    options=GenerationOptions(max_tokens=73, temperature=0.65),
                )
                assert reply["message"]["content"] == "signed reply"
                assert reply["model"] == MODEL
                assert reply["buffered"] is True

                fragments = await collect_stream()
                assert len(fragments) == 1
                assert fragments[0]["content"] == "signed reply"
                assert fragments[0]["model"] == MODEL
                assert fragments[0]["done"] is True
                assert fragments[0]["buffered"] is True
            else:
                expected_error = (
                    "HTTP 403" if outcome == "denied_scope" else "response identity or status"
                )
                for operation in (
                    lambda: router.chat(
                        MESSAGES,
                        options=GenerationOptions(max_tokens=73, temperature=0.65),
                    ),
                    collect_stream,
                ):
                    with pytest.raises(OllamaError, match=expected_error) as caught:
                        await operation()
                    assert not isinstance(caught.value, OllamaUnavailable)
            assert local.calls == 0
            expected_calls = 0 if outcome == "denied_scope" else 2
            expected_options = [(73, 0.65), (1024, 0.2)] if expected_calls else []
            assert backend_calls == [
                (MESSAGES, MODEL, None, *limits) for limits in expected_options
            ]
        finally:
            await provider.close()


def test_oversized_signed_header_is_rejected_before_dispatch(identity, monkeypatch):
    original_sign = federated_module.sign_request

    def oversized_envelope(*args, **kwargs):
        envelope = original_sign(*args, **kwargs)

        class OversizedEnvelope:
            def to_mapping(self):
                return {
                    **envelope.to_mapping(),
                    "padding": "x" * 8192,
                }

        return OversizedEnvelope()

    monkeypatch.setattr(federated_module, "sign_request", oversized_envelope)

    async def exercise():
        provider = await provider_for(
            identity,
            lambda request: pytest.fail("Oversized envelope reached the network"),
        )
        local = LocalProvider()
        try:
            with pytest.raises(OllamaError, match="envelope exceeds size limit") as caught:
                await router_for(provider, local).chat(MESSAGES)
            assert not isinstance(caught.value, OllamaUnavailable)
            assert local.calls == 0
        finally:
            await provider.close()

    asyncio.run(exercise())


def test_enrolled_signer_matches_raw_envelope(identity):
    fields = {
        "peer_id": "client",
        "key_id": "key1",
        "method": "POST",
        "path_query": "/api/federation",
        "timestamp": 1700000000,
        "nonce": "n" * 32,
        "request_id": "a" * 32,
        "raw_body": b"{}",
    }
    recorded = []

    class OpaqueSigner:
        def __bool__(self):
            return False

        def __call__(self, payload):
            recorded.append(payload)
            return identity[0].sign(payload)

    signer = OpaqueSigner()
    expected = enrolled_signing.sign_request(identity[0], **fields)
    actual = enrolled_signing.sign_request_with_signer(signer, **fields)
    assert actual.to_mapping() == expected.to_mapping()
    assert recorded == [expected.canonical_bytes()]
    with pytest.raises(TypeError):
        enrolled_signing.sign_request(signer, **fields)


def test_enrolled_provider_rejects_invalid_signing_source(identity):
    with pytest.raises(ValueError, match="Exactly one signing source"):
        FederatedProvider(
            ORIGIN,
            MODEL,
            peer_id="peer",
            local_peer_id="client",
            key_id="key1",
            authorize=lambda *_: True,
        )
    with pytest.raises(ValueError, match="Exactly one signing source"):
        FederatedProvider(
            ORIGIN,
            MODEL,
            peer_id="peer",
            local_peer_id="client",
            key_id="key1",
            private_key=identity[0],
            signer=identity[0].sign,
            authorize=lambda *_: True,
        )
    with pytest.raises(TypeError, match="callable"):
        FederatedProvider(
            ORIGIN,
            MODEL,
            peer_id="peer",
            local_peer_id="client",
            key_id="key1",
            signer="not-callable",
            authorize=lambda *_: True,
        )


@pytest.mark.parametrize("requested_model", [None, "override:latest"])
@pytest.mark.parametrize("failure", ["denied", "revoked", "short", "long", "mutable", "exception"])
def test_enrolled_signing_failures_prevent_dispatch(identity, requested_model, failure):
    signed = []
    dispatched = []

    def signer(payload):
        signed.append(payload)
        if failure == "exception":
            raise RuntimeError("Custody unavailable")
        if failure == "revoked":
            identity[2]["authorized"] = False
        if failure == "short":
            return b"x" * 63
        if failure == "long":
            return b"x" * 65
        if failure == "mutable":
            return bytearray(64)
        return identity[0].sign(payload)

    async def exercise():
        def handler(request):
            dispatched.append(request)
            return httpx.Response(200, json={})

        provider = await provider_for(identity, handler, signer=signer)
        if failure == "denied":
            identity[2]["authorized"] = False
        expected = (
            "not currently authorized"
            if failure in {"denied", "revoked"}
            else "request signing failed"
        )
        try:
            with pytest.raises(OllamaError, match=expected):
                await provider.chat(
                    [{"role": "user", "content": "hello"}],
                    model=requested_model,
                )
        finally:
            await provider.close()

    asyncio.run(exercise())
    selected = MODEL if requested_model is None else requested_model
    assert identity[2]["checked"]
    assert all(item == ("peer", ORIGIN, selected) for item in identity[2]["checked"])
    assert len(signed) == (0 if failure == "denied" else 1)
    assert dispatched == []


@pytest.mark.parametrize("requested_model", [None, "override:latest"])
def test_enrolled_buffered_stream_checks_model_before_delivery(identity, requested_model):
    selected = MODEL if requested_model is None else requested_model

    async def exercise():
        def unexpected_dispatch(request):
            raise AssertionError("Buffered delivery must not dispatch")

        provider = await provider_for(identity, unexpected_dispatch)

        async def completed_then_revoked(messages, *, model=None):
            assert model == selected
            identity[2]["authorized"] = False
            return {
                "model": selected,
                "message": {"content": "completed"},
                "done_reason": "stop",
            }

        provider.chat = completed_then_revoked
        delivered = []
        try:
            with pytest.raises(OllamaError, match="not currently authorized"):
                async for fragment in provider.stream_chat(
                    [{"role": "user", "content": "hello"}],
                    model=requested_model,
                ):
                    delivered.append(fragment)
            assert delivered == []
            assert identity[2]["checked"] == [("peer", ORIGIN, selected)]
        finally:
            await provider.close()

    asyncio.run(exercise())
