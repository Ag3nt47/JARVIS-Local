from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager, suppress
from copy import deepcopy

import httpx
import pytest

from jarvis.os_shell.inference_router import (
    InferenceRoute,
    InferenceRouter,
    PeerInferenceTarget,
)
from jarvis.providers.llama_cpp import LlamaCppProvider
from jarvis.providers.ollama import OllamaError, OllamaUnavailable

MODEL = "llama3:latest"
DONE = b"data: [DONE]\n\n"


def completion(message=None, reason="stop"):
    return {
        "model": MODEL,
        "choices": [
            {
                "index": 0,
                "message": message or {"role": "assistant", "content": "answer"},
                "finish_reason": reason,
            }
        ],
    }


def event(content=None, reason=None, *, delta=None):
    packet = {
        "model": MODEL,
        "choices": [
            {
                "index": 0,
                "delta": delta
                if delta is not None
                else ({} if content is None else {"content": content}),
                "finish_reason": reason,
            }
        ],
    }
    return b"data: " + json.dumps(packet, ensure_ascii=False).encode("utf-8") + b"\n\n"


class Body(httpx.AsyncByteStream):
    def __init__(self, items, *, block=False, close_error=None):
        self.items = items
        self.block = block
        self.close_error = close_error
        self.closed = False
        self.waiting = asyncio.Event()

    async def __aiter__(self):
        for item in self.items:
            await asyncio.sleep(0)
            if isinstance(item, BaseException):
                raise item
            yield item
        if self.block:
            self.waiting.set()
            await asyncio.Event().wait()

    async def aclose(self):
        self.closed = True
        if self.close_error is not None:
            raise self.close_error


def stream_response(body):
    return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=body)


@asynccontextmanager
async def provider_for(handler):
    provider = LlamaCppProvider("http://127.0.0.1:9931", MODEL)
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(
        base_url=provider.base_url,
        transport=httpx.MockTransport(handler),
        trust_env=False,
        follow_redirects=False,
    )
    try:
        yield provider
    finally:
        await provider.close()


@pytest.mark.parametrize(
    "url",
    [
        "http://192.168.1.10:9931",
        "http://example.com:9931",
        "http://127.0.0.1:9931/v1",
        "http://user:secret@127.0.0.1:9931",
        "http://127.0.0.1:9931?token=secret",
        "http://127.0.0.1:9931#fragment",
    ],
)
def test_endpoint_requires_a_loopback_root(url):
    with pytest.raises(ValueError, match="loopback"):
        LlamaCppProvider(url, MODEL)


@pytest.mark.asyncio
async def test_chat_preserves_tool_schema_and_normalizes_arguments():
    requests = []
    message = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "call-123",
                "type": "function",
                "function": {
                    "name": "find_files",
                    "arguments": '{"query":"project"}',
                },
            }
        ],
    }

    def respond(request):
        requests.append(request)
        return httpx.Response(200, json=completion(message, "tool_calls"))

    tools = [{"type": "function", "function": {"name": "find_files"}}]
    async with provider_for(respond) as provider:
        result = await provider.chat([{"role": "user", "content": "Find my project"}], tools=tools)
    body = json.loads(requests[0].content)
    assert requests[0].url.path == "/v1/chat/completions"
    assert body["tools"] == tools
    assert body["model"] == MODEL
    assert body["n"] == 1 and body["stream"] is False
    call = result["message"]["tool_calls"][0]
    assert call["id"] == "call-123"
    assert call["function"]["arguments"] == {"query": "project"}
    assert result["message"]["content"] == ""
    assert result["done"] is True
    assert result["backend"] == "llama_cpp"


@pytest.mark.asyncio
@pytest.mark.parametrize("explicit_id", [False, True])
async def test_tool_history_is_converted_without_mutating_input(explicit_id):
    requests = []
    call = {"function": {"name": "find_files", "arguments": {"query": "project"}}}
    if explicit_id:
        call["id"] = "original-id"
    messages = [
        {"role": "user", "content": "Find my project"},
        {"role": "assistant", "content": "", "tool_calls": [call]},
        {"role": "tool", "tool_name": "find_files", "content": '{"files":[]}'},
    ]
    original = deepcopy(messages)

    def respond(request):
        requests.append(request)
        return httpx.Response(200, json=completion())

    async with provider_for(respond) as provider:
        await provider.chat(messages)
    outgoing = json.loads(requests[0].content)["messages"]
    normalized_call = outgoing[1]["tool_calls"][0]
    identifier = normalized_call["id"]
    if explicit_id:
        assert identifier == "original-id"
    assert outgoing[2]["tool_call_id"] == identifier
    assert json.loads(normalized_call["function"]["arguments"]) == {"query": "project"}
    assert "tool_name" not in outgoing[2]
    assert messages == original


@pytest.mark.asyncio
async def test_ambiguous_tool_results_fail_before_sending():
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(200, json=completion())

    calls = [
        {"id": identifier, "function": {"name": "find_files", "arguments": {}}}
        for identifier in ("first", "second")
    ]
    messages = [
        {"role": "assistant", "content": "", "tool_calls": calls},
        {"role": "tool", "tool_name": "find_files", "content": "{}"},
    ]
    async with provider_for(respond) as provider:
        with pytest.raises(OllamaError, match="ambiguous"):
            await provider.chat(messages)
    assert requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize(
    "error_type",
    [httpx.ConnectError, httpx.ReadTimeout, httpx.ReadError, httpx.RemoteProtocolError],
)
async def test_transport_errors_are_typed_without_retry(error_type, streaming):
    requests = []

    def fail(request):
        requests.append(request)
        raise error_type("disconnected", request=request)

    async with provider_for(fail) as provider:
        with pytest.raises(OllamaUnavailable):
            if streaming:
                async for _ in provider.stream_chat([]):
                    pass
            else:
                await provider.chat([], tools=[{"type": "function", "function": {"name": "test"}}])
    assert len(requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("error_type", [httpx.LocalProtocolError, httpx.DecodingError])
async def test_other_request_errors_do_not_permit_fallback(error_type, streaming):
    def fail(request):
        raise error_type("invalid request or encoding", request=request)

    async with provider_for(fail) as provider:
        with pytest.raises(OllamaError) as caught:
            if streaming:
                async for _ in provider.stream_chat([]):
                    pass
            else:
                await provider.chat([])
    assert not isinstance(caught.value, OllamaUnavailable)


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("status", [302, 400, 401, 500])
async def test_http_errors_do_not_retry_or_permit_fallback(status, streaming):
    requests = []

    def respond(request):
        requests.append(request)
        return httpx.Response(
            status,
            headers={"location": "http://example.com/"},
            json={"error": "tool request rejected"},
        )

    async with provider_for(respond) as provider:
        with pytest.raises(OllamaError) as caught:
            if streaming:
                async for _ in provider.stream_chat([]):
                    pass
            else:
                await provider.chat([], tools=[{"type": "function", "function": {"name": "test"}}])
    assert not isinstance(caught.value, OllamaUnavailable)
    assert len(requests) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        [],
        {},
        {"choices": []},
        {"choices": [{}, {}]},
        completion({"role": "assistant", "content": 12}),
        completion(reason=None),
        completion(reason="tool_calls"),
        completion(
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call",
                        "function": {"name": "test", "arguments": "[]"},
                    }
                ],
            },
            "tool_calls",
        ),
    ],
)
async def test_invalid_completions_are_response_errors(payload):
    def respond(request):
        return httpx.Response(200, json=payload)

    async with provider_for(respond) as provider:
        with pytest.raises(OllamaError) as caught:
            await provider.chat([])
    assert not isinstance(caught.value, OllamaUnavailable)


@pytest.mark.asyncio
async def test_stream_preserves_terminal_content_and_closes_before_completion():
    body = Body(
        [
            b"\xef\xbb\xbf: keepalive\r\n\r\n",
            event(delta={"role": "assistant"}),
            event("hello"),
            event(" world", "stop"),
            DONE,
            b"unread",
        ]
    )
    async with provider_for(lambda request: stream_response(body)) as provider:
        iterator = provider.stream_chat([])
        try:
            first = await anext(iterator)
            assert first["content"] == "hello"
            assert first["done"] is False
            assert not body.closed
            terminal = await anext(iterator)
            assert terminal["content"] == " world"
            assert terminal["done"] is True
            assert terminal["done_reason"] == "stop"
            assert body.closed
            with pytest.raises(StopAsyncIteration):
                await anext(iterator)
        finally:
            await iterator.aclose()


@pytest.mark.asyncio
async def test_stream_handles_split_utf8_multiline_data_and_usage():
    packet = {
        "model": MODEL,
        "choices": [
            {
                "index": 0,
                "delta": {"content": "\u00e9"},
                "finish_reason": "length",
            }
        ],
    }
    text = json.dumps(packet, ensure_ascii=False, indent=2)
    encoded = ("".join(f"data: {line}\n" for line in text.splitlines()) + "\n").encode("utf-8")
    usage = b'data: {"choices":[],"usage":{"completion_tokens":1}}\n\n'
    body = Body([bytes([value]) for value in encoded] + [usage, DONE])
    async with provider_for(lambda request: stream_response(body)) as provider:
        fragments = [item async for item in provider.stream_chat([])]
    assert len(fragments) == 1
    assert fragments[0]["content"] == "\u00e9"
    assert fragments[0]["done_reason"] == "length"
    assert fragments[0]["usage"] == {"completion_tokens": 1}
    assert body.closed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "items",
    [
        [],
        [event("partial")],
        [event("", "stop")],
        [DONE],
        [b"data: not-json\n\n"],
        [b"data: []\n\n"],
        [event("", "unknown"), DONE],
        [event("", "stop"), event("late"), DONE],
        [event("", "stop"), b"data: [DONE]"],
        [event(delta={"tool_calls": [{"index": 0}]}), DONE],
    ],
)
async def test_malformed_or_incomplete_streams_never_report_success(items):
    body = Body(items)
    async with provider_for(lambda request: stream_response(body)) as provider:
        with pytest.raises(OllamaError) as caught:
            async for fragment in provider.stream_chat([]):
                assert fragment["done"] is False
    assert not isinstance(caught.value, OllamaUnavailable)
    assert body.closed


@pytest.mark.asyncio
async def test_partial_stream_close_releases_response():
    body = Body([event("partial")], block=True)
    async with provider_for(lambda request: stream_response(body)) as provider:
        iterator = provider.stream_chat([])
        try:
            assert (await anext(iterator))["content"] == "partial"
        finally:
            await iterator.aclose()
        assert body.closed


@pytest.mark.asyncio
async def test_cancelled_read_propagates_and_releases_response():
    body = Body([], block=True)
    async with provider_for(lambda request: stream_response(body)) as provider:
        iterator = provider.stream_chat([])
        reader = asyncio.create_task(anext(iterator))
        try:
            await asyncio.wait_for(body.waiting.wait(), timeout=5)
            reader.cancel()
            with pytest.raises(asyncio.CancelledError):
                await reader
            assert body.closed
        finally:
            reader.cancel()
            with suppress(asyncio.CancelledError):
                await reader
            await iterator.aclose()


@pytest.mark.asyncio
async def test_cleanup_failure_preserves_the_original_response_error():
    body = Body([b"data: not-json\n\n"], close_error=RuntimeError("cleanup failed"))
    async with provider_for(lambda request: stream_response(body)) as provider:
        with pytest.raises(OllamaError, match="invalid JSON") as caught:
            async for _ in provider.stream_chat([]):
                pass
    assert body.closed
    assert any("cleanup" in note for note in caught.value.__notes__)


class Peer:
    def __init__(self):
        self.calls = 0

    async def chat(self, messages, *, model=None, tools=None):
        self.calls += 1
        return {"message": {"content": "peer"}, "model": model, "done": True}

    async def stream_chat(self, messages, *, model=None):
        self.calls += 1
        yield {"content": "peer", "model": model, "done": True}


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
async def test_adapter_transport_failure_reaches_an_authorized_router_peer(streaming):
    def fail(request):
        raise httpx.ConnectError("offline", request=request)

    peer = Peer()
    async with provider_for(fail) as provider:
        router = InferenceRouter(
            provider,
            default_model=MODEL,
            peers=[PeerInferenceTarget("mac", peer, frozenset({MODEL}))],
            authorized_peer_ids={"mac"},
            default_route=InferenceRoute(("local", "mac")),
        )
        if streaming:
            fragments = [item async for item in router.stream_chat([])]
            assert fragments
            assert all(item["inference"]["target"] == "mac" for item in fragments)
        else:
            assert (await router.chat([]))["inference"]["target"] == "mac"
    assert peer.calls == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("reverse_results", [False, True])
async def test_same_function_results_preserve_explicit_call_ids(reverse_results):
    requests = []
    calls = [
        {
            "id": identifier,
            "type": "function",
            "function": {
                "name": "find_files",
                "arguments": {"query": identifier},
            },
        }
        for identifier in ("first", "second")
    ]
    results = [
        {
            "role": "tool",
            "tool_name": "find_files",
            "tool_call_id": identifier,
            "content": json.dumps({"result": identifier}),
        }
        for identifier in ("first", "second")
    ]
    if reverse_results:
        results.reverse()
    messages = [
        {"role": "user", "content": "Find both projects"},
        {"role": "assistant", "content": "", "tool_calls": calls},
        *results,
    ]
    original = deepcopy(messages)

    def respond(request):
        requests.append(request)
        return httpx.Response(200, json=completion())

    async with provider_for(respond) as provider:
        await provider.chat(messages)

    assert len(requests) == 1
    outgoing = json.loads(requests[0].content)["messages"]
    assert [call["id"] for call in outgoing[1]["tool_calls"]] == ["first", "second"]
    for result in outgoing[2:]:
        assert json.loads(result["content"])["result"] == result["tool_call_id"]
        assert "tool_name" not in result
    assert [result["tool_call_id"] for result in outgoing[2:]] == [
        result["tool_call_id"] for result in results
    ]
    assert messages == original


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 204, 302, 401, 500, 503])
async def test_health_accepts_only_200_without_reading_body(status):
    class ProbeBody(httpx.AsyncByteStream):
        def __init__(self):
            self.reads = 0
            self.closed = False

        async def __aiter__(self):
            self.reads += 1
            yield b"readiness does not depend on this body"

        async def aclose(self):
            self.closed = True

    body = ProbeBody()
    requests = []

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/health"
        requests.append(request)
        return httpx.Response(
            status,
            headers={"location": "http://127.0.0.1:9999/unexpected"},
            stream=body,
        )

    provider = LlamaCppProvider("http://127.0.0.1:8080", MODEL)
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(
        base_url=provider.base_url,
        transport=httpx.MockTransport(handler),
        follow_redirects=True,
        trust_env=False,
    )
    try:
        assert await provider.health() is (status == 200)
        assert len(requests) == 1
        assert body.reads == 0
        assert body.closed
    finally:
        await provider.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure", [httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError]
)
async def test_health_transport_failure_is_not_ready(failure):
    def handler(request):
        raise failure("probe unavailable", request=request)

    provider = LlamaCppProvider("http://127.0.0.1:8080", MODEL)
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(
        base_url=provider.base_url,
        transport=httpx.MockTransport(handler),
        trust_env=False,
    )
    try:
        assert await provider.health() is False
    finally:
        await provider.close()
