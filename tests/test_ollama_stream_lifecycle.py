from __future__ import annotations

import asyncio
from contextlib import suppress

import httpx
import pytest

from jarvis.providers.ollama import OllamaError, OllamaProvider

PARTIAL = b'{"message":{"content":"Hel"},"done":false}\n'


class PacketStream(httpx.AsyncByteStream):
    def __init__(self, chunks, *, fail=False, block=False):
        self.chunks = chunks
        self.fail = fail
        self.block = block
        self.closed = False
        self.reads = 0
        self.waiting = asyncio.Event()

    async def __aiter__(self):
        for chunk in self.chunks:
            self.reads += 1
            yield chunk
        if self.fail:
            raise httpx.ReadError("worker disconnected")
        if self.block:
            self.waiting.set()
            await asyncio.Event().wait()

    async def aclose(self):
        self.closed = True


async def provider_for(stream):
    provider = OllamaProvider(
        "http://127.0.0.1:11434", "chat-model", "embed-model", timeout_seconds=1
    )
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(
        base_url=provider.base_url,
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, stream=stream)
        ),
    )
    return provider


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("packet", "error"),
    [
        (b"", "ended before completion"),
        (PARTIAL, "ended before completion"),
        (b'{"message":{"content":"partial"}}\n', "ended before completion"),
        (b"not-json\n", "invalid"),
        (b"[]\n", "invalid"),
        (b"null\n", "invalid"),
        (b'{"error":"worker failed","done":true}\n', "streaming error"),
        (b'{"error":""}\n', "streaming error"),
        (b'{"error":null}\n', "streaming error"),
        (b'{"message":null,"done":true}\n', "invalid"),
        (b'{"message":{"content":null},"done":true}\n', "invalid"),
        (b'{"message":{},"done":"false"}\n', "invalid"),
        (b'{"message":{},"done":null}\n', "invalid"),
        (b'{"message":{},"done":true,"model":null}\n', "invalid"),
    ],
)
async def test_invalid_or_incomplete_stream_fails_and_closes(packet, error):
    stream = PacketStream([packet])
    provider = await provider_for(stream)
    try:
        with pytest.raises(OllamaError, match=error):
            async for _ in provider.stream_chat([]):
                pass
        assert stream.closed
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_terminal_content_is_preserved_and_connection_closes_before_delivery():
    stream = PacketStream(
        [
            PARTIAL,
            b'{"message":{"content":"lo"},"done":true}\n',
            b"must-not-be-read\n",
        ]
    )
    provider = await provider_for(stream)
    fragments = provider.stream_chat([])
    try:
        first = await anext(fragments)
        terminal = await anext(fragments)
        assert first == {"content": "Hel", "done": False, "model": "chat-model"}
        assert terminal == {"content": "lo", "done": True, "model": "chat-model"}
        assert stream.closed
        assert stream.reads == 2
        with pytest.raises(StopAsyncIteration):
            await anext(fragments)
    finally:
        await fragments.aclose()
        await provider.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "terminal",
    [b'{"done":true}\n', b'{"message":{},"done":true}\n'],
)
async def test_metadata_only_completion_and_missing_fields_use_defaults(terminal):
    stream = PacketStream([b'{"message":{}}\n', terminal])
    provider = await provider_for(stream)
    try:
        fragments = [item async for item in provider.stream_chat([])]
        assert fragments == [
            {"content": "", "done": False, "model": "chat-model"},
            {"content": "", "done": True, "model": "chat-model"},
        ]
        assert stream.closed
    finally:
        await provider.close()


@pytest.mark.asyncio
async def test_read_failure_after_partial_output_is_reported_and_closed():
    stream = PacketStream([PARTIAL], fail=True)
    provider = await provider_for(stream)
    fragments = provider.stream_chat([])
    try:
        assert (await anext(fragments))["content"] == "Hel"
        with pytest.raises(OllamaError, match="interrupted"):
            await anext(fragments)
        assert stream.closed
    finally:
        await fragments.aclose()
        await provider.close()


@pytest.mark.asyncio
async def test_explicit_stream_close_releases_connection_after_partial_output():
    stream = PacketStream([PARTIAL], block=True)
    provider = await provider_for(stream)
    fragments = provider.stream_chat([])
    try:
        await anext(fragments)
        await fragments.aclose()
        assert stream.closed
    finally:
        await fragments.aclose()
        await provider.close()


@pytest.mark.asyncio
async def test_cancellation_during_blocked_read_propagates_and_closes_connection():
    stream = PacketStream([PARTIAL], block=True)
    provider = await provider_for(stream)
    fragments = provider.stream_chat([])
    reader = None
    try:
        await anext(fragments)
        reader = asyncio.create_task(anext(fragments))
        await asyncio.wait_for(stream.waiting.wait(), timeout=5)
        reader.cancel()
        with pytest.raises(asyncio.CancelledError):
            await reader
        assert stream.closed
    finally:
        if reader is not None:
            reader.cancel()
            with suppress(asyncio.CancelledError):
                await reader
        await fragments.aclose()
        await provider.close()
