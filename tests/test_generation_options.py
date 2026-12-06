from __future__ import annotations

import asyncio
import json
from dataclasses import FrozenInstanceError

import httpx
import pytest

from jarvis.os_shell.inference_router import InferenceRouter
from jarvis.providers.generation_options import GenerationOptions
from jarvis.providers.llama_cpp import LlamaCppProvider
from jarvis.providers.ollama import OllamaProvider


@pytest.mark.parametrize(
    "values",
    [
        {"max_tokens": True},
        {"max_tokens": 0},
        {"max_tokens": 8193},
        {"max_tokens": 1.5},
        {"max_tokens": "8"},
        {"temperature": True},
        {"temperature": -0.1},
        {"temperature": 2.1},
        {"temperature": float("nan")},
        {"temperature": float("inf")},
        {"temperature": "0.2"},
    ],
)
def test_generation_options_reject_invalid_values(values):
    with pytest.raises(ValueError):
        GenerationOptions(**values)


def test_generation_options_are_immutable():
    options = GenerationOptions(max_tokens=17, temperature=0.8)
    with pytest.raises(FrozenInstanceError):
        options.max_tokens = 29


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["ollama", "llama_cpp"])
async def test_concurrent_generation_options_preserve_provider_defaults(backend):
    entered = asyncio.Event()
    release = asyncio.Event()
    seen = {}
    tasks = []

    async def handler(request):
        body = json.loads(request.content)
        seen[body["messages"][0]["content"]] = body
        if len(seen) == 3:
            entered.set()
        await release.wait()
        if backend == "ollama":
            return httpx.Response(
                200,
                json={
                    "model": "chat-model",
                    "message": {"role": "assistant", "content": "answer"},
                    "done": True,
                },
            )
        return httpx.Response(
            200,
            json={
                "model": "chat-model",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "answer"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    if backend == "ollama":
        provider = OllamaProvider("http://127.0.0.1:11434", "chat-model", "embed-model")
    else:
        provider = LlamaCppProvider("http://127.0.0.1:9931", "chat-model", max_tokens=512)
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(
        base_url=provider.base_url,
        transport=httpx.MockTransport(handler),
        trust_env=False,
        follow_redirects=False,
    )
    router = InferenceRouter(provider, default_model="chat-model")

    try:
        cases = [
            ("default", None),
            ("first", GenerationOptions(max_tokens=17, temperature=0.8)),
            ("second", GenerationOptions(max_tokens=29, temperature=0.1)),
        ]
        tasks = [
            asyncio.create_task(router.chat([{"role": "user", "content": label}], options=options))
            for label, options in cases
        ]
        await asyncio.wait_for(entered.wait(), timeout=10)
        release.set()
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=10)
        await router.chat([{"role": "user", "content": "after"}])

        for label, tokens, temperature in (
            ("first", 17, 0.8),
            ("second", 29, 0.1),
        ):
            body = seen[label]
            wire = body["options"] if backend == "ollama" else body
            token_field = "num_predict" if backend == "ollama" else "max_tokens"
            assert wire[token_field] == tokens
            assert wire["temperature"] == temperature

        for label in ("default", "after"):
            body = seen[label]
            wire = body["options"] if backend == "ollama" else body
            assert wire["temperature"] == 0.2
            if backend == "ollama":
                assert "num_predict" not in wire
                assert wire["num_ctx"] == provider.context_window
            else:
                assert wire["max_tokens"] == 512
        assert provider.temperature == 0.2
        if backend == "llama_cpp":
            assert provider.max_tokens == 512
    finally:
        release.set()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await provider.close()
