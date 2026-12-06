"""Assemble chat routing and own additional local chat clients.

The supplied Ollama provider remains borrowed. Embeddings, model discovery,
health checks and inbound federation retain their existing Ollama binding.
"""

from __future__ import annotations

from ..config import Settings
from ..providers.llama_cpp import LlamaCppProvider
from ..providers.ollama import OllamaProvider
from .inference_router import ChatProvider, InferenceRouter


class ChatInferenceRuntime:
    """Own an optional llama.cpp client and expose a configured chat router."""

    def __init__(self, settings: Settings, ollama: OllamaProvider) -> None:
        settings.validate()
        self._ollama = ollama
        self.local: ChatProvider = ollama
        self._owned: LlamaCppProvider | None = None
        if settings.inference_backend == "llama_cpp":
            self._owned = LlamaCppProvider(
                settings.llama_cpp_base_url,
                settings.chat_model,
                timeout_seconds=settings.ollama_timeout_seconds,
                temperature=settings.temperature,
                max_tokens=settings.llama_cpp_max_tokens,
            )
            self.local = self._owned
        self.router = InferenceRouter(
            self.local,
            default_model=settings.chat_model,
        )

    async def health(self, *, ollama_ready: bool | None = None) -> bool:
        """Check the selected backend, reusing an existing Ollama probe."""
        if self._owned is not None:
            return await self._owned.health()
        if self.local is not self._ollama:
            # The owned llama.cpp client has already been closed.
            return False
        if ollama_ready is not None:
            return ollama_ready
        return await self._ollama.health()

    async def close(self) -> None:
        """Close the owned client; its caller retains ownership of Ollama."""
        if self._owned is not None:
            await self._owned.close()
            self._owned = None
