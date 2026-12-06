"""Assemble local chat and generation-bound authenticated peer routing.

The supplied Ollama provider remains borrowed. Embeddings, model discovery,
health checks and inbound federation retain their existing local binding.
Outbound peer clients are rebuilt from immutable enrollment snapshots and own
their connection pools until retirement succeeds.
"""

from __future__ import annotations

import asyncio
import re
import threading
from collections.abc import Sequence
from typing import Any

from ..config import Settings
from ..providers.federated import FederatedProvider
from ..providers.generation_options import GenerationOptions
from ..providers.llama_cpp import LlamaCppProvider
from ..providers.ollama import OllamaError, OllamaProvider
from .inference_router import (
    ChatProvider,
    ChatStream,
    InferenceRoute,
    InferenceRouter,
    PeerInferenceTarget,
)
from .peer_control import (
    PEER_INFERENCE_SCOPE,
    PeerEnrollmentResolver,
    PeerEnrollmentSnapshot,
    PeerInferenceEnrollment,
)


class InferenceEnrollmentError(OllamaError):
    """An authenticated enrollment generation could not be published safely."""


_FEDERATION_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$")


class _TrackedStream:
    """Release one peer-client lease exactly once when its stream finishes."""

    def __init__(self, stream: ChatStream, owner: _PeerClient) -> None:
        self._stream = stream
        self._owner = owner
        self._released = False

    def __aiter__(self) -> _TrackedStream:
        return self

    async def __anext__(self) -> dict[str, Any]:
        return await anext(self._stream)

    async def aclose(self) -> None:
        try:
            await self._stream.aclose()
        finally:
            self._release()

    def _release(self) -> None:
        if not self._released:
            self._released = True
            self._owner.release()


class _PeerClient:
    """Count active work so replacement never closes an in-flight client."""

    def __init__(self, provider: FederatedProvider) -> None:
        self.provider = provider
        self._lock = threading.RLock()
        self._active = 0
        self._retired = False
        self._closed = False
        self._closing = False

    def _acquire(self) -> None:
        with self._lock:
            if self._retired or self._closed or self._closing:
                raise InferenceEnrollmentError("Inference peer client has been retired")
            self._active += 1

    def release(self) -> None:
        with self._lock:
            if self._active < 1:
                raise RuntimeError("Inference peer client lease underflow")
            self._active -= 1

    def retire(self) -> None:
        with self._lock:
            self._retired = True

    async def chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        options: GenerationOptions | None = None,
    ) -> dict[str, Any]:
        self._acquire()
        try:
            return await self.provider.chat(
                messages,
                model=model,
                tools=tools,
                options=options,
            )
        finally:
            self.release()

    def stream_chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
    ) -> ChatStream:
        self._acquire()
        try:
            stream = self.provider.stream_chat(messages, model=model)
        except BaseException:
            self.release()
            raise
        return _TrackedStream(stream, self)

    async def close_if_idle(self) -> bool:
        """Close once idle, retaining all state when close fails or is cancelled."""
        with self._lock:
            if self._closed:
                return True
            if self._active or self._closing:
                return False
            self._closing = True
        try:
            await self.provider.close()
        except BaseException:
            with self._lock:
                self._closing = False
            raise
        with self._lock:
            self._closing = False
            self._closed = True
        return True


class _StableInferenceRouter:
    """Keep one application-visible router while atomically replacing tables."""

    def __init__(self, router: InferenceRouter) -> None:
        self._lock = threading.RLock()
        self._router = router

    @property
    def chat_model(self) -> str:
        with self._lock:
            return self._router.chat_model

    def replace(self, router: InferenceRouter) -> None:
        with self._lock:
            self._router = router

    async def chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        options: GenerationOptions | None = None,
        route: InferenceRoute | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            router = self._router
        return await router.chat(
            messages,
            model=model,
            tools=tools,
            options=options,
            route=route,
        )

    def stream_chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        route: InferenceRoute | None = None,
        close_before_terminal: bool = True,
    ) -> ChatStream:
        with self._lock:
            router = self._router
        return router.stream_chat(
            messages,
            model=model,
            route=route,
            close_before_terminal=close_before_terminal,
        )


class ChatInferenceRuntime:
    """Own local and authenticated peer clients behind one stable router."""

    def __init__(
        self,
        settings: Settings,
        ollama: OllamaProvider,
        *,
        peer_enrollments: PeerEnrollmentResolver | None = None,
        local_peer_id: str | None = None,
    ) -> None:
        settings.validate()
        if peer_enrollments is not None and (
            not isinstance(local_peer_id, str)
            or not _FEDERATION_IDENTIFIER_RE.fullmatch(local_peer_id)
            or local_peer_id == "local"
        ):
            raise ValueError("A non-reserved local peer identifier is required for enrollment")
        if peer_enrollments is None and local_peer_id is not None:
            raise ValueError("A local peer identifier requires an enrollment resolver")

        self._settings = settings
        self._ollama = ollama
        self._peer_enrollments = peer_enrollments
        self._local_peer_id = local_peer_id
        self._refresh_lock = asyncio.Lock()
        self._generation: int | None = None
        self._current_peers: tuple[_PeerClient, ...] = ()
        self._retired_peers: list[_PeerClient] = []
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
        self.router = _StableInferenceRouter(self._local_router())

    def _local_router(self) -> InferenceRouter:
        return InferenceRouter(self.local, default_model=self._settings.chat_model)

    def _authorize(
        self,
        *,
        generation: int,
        peer_key_id: str,
        peer_key_sha256: str,
        signer_key_id: str,
        tls_trust_id: str,
        peer_id: str,
        origin: str,
        model: str,
    ) -> bool:
        resolver = self._peer_enrollments
        assert resolver is not None
        return resolver.authorize(
            generation=generation,
            peer_id=peer_id,
            origin=origin,
            peer_key_id=peer_key_id,
            peer_key_sha256=peer_key_sha256,
            signer_key_id=signer_key_id,
            tls_trust_id=tls_trust_id,
            scope=PEER_INFERENCE_SCOPE,
            model=model,
        )

    def _build_peer(
        self,
        snapshot: PeerEnrollmentSnapshot,
        enrollment: PeerInferenceEnrollment,
    ) -> _PeerClient:
        assert self._local_peer_id is not None
        signer_key_id = enrollment.signer_key_id
        tls_trust_id = enrollment.tls_trust_id
        if not _FEDERATION_IDENTIFIER_RE.fullmatch(signer_key_id):
            raise InferenceEnrollmentError(
                "Peer signer key identifier is not valid for federation envelopes"
            )

        def authorize(peer_id: str, origin: str, model: str) -> bool:
            return self._authorize(
                generation=snapshot.generation,
                peer_key_id=enrollment.peer_key_id,
                peer_key_sha256=enrollment.peer_key_sha256,
                signer_key_id=signer_key_id,
                tls_trust_id=tls_trust_id,
                peer_id=peer_id,
                origin=origin,
                model=model,
            )

        provider = FederatedProvider(
            enrollment.origin,
            self._settings.chat_model,
            peer_id=enrollment.peer_id,
            local_peer_id=self._local_peer_id,
            key_id=signer_key_id,
            authorize=authorize,
            signer=enrollment.sign,
            timeout_seconds=self._settings.ollama_timeout_seconds,
            temperature=self._settings.temperature,
            ssl_context=enrollment.create_tls_context(),
        )
        return _PeerClient(provider)

    async def _close_retired(self, *, require_idle: bool) -> None:
        first_error: BaseException | None = None
        for client in tuple(self._retired_peers):
            try:
                closed = await client.close_if_idle()
            except BaseException as exc:  # noqa: BLE001 - preserve cancellation for retry
                if first_error is None:
                    first_error = exc
                continue
            if closed:
                self._retired_peers.remove(client)
            elif require_idle and first_error is None:
                first_error = RuntimeError("Active inference peer client could not be closed")
        if first_error is not None:
            raise first_error

    async def _retire_unpublished(
        self,
        clients: Sequence[_PeerClient],
        active_error: BaseException,
    ) -> None:
        for client in clients:
            client.retire()
            self._retired_peers.append(client)
        try:
            await self._close_retired(require_idle=False)
        except BaseException as close_error:  # noqa: BLE001 - preserve the active error
            active_error.add_note(
                f"Enrollment refresh cleanup also raised {type(close_error).__name__}"
            )

    async def refresh_enrollments(self) -> int | None:
        """Build and atomically publish one current authenticated generation."""
        resolver = self._peer_enrollments
        if resolver is None:
            return None
        async with self._refresh_lock:
            snapshot = resolver.snapshot()
            if not isinstance(snapshot, PeerEnrollmentSnapshot):
                raise TypeError("Enrollment resolver returned an invalid snapshot")
            if self._generation == snapshot.generation:
                await self._close_retired(require_idle=False)
                return snapshot.generation

            built: list[_PeerClient] = []
            try:
                for enrollment in snapshot.peers:
                    built.append(self._build_peer(snapshot, enrollment))
                if resolver.snapshot().generation != snapshot.generation:
                    raise InferenceEnrollmentError(
                        "Enrollment generation changed while peer clients were prepared"
                    )
                targets = tuple(
                    PeerInferenceTarget(
                        enrollment.peer_id,
                        client,
                        enrollment.models,
                    )
                    for enrollment, client in zip(snapshot.peers, built, strict=True)
                )
                replacement = InferenceRouter(
                    self.local,
                    default_model=self._settings.chat_model,
                    peers=targets,
                    authorized_peer_ids=tuple(target.peer_id for target in targets),
                )
            except BaseException as exc:
                await self._retire_unpublished(built, exc)
                raise

            previous = self._current_peers
            for client in previous:
                client.retire()
            self.router.replace(replacement)
            self._current_peers = tuple(built)
            self._generation = snapshot.generation
            for client in previous:
                self._retired_peers.append(client)
            await self._close_retired(require_idle=False)
            return snapshot.generation

    async def health(self, *, ollama_ready: bool | None = None) -> bool:
        """Check the selected local backend, reusing an existing Ollama probe."""
        if self._owned is not None:
            return await self._owned.health()
        if self.local is not self._ollama:
            # The owned llama.cpp client has already been closed.
            return False
        if ollama_ready is not None:
            return ollama_ready
        return await self._ollama.health()

    async def close(self) -> None:
        """Retire owned clients; borrowed Ollama remains caller-owned."""
        first_error: BaseException | None = None
        async with self._refresh_lock:
            if self._current_peers:
                for client in self._current_peers:
                    client.retire()
                self.router.replace(self._local_router())
                for client in self._current_peers:
                    self._retired_peers.append(client)
                self._current_peers = ()
            try:
                await self._close_retired(require_idle=True)
            except BaseException as exc:  # noqa: BLE001 - retry retains unclosed clients
                first_error = exc
            if self._owned is not None:
                try:
                    await self._owned.close()
                except BaseException as exc:  # noqa: BLE001 - preserve cancellation
                    if first_error is None:
                        first_error = exc
                else:
                    self._owned = None
            if first_error is not None:
                raise first_error

    @property
    def enrollment_generation(self) -> int | None:
        return self._generation

    @property
    def pending_peer_closes(self) -> int:
        return len(self._retired_peers)
