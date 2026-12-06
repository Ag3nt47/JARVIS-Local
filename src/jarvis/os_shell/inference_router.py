"""Route chat through explicitly configured local or authenticated peer adapters.

This module borrows providers; their owners manage connection lifetimes. Keep
embeddings, health checks and model discovery on the existing local provider.

Peer adapters enforce live authentication and revocation. Only a normalized
OllamaUnavailable permits another attempt, following the saved route order.
Application errors and malformed responses never trigger fallback. This routes
whole models; distributed layer execution belongs in a separate adapter.
"""

from __future__ import annotations

import sys
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from ..providers.generation_options import GenerationOptions
from ..providers.ollama import OllamaError, OllamaUnavailable


class InferenceUnavailable(OllamaUnavailable):
    """An adapter reports a transport failure eligible for configured fallback."""


class InferenceRouteError(OllamaError):
    """A requested route or normalized provider response is invalid."""


class ChatStream(Protocol):
    def __aiter__(self) -> ChatStream: ...

    async def __anext__(self) -> dict[str, Any]: ...

    async def aclose(self) -> None: ...


class ChatProvider(Protocol):
    async def chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        options: GenerationOptions | None = None,
    ) -> dict[str, Any]: ...

    def stream_chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
    ) -> ChatStream: ...


@dataclass(frozen=True, slots=True)
class InferenceRoute:
    targets: tuple[str, ...] = ("local",)

    def __post_init__(self) -> None:
        if isinstance(self.targets, str):
            raise TypeError("Route targets must be a sequence of identifiers")
        targets = tuple(self.targets)
        if not targets or any(
            not isinstance(item, str) or not item or item != item.strip() for item in targets
        ):
            raise ValueError("Route targets must contain nonempty identifiers")
        if len(set(targets)) != len(targets):
            raise ValueError("Route targets must be unique")
        object.__setattr__(self, "targets", targets)


@dataclass(frozen=True, slots=True)
class PeerInferenceTarget:
    peer_id: str
    provider: ChatProvider
    models: frozenset[str]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.peer_id, str)
            or not self.peer_id
            or self.peer_id != self.peer_id.strip()
            or self.peer_id == "local"
        ):
            raise ValueError("Peer identifier is invalid or reserved")
        if isinstance(self.models, str):
            raise TypeError("Peer models must be a collection of model identifiers")
        models = frozenset(self.models)
        if any(not isinstance(item, str) or not item.strip() for item in models):
            raise ValueError("Peer model identifiers must be nonempty strings")
        object.__setattr__(self, "models", models)


async def _close_stream(stream: ChatStream, active_error: BaseException | None) -> None:
    try:
        await stream.aclose()
    except Exception as close_error:
        if active_error is None:
            raise
        active_error.add_note(f"Inference stream cleanup also raised {type(close_error).__name__}")


class InferenceRouter:
    def __init__(
        self,
        local: ChatProvider,
        *,
        default_model: str,
        peers: Sequence[PeerInferenceTarget] = (),
        authorized_peer_ids: Collection[str] = (),
        default_route: InferenceRoute | None = None,
    ) -> None:
        if not isinstance(default_model, str) or not default_model.strip():
            raise ValueError("A default model is required")
        if isinstance(authorized_peer_ids, str):
            raise TypeError("Authorized peers must be a collection of identifiers")
        self.chat_model = default_model
        self._local = local
        self._peers = {peer.peer_id: peer for peer in peers}
        if len(self._peers) != len(peers):
            raise ValueError("Peer identifiers must be unique")
        self._authorized = frozenset(authorized_peer_ids)
        self._default_route = default_route or InferenceRoute()
        self._check_targets(self._default_route)

    def _check_targets(self, route: InferenceRoute) -> None:
        for target in route.targets:
            if target == "local":
                continue
            if target not in self._peers:
                raise InferenceRouteError(f"Unknown inference peer: {target}")
            if target not in self._authorized:
                raise InferenceRouteError(f"Inference peer is not authorized: {target}")

    def _resolve(
        self, model: str | None, route: InferenceRoute | None
    ) -> tuple[str, tuple[tuple[str, ChatProvider], ...]]:
        selected = self.chat_model if model is None else model
        if not isinstance(selected, str) or not selected.strip():
            raise InferenceRouteError("A nonempty model identifier is required")
        plan = self._default_route if route is None else route
        self._check_targets(plan)
        candidates: list[tuple[str, ChatProvider]] = []
        for target in plan.targets:
            if target == "local":
                candidates.append((target, self._local))
            else:
                peer = self._peers[target]
                if selected in peer.models:
                    candidates.append((target, peer.provider))
        if not candidates:
            raise InferenceRouteError("No configured target advertises the requested model")
        return selected, tuple(candidates)

    @staticmethod
    def _stamp(packet: dict[str, Any], target: str) -> dict[str, Any]:
        return {
            **packet,
            "inference": {"target": target, "mode": "whole_model"},
        }

    async def chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        options: GenerationOptions | None = None,
        route: InferenceRoute | None = None,
    ) -> dict[str, Any]:
        selected, candidates = self._resolve(model, route)
        last_error: OllamaUnavailable | None = None
        request_options: dict[str, Any] = {} if options is None else {"options": options}
        for target, provider in candidates:
            try:
                payload = await provider.chat(
                    messages, model=selected, tools=tools, **request_options
                )
            except OllamaUnavailable as exc:
                last_error = exc
                continue
            message = payload.get("message") if isinstance(payload, dict) else None
            if not isinstance(message, dict) or not isinstance(message.get("content", ""), str):
                raise InferenceRouteError("Inference returned an invalid chat message")
            return self._stamp(payload, target)
        raise InferenceUnavailable("Configured inference targets are unavailable") from last_error

    async def stream_chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        route: InferenceRoute | None = None,
        close_before_terminal: bool = True,
    ):
        """Close upstream before terminal delivery by default.

        With close_before_terminal=False, the consumer must close this
        iterator and handle cleanup errors before publishing success.
        """
        selected, candidates = self._resolve(model, route)
        last_error: OllamaUnavailable | None = None
        for target, provider in candidates:
            try:
                stream = provider.stream_chat(messages, model=selected)
            except OllamaUnavailable as exc:
                last_error = exc
                continue

            emitted = False
            unavailable: OllamaUnavailable | None = None
            terminal: dict[str, Any] | None = None
            try:
                while True:
                    try:
                        packet = await anext(stream)
                    except StopAsyncIteration as exc:
                        raise InferenceRouteError(
                            "Inference stream ended before completion"
                        ) from exc
                    except OllamaUnavailable as exc:
                        if emitted:
                            raise
                        unavailable = exc
                        break

                    if (
                        not isinstance(packet, dict)
                        or not isinstance(packet.get("content"), str)
                        or not isinstance(packet.get("done"), bool)
                        or not isinstance(packet.get("model", selected), str)
                    ):
                        raise InferenceRouteError("Inference returned an invalid stream fragment")

                    fragment = self._stamp(
                        {**packet, "model": packet.get("model", selected)}, target
                    )
                    if packet["done"]:
                        terminal = fragment
                        if not close_before_terminal:
                            yield terminal
                            return
                        break
                    emitted = True
                    yield fragment
            finally:
                active_error = sys.exception()
                if (
                    not close_before_terminal
                    and terminal is not None
                    and isinstance(active_error, GeneratorExit)
                ):
                    # Normal terminal closure must expose cleanup failures.
                    active_error = None
                await _close_stream(stream, active_error)

            if unavailable is not None:
                last_error = unavailable
                continue

            # Close the upstream iterator before exposing successful completion.
            assert terminal is not None
            yield terminal
            return

        raise InferenceUnavailable("Configured inference targets are unavailable") from last_error
