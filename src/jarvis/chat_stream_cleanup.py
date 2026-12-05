"""Bound streaming generation and retain ownership of deferred cleanup."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import suppress
from typing import Any


class ChatStreamBusy(RuntimeError):
    """Streaming capacity is exhausted or application shutdown has begun."""


class ChatStreamCleanup:
    """One application's reservations, responses, and deferred cleanup tasks."""

    def __init__(self, *, capacity: int = 16) -> None:
        if capacity < 1:
            raise ValueError("Streaming capacity must be positive")
        self._capacity = capacity
        self._accepting = True
        self._leases: set[ChatStreamLease] = set()
        self._tasks: set[asyncio.Task[None]] = set()

    @property
    def tasks(self) -> frozenset[asyncio.Task[None]]:
        return frozenset(self._tasks)

    @property
    def reserved(self) -> int:
        return len(self._leases)

    def reserve(self) -> ChatStreamLease:
        if not self._accepting or len(self._leases) >= self._capacity:
            raise ChatStreamBusy("Chat streaming is busy; retry shortly")
        lease = ChatStreamLease(self)
        self._leases.add(lease)
        return lease

    def stop_admission(self) -> None:
        self._accepting = False

    def _work(self, current: asyncio.Task[Any] | None) -> set[asyncio.Task[Any]]:
        tasks: set[asyncio.Task[Any]] = set(self._tasks)
        for lease in self._leases:
            response = lease._response
            if response is not None and response is not current:
                tasks.add(response)
        return {task for task in tasks if not task.done()}

    async def shutdown(self, *, timeout: float = 2.0) -> None:
        """Cancel responses and drain cleanup within one shared deadline."""
        self.stop_admission()
        current = asyncio.current_task()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, timeout)

        for lease in tuple(self._leases):
            response = lease._response
            if response is None or response.done():
                lease.response_finished()
            elif response is not current:
                response.cancel()

        # Let response finalizers start cleanup before cancelling that cleanup.
        work = self._work(current)
        if work:
            remaining = max(0.0, deadline - loop.time())
            await asyncio.wait(work, timeout=remaining / 2)

        for task in tuple(self._tasks):
            if not task.done():
                task.cancel()

        work = self._work(current)
        if work:
            await asyncio.wait(work, timeout=max(0.0, deadline - loop.time()))
        # Uncooperative tasks remain owned and retain their reservations.


class ChatStreamLease:
    """Hold a reservation until the provider's cleanup actually finishes."""

    def __init__(self, owner: ChatStreamCleanup) -> None:
        self._owner = owner
        self._response: asyncio.Task[Any] | None = None
        self._cleanup: asyncio.Task[None] | None = None

    def bind_response(self) -> None:
        if not self._owner._accepting or self not in self._owner._leases:
            raise ChatStreamBusy("Chat streaming is shutting down")
        self._response = asyncio.current_task()

    def response_finished(self) -> None:
        self._response = None
        if self._cleanup is None or self._cleanup.done():
            self._owner._leases.discard(self)

    def _finished(self, task: asyncio.Task[None]) -> None:
        self._owner._tasks.discard(task)
        if self._response is None or self._response.done():
            self._owner._leases.discard(self)
        if not task.cancelled():
            task.exception()

    async def close(
        self,
        upstream: AsyncGenerator[dict[str, Any], None],
        pending: asyncio.Task[dict[str, Any]] | None,
        *,
        timeout: float,
    ) -> bool:
        if self._cleanup is None:
            if self not in self._owner._leases:
                raise RuntimeError("Streaming reservation was already released")

            async def finish() -> None:
                if pending is not None:
                    pending.cancel()
                    with suppress(asyncio.CancelledError, Exception):
                        await pending
                # Never close a generator while its anext is still running.
                await upstream.aclose()

            self._cleanup = asyncio.create_task(finish())
            self._owner._tasks.add(self._cleanup)
            self._cleanup.add_done_callback(self._finished)

        ready, _ = await asyncio.wait({self._cleanup}, timeout=max(0.0, timeout))
        if ready:
            self._cleanup.result()
        return bool(ready)
