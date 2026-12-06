from __future__ import annotations

import asyncio
from contextlib import suppress

import pytest

from jarvis.chat_stream_cleanup import ChatStreamBusy, ChatStreamCleanup


class BlockingClose:
    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.cancelled = asyncio.Event()
        self.closed = asyncio.Event()

    async def aclose(self) -> None:
        self.entered.set()
        while not self.release.is_set():
            try:
                await self.release.wait()
            except asyncio.CancelledError:
                self.cancelled.set()
        self.closed.set()


async def drain(owner: ChatStreamCleanup) -> None:
    tasks = owner.tasks
    if tasks:
        _, pending = await asyncio.wait(tasks, timeout=2)
        assert not pending
    await asyncio.sleep(0)
    assert not owner.tasks
    assert owner.reserved == 0


def test_capacity_is_reserved_and_isolated_between_applications():
    first = ChatStreamCleanup(capacity=1)
    second = ChatStreamCleanup(capacity=1)
    lease = first.reserve()
    other = second.reserve()
    with pytest.raises(ChatStreamBusy):
        first.reserve()

    lease.response_finished()
    assert first.reserved == 0
    assert second.reserved == 1
    replacement = first.reserve()
    replacement.response_finished()
    other.response_finished()


@pytest.mark.asyncio
async def test_shutdown_releases_unstarted_responses_and_stops_admission():
    owner = ChatStreamCleanup(capacity=1)
    owner.reserve()
    await owner.shutdown(timeout=0.05)
    assert owner.reserved == 0
    with pytest.raises(ChatStreamBusy):
        owner.reserve()


@pytest.mark.asyncio
async def test_response_timeout_retains_capacity_until_cleanup_finishes():
    owner = ChatStreamCleanup(capacity=1)
    lease = owner.reserve()
    upstream = BlockingClose()
    try:
        await lease.close(upstream, None, timeout=0.01)
        assert upstream.entered.is_set()
        assert not upstream.closed.is_set()
        lease.response_finished()
        assert owner.reserved == 1
        assert len(owner.tasks) == 1
        with pytest.raises(ChatStreamBusy):
            owner.reserve()
    finally:
        upstream.release.set()
        await drain(owner)

    replacement = owner.reserve()
    replacement.response_finished()


@pytest.mark.asyncio
async def test_shutdown_is_bounded_when_provider_close_ignores_cancellation():
    owner = ChatStreamCleanup(capacity=1)
    lease = owner.reserve()
    upstream = BlockingClose()
    shutdown = None
    try:
        await lease.close(upstream, None, timeout=0.01)
        lease.response_finished()
        shutdown = asyncio.create_task(owner.shutdown(timeout=0.05))
        _, pending = await asyncio.wait({shutdown}, timeout=1)
        assert not pending
        shutdown.result()
        assert upstream.cancelled.is_set()
        assert owner.reserved == 1
        assert len(owner.tasks) == 1
        with pytest.raises(ChatStreamBusy):
            owner.reserve()
    finally:
        upstream.release.set()
        if shutdown is not None:
            await shutdown
        await drain(owner)


@pytest.mark.asyncio
async def test_shutdown_cancels_response_and_finishes_cleanup_before_return():
    owner = ChatStreamCleanup(capacity=1)
    lease = owner.reserve()
    entered = asyncio.Event()
    closed = asyncio.Event()

    class Upstream:
        async def aclose(self):
            closed.set()

    async def response():
        lease.bind_response()
        entered.set()
        try:
            await asyncio.Event().wait()
        finally:
            try:
                await lease.close(Upstream(), None, timeout=0.05)
            finally:
                lease.response_finished()

    serving = asyncio.create_task(response())
    try:
        await entered.wait()
        await owner.shutdown(timeout=0.5)
        assert serving.done()
        assert closed.is_set()
        await drain(owner)
    finally:
        if not serving.done():
            serving.cancel()
        with suppress(asyncio.CancelledError):
            await serving


@pytest.mark.asyncio
async def test_failed_cleanup_releases_capacity_and_propagates_error():
    owner = ChatStreamCleanup(capacity=1)
    lease = owner.reserve()

    class Upstream:
        async def aclose(self):
            raise RuntimeError("cleanup failed")

    with pytest.raises(RuntimeError, match="cleanup failed"):
        await lease.close(Upstream(), None, timeout=0.5)
    await drain(owner)
    replacement = owner.reserve()
    replacement.response_finished()


@pytest.mark.asyncio
async def test_resistant_generation_is_retained_until_it_can_be_closed():
    owner = ChatStreamCleanup(capacity=1)
    lease = owner.reserve()
    entered = asyncio.Event()
    cancelled = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()

    async def generate():
        entered.set()
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                cancelled.set()
        return {"content": "", "done": True}

    class Upstream:
        async def aclose(self):
            closed.set()

    pending = asyncio.create_task(generate())
    try:
        await entered.wait()
        await lease.close(Upstream(), pending, timeout=0.01)
        lease.response_finished()
        assert cancelled.is_set()
        assert not closed.is_set()
        assert owner.reserved == 1
        with pytest.raises(ChatStreamBusy):
            owner.reserve()

        await owner.shutdown(timeout=0.05)
        assert not pending.done()
        assert owner.reserved == 1
        assert len(owner.tasks) == 1
    finally:
        release.set()
        await drain(owner)
        await pending
    assert closed.is_set()


@pytest.mark.asyncio
async def test_finished_cleanup_keeps_active_response_owned_until_shutdown():
    owner = ChatStreamCleanup(capacity=1)
    lease = owner.reserve()
    cleaned = asyncio.Event()

    class Upstream:
        async def aclose(self):
            pass

    async def response():
        lease.bind_response()
        try:
            assert await lease.close(Upstream(), None, timeout=0.5)
            cleaned.set()
            await asyncio.Event().wait()
        finally:
            lease.response_finished()

    serving = asyncio.create_task(response())
    try:
        await asyncio.wait_for(cleaned.wait(), timeout=2)
        await asyncio.sleep(0)
        assert not owner.tasks
        assert owner.reserved == 1
        with pytest.raises(ChatStreamBusy):
            owner.reserve()

        await owner.shutdown(timeout=0.5)
        assert serving.done()
        await drain(owner)
    finally:
        if not serving.done():
            serving.cancel()
        with suppress(asyncio.CancelledError):
            await serving
