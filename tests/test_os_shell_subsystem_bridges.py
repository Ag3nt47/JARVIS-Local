from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from jarvis.os_shell.guardrails import GuardrailBoundary, GuardrailError
from jarvis.os_shell.subsystem_bridges import (
    AngeronaBridge,
    BoundedEventBuffer,
    BridgeApprovalError,
    BridgeBackpressureError,
    BridgeConnectionError,
    BridgeDisabledError,
    CiceroBridge,
    ConsiliumBridge,
    InFlightLimiter,
    ReconnectPolicy,
    ReconnectTracker,
    SubsystemBridgeRegistry,
)
from jarvis.services import ApprovalService

TOKEN = "a" * 32


def test_bounded_event_buffer_drop_oldest_and_reject_backpressure() -> None:
    dropping = BoundedEventBuffer(max_events=2, max_event_bytes=512, overflow_policy="drop_oldest")
    dropping.push({"id": 1})
    dropping.push({"id": 2})
    dropping.push({"id": 3})

    assert dropping.drain() == [{"id": 2}, {"id": 3}]
    metrics = dropping.metrics()
    assert metrics["dropped"] == 1
    assert metrics["enqueued"] == 3
    assert metrics["delivered"] == 2
    assert metrics["high_water_mark"] == 2

    rejecting = BoundedEventBuffer(max_events=2, max_event_bytes=128, overflow_policy="reject")
    rejecting.push({"id": 1})
    rejecting.push({"id": 2})
    with pytest.raises(BridgeBackpressureError, match="saturated"):
        rejecting.push({"id": 3})
    with pytest.raises(BridgeBackpressureError, match="byte size"):
        rejecting.push({"blob": "x" * 256})
    assert rejecting.metrics()["rejected"] == 2


async def test_reconnect_tracker_exponential_backoff_and_circuit_breaker() -> None:
    now = 100.0
    slept: list[float] = []

    async def fake_sleep(delay: float) -> None:
        nonlocal now
        slept.append(delay)
        now += delay

    tracker = ReconnectTracker(
        ReconnectPolicy(
            initial_delay_seconds=0.5,
            max_delay_seconds=1.5,
            backoff_factor=2.0,
            max_consecutive_failures=3,
            cooldown_seconds=10.0,
        ),
        clock=lambda: now,
        sleep=fake_sleep,
    )

    attempts = 0

    async def flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise BridgeConnectionError(f"disconnect-{attempts}")
        return "ok"

    assert await tracker.execute_with_reconnect(flaky) == "ok"
    assert slept == [0.5, 1.0]
    assert tracker.total_reconnects == 1
    assert tracker.state == "connected"

    async def always_down() -> str:
        raise BridgeConnectionError("down")

    with pytest.raises(BridgeConnectionError, match="down"):
        await tracker.execute_with_reconnect(always_down)
    assert tracker.state == "circuit_open"

    # Circuit breaker fails closed during cooldown without hitting operation.
    with pytest.raises(BridgeConnectionError, match="circuit breaker"):
        await tracker.execute_with_reconnect(flaky)

    # Half-open recovery once cooldown expires.
    now += 10.0
    assert await tracker.execute_with_reconnect(flaky) == "ok"
    assert tracker.state == "connected"


async def test_in_flight_backpressure_rejects_excess_concurrency() -> None:
    limiter = InFlightLimiter(max_in_flight=1)
    async with limiter:
        with pytest.raises(BridgeBackpressureError, match="in-flight"):
            async with limiter:
                pass
    assert limiter.metrics()["rejected"] == 1
    assert limiter.metrics()["completed"] == 1


async def test_angerona_bridge_mcp_reconnects_backpressure_and_guarded_actions(
    database, audit
) -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok", "server": "angerona-mcp"})
        if request.url.path == "/sse":
            attempts += 1
            if attempts == 1:
                return httpx.Response(503, json={"error": "restarting"})
            alerts = [
                {
                    "id": "alert-1",
                    "ts": "2026-12-05T12:00:00Z",
                    "module": "ids",
                    "severity": "high",
                    "message": "blocked Bearer secret_token_1234567890",
                    "integrity_verified": True,
                },
                {
                    "id": "alert-2",
                    "ts": "2026-12-05T12:01:00Z",
                    "module": "ids",
                    "severity": "medium",
                    "message": "second alert",
                    "integrity_verified": True,
                },
            ]
            rpc_result = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"content": [{"type": "text", "text": json.dumps(alerts)}]},
                }
            )
            body = (
                "event: endpoint\n"
                'data: {"uri": "http://127.0.0.1:47923/message?sessionId=s1"}\n\n'
                "event: message\n"
                f"data: {rpc_result}\n\n"
            )
            return httpx.Response(
                200, content=body.encode("utf-8"), headers={"content-type": "text/event-stream"}
            )
        if request.url.path == "/message":
            return httpx.Response(202, json={"accepted": True})
        raise AssertionError(f"Unexpected path {request.url.path}")

    slept: list[float] = []

    async def fake_sleep(delay: float) -> None:
        slept.append(delay)

    executed: list[tuple[str, dict[str, object]]] = []
    approvals = ApprovalService(database, audit)
    bridge = AngeronaBridge(
        base_url="http://127.0.0.1:47923",
        token=TOKEN,
        approvals=approvals,
        audit=audit,
        action_executor=lambda action, args: executed.append((action, args)) or {"ok": True},
        transport=httpx.MockTransport(handler),
        reconnect_policy=ReconnectPolicy(initial_delay_seconds=0.1, max_delay_seconds=0.5),
        max_events=1,
        overflow_policy="drop_oldest",
        sleep=fake_sleep,
    )
    try:
        health = await bridge.status()
        assert health["status"] == "active"

        events = await bridge.poll_events(limit=10)
        assert len(events) == 2
        assert "secret_token_1234567890" not in events[0]["message"]
        assert slept == [0.1]
        assert bridge.event_buffer.metrics()["dropped"] == 1
        assert bridge.event_buffer.drain() == [events[1]]

        with pytest.raises(BridgeApprovalError, match="allowlist"):
            await bridge.call_tool("delete_everything")

        req = bridge.request_action("tactic.enable", {"tactic_id": "t1"})
        with pytest.raises(BridgeApprovalError, match="HUD or voice"):
            await bridge.execute_action(
                req["approval"]["id"], actor="human", confirmation_channel="remote"
            )
        res = await bridge.execute_action(
            req["approval"]["id"], actor="human", confirmation_channel="hud"
        )
        assert res == {"ok": True}
        assert executed == [("tactic.enable", {"tactic_id": "t1"})]
    finally:
        await bridge.close()


async def test_consilium_bridge_boundary_reconnect_and_approved_broadcast(database, audit) -> None:
    # Disabled by default and rejects PeerLink port 8470 / peerlink URLs.
    disabled = ConsiliumBridge()
    assert (await disabled.status())["council_bar_enabled"] is False
    with pytest.raises(BridgeDisabledError):
        await disabled.stream_deliberation()
    await disabled.close()

    with pytest.raises(BridgeApprovalError, match="8470"):
        ConsiliumBridge(base_url="http://127.0.0.1:8470", token=TOKEN, enabled=True)
    with pytest.raises(BridgeApprovalError, match="peerlink"):
        ConsiliumBridge(base_url="http://peerlink.localhost:8788", token=TOKEN, enabled=True)

    sse_calls = 0
    broadcasts: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal sse_calls
        if request.url.path == "/api/integration/status":
            return httpx.Response(200, json={"status": "ready", "participants": ["gpt", "gemini"]})
        if request.url.path == "/api/integration/events":
            sse_calls += 1
            if sse_calls == 1:
                raise httpx.ConnectError("transient disconnect", request=request)
            msg_event = json.dumps(
                {
                    "type": "deliberation.message",
                    "author": "gpt",
                    "conversation_id": "c1",
                    "summary": "ok",
                }
            )
            task_event = json.dumps(
                {
                    "type": "deliberation.task_update",
                    "author": "gemini",
                    "conversation_id": "c1",
                    "summary": "done",
                }
            )
            stream_body = (
                "event: deliberation.message\n"
                f"data: {msg_event}\n\n"
                "event: internal.secret\n"
                'data: {"type": "internal.secret", "token": "never"}\n\n'
                "event: deliberation.task_update\n"
                f"data: {task_event}\n\n"
            )
            return httpx.Response(
                200,
                content=stream_body.encode("utf-8"),
                headers={"content-type": "text/event-stream"},
            )
        if request.url.path == "/api/integration/broadcast":
            body = request.content.decode("utf-8")
            broadcasts.append((body, request.headers.get("X-Idempotency-Key")))
            if len(broadcasts) == 2:
                return httpx.Response(500, json={"error": "post-dispatch ambiguous"})
            return httpx.Response(200, json={"delivered": True})
        raise AssertionError(f"Unexpected path {request.url.path}")

    slept: list[float] = []

    async def fake_sleep(delay: float) -> None:
        slept.append(delay)

    approvals = ApprovalService(database, audit)
    bridge = ConsiliumBridge(
        base_url="http://127.0.0.1:8788",
        token=TOKEN,
        enabled=True,
        approvals=approvals,
        audit=audit,
        transport=httpx.MockTransport(handler),
        reconnect_policy=ReconnectPolicy(initial_delay_seconds=0.2, max_delay_seconds=1.0),
        sleep=fake_sleep,
    )
    try:
        status = await bridge.status()
        assert status["council_bar_enabled"] is True

        events = await bridge.stream_deliberation(max_events=2)
        assert [event["type"] for event in events] == [
            "deliberation.message",
            "deliberation.task_update",
        ]
        assert slept == [0.2]
        assert bridge.reconnect.total_reconnects == 1

        req = bridge.request_broadcast("conv-1", "Hello council")
        with pytest.raises(BridgeApprovalError, match="HUD or voice"):
            await bridge.execute_broadcast(
                req["approval"]["id"], actor="human", confirmation_channel="remote"
            )
        result = await bridge.execute_broadcast(
            req["approval"]["id"], actor="human", confirmation_channel="voice"
        )
        assert result == {"delivered": True}
        assert len(broadcasts) == 1
        assert broadcasts[0][1] == req["approval"]["id"]

        # Second request fails post-dispatch: must NOT retry/double-post.
        req2 = bridge.request_broadcast("conv-1", "Second message")
        with pytest.raises(BridgeConnectionError, match="HTTP 500"):
            await bridge.execute_broadcast(
                req2["approval"]["id"], actor="human", confirmation_channel="hud"
            )
        assert len(broadcasts) == 2
        assert approvals.get(req2["approval"]["id"])["status"] == "failed"
    finally:
        await bridge.close()


async def test_cicero_bridge_tier2_guardrail_approvals_backpressure_and_reconnects(
    database, audit
) -> None:
    approvals = ApprovalService(database, audit)
    guardrails = GuardrailBoundary(approvals, audit)

    disabled = CiceroBridge(guardrails=guardrails)
    assert (await disabled.status())["status"] == "disabled"
    with pytest.raises(BridgeDisabledError):
        disabled.request_live_mutation("set_policy", {"mode": "strict"})
    await disabled.close()

    state_calls = 0
    mutation_calls: list[dict[str, object]] = []
    block_event = asyncio.Event()
    entered_read = asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal state_calls
        if request.url.path == "/api/state/slow":
            entered_read.set()
            await block_event.wait()
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/api/state/rules":
            state_calls += 1
            if state_calls == 1:
                return httpx.Response(503, json={"error": "booting"})
            return httpx.Response(200, json={"rules": ["r1"]})
        if request.url.path == "/api/mutations":
            payload = json.loads(request.content.decode("utf-8"))
            mutation_calls.append(
                {"payload": payload, "idempotency_key": request.headers.get("X-Idempotency-Key")}
            )
            return httpx.Response(200, json={"applied": True, "revision": 42})
        raise AssertionError(f"Unexpected path {request.url.path}")

    slept: list[float] = []

    async def fake_sleep(delay: float) -> None:
        slept.append(delay)

    cicero = CiceroBridge(
        base_url="http://127.0.0.1:8790",
        token=TOKEN,
        enabled=True,
        guardrails=guardrails,
        transport=httpx.MockTransport(handler),
        reconnect_policy=ReconnectPolicy(initial_delay_seconds=0.3, max_delay_seconds=1.2),
        max_in_flight=1,
        sleep=fake_sleep,
    )
    registry = SubsystemBridgeRegistry(cicero=cicero)
    try:
        # Unknown operations and secret-bearing payloads fail closed.
        with pytest.raises(BridgeApprovalError, match="allowlist"):
            cicero.request_live_mutation("drop_database", {})
        with pytest.raises(BridgeApprovalError, match="secret"):
            cicero.request_live_mutation("set_policy", {"api_token": "leak"})

        # Read reconnects seamlessly.
        state = await cicero.read_state("rules")
        assert state == {"rules": ["r1"]}
        assert slept == [0.3]

        # Tier 2 strict channel enforcement via GuardrailBoundary.
        req = cicero.request_live_mutation("toggle_rule", {"rule_id": "r1", "enabled": True})
        approval_id = req["approval"]["id"]
        with pytest.raises(GuardrailError, match="HUD or voice"):
            await cicero.execute_live_mutation(
                approval_id, actor="human", confirmation_channel="remote"
            )

        # Backpressure rejects execution when in-flight limit is saturated.
        pending_task = asyncio.create_task(cicero.read_state("slow"))
        await entered_read.wait()
        with pytest.raises(BridgeBackpressureError, match="in-flight"):
            await cicero.execute_live_mutation(
                approval_id, actor="human", confirmation_channel="hud"
            )
        block_event.set()
        await pending_task
        assert approvals.get(approval_id)["status"] == "failed"

        # Fresh Tier 2 approval executes cleanly once on HUD and blocks replay.
        req2 = cicero.request_live_mutation("toggle_rule", {"rule_id": "r1", "enabled": False})
        approval_id_2 = req2["approval"]["id"]
        result = await cicero.execute_live_mutation(
            approval_id_2, actor="human", confirmation_channel="hud"
        )
        assert result == {
            "verified": True,
            "operation": "toggle_rule",
            "response": {"applied": True, "revision": 42},
        }
        assert len(mutation_calls) == 1
        assert mutation_calls[0]["idempotency_key"] == approval_id_2

        with pytest.raises(ValueError, match="already approved"):
            await cicero.execute_live_mutation(
                approval_id_2, actor="human", confirmation_channel="voice"
            )
        assert "cicero" in registry.metrics()
        assert audit.verify()["valid"] is True
    finally:
        await registry.close()


async def test_bridge_mutations_record_audit_and_block_replay_on_cancellation(
    database, audit
) -> None:
    approvals = ApprovalService(database, audit)
    guardrails = GuardrailBoundary(approvals, audit)

    mutation_started = asyncio.Event()
    mutation_gate = asyncio.Event()
    broadcast_started = asyncio.Event()
    broadcast_gate = asyncio.Event()

    async def cicero_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/mutations":
            mutation_started.set()
            await mutation_gate.wait()
            return httpx.Response(200, json={"applied": True})
        raise AssertionError(f"Unexpected path {request.url.path}")

    async def consilium_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/integration/broadcast":
            broadcast_started.set()
            await broadcast_gate.wait()
            return httpx.Response(200, json={"delivered": True})
        raise AssertionError(f"Unexpected path {request.url.path}")

    cicero = CiceroBridge(
        base_url="http://127.0.0.1:8790",
        token=TOKEN,
        enabled=True,
        guardrails=guardrails,
        transport=httpx.MockTransport(cicero_handler),
    )
    consilium = ConsiliumBridge(
        base_url="http://127.0.0.1:8788",
        token=TOKEN,
        enabled=True,
        approvals=approvals,
        audit=audit,
        transport=httpx.MockTransport(consilium_handler),
    )
    try:
        cicero_req = cicero.request_live_mutation("toggle_rule", {"rule_id": "r1", "enabled": True})
        cicero_id = cicero_req["approval"]["id"]
        cicero_task = asyncio.create_task(
            cicero.execute_live_mutation(cicero_id, actor="human", confirmation_channel="hud")
        )
        await mutation_started.wait()
        cicero_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cicero_task

        cicero_record = approvals.get(cicero_id)
        assert cicero_record is not None
        assert cicero_record["status"] == "failed"
        assert cicero_record["result"]["error_type"] == "CancelledError"
        assert cicero.in_flight.active == 0
        with pytest.raises(ValueError, match="already failed"):
            await cicero.execute_live_mutation(cicero_id, actor="human", confirmation_channel="hud")

        consilium_req = consilium.request_broadcast("conv-cancel", "Cancelled broadcast")
        consilium_id = consilium_req["approval"]["id"]
        consilium_task = asyncio.create_task(
            consilium.execute_broadcast(consilium_id, actor="human", confirmation_channel="voice")
        )
        await broadcast_started.wait()
        consilium_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await consilium_task

        consilium_record = approvals.get(consilium_id)
        assert consilium_record is not None
        assert consilium_record["status"] == "failed"
        assert consilium_record["result"]["error_type"] == "CancelledError"
        assert consilium.in_flight.active == 0
        with pytest.raises(ValueError, match="already failed"):
            await consilium.execute_broadcast(
                consilium_id, actor="human", confirmation_channel="voice"
            )

        failed_resources = {
            entry["resource"]
            for entry in audit.list(limit=20)
            if entry["action"] == "approval.failed"
        }
        assert {f"approval:{cicero_id}", f"approval:{consilium_id}"} <= failed_resources
        assert audit.verify()["valid"] is True
    finally:
        await cicero.close()
        await consilium.close()


def test_consilium_status_participants_accept_only_bounded_string_lists() -> None:
    from jarvis.os_shell.subsystem_bridges import _participant_names

    assert _participant_names(["gpt", " gemini ", "", 7, None]) == ["gpt", "gemini"]
    assert _participant_names("gpt") == []
    assert _participant_names({"gpt": 1}) == []
    assert _participant_names(42) == []
    assert _participant_names(None) == []
    assert len(_participant_names(["x" * 200] * 40)) == 16
    assert _participant_names(["x" * 200])[0] == "x" * 80
