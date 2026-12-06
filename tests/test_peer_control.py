from __future__ import annotations

import asyncio
import json
import ssl

import pytest

from jarvis.os_shell.peer_control import (
    JobState,
    PeerControlConflict,
    PeerControlDenied,
    PeerControlPlan,
    PeerControlService,
    PeerEnrollmentRegistry,
    PeerEnrollmentSnapshot,
    PeerInferenceEnrollment,
    PeerPermissionDecision,
    StepExecution,
)
from jarvis.services import ApprovalService

DIGEST = "a" * 64
PEER_KEY_DIGEST = "b" * 64


class FakeSigner:
    def __init__(self, key_id: str = "local.primary") -> None:
        self.key_id = key_id
        self.payloads: list[bytes] = []

    def sign(self, payload: bytes) -> bytes:
        self.payloads.append(payload)
        return b"s" * 64


class FakeTls:
    def __init__(self, trust_id: str = "peer.ca.primary", *, insecure: bool = False) -> None:
        self.trust_id = trust_id
        self.insecure = insecure

    def create_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        if self.insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context


def inference_enrollment(
    *,
    peer_id: str = "windows.node",
    origin: str = "https://windows.node.test:8471",
    peer_key_id: str = "windows.primary",
    peer_key_sha256: str = PEER_KEY_DIGEST,
    models: frozenset[str] = frozenset({"llama3.2:3b", "qwen2.5-coder:3b"}),
    scopes: frozenset[str] = frozenset({"compute.chat"}),
    signer: FakeSigner | None = None,
    tls: FakeTls | None = None,
) -> PeerInferenceEnrollment:
    return PeerInferenceEnrollment(
        peer_id=peer_id,
        origin=origin,
        peer_key_id=peer_key_id,
        peer_key_sha256=peer_key_sha256,
        models=models,
        scopes=scopes,
        signer=signer or FakeSigner(),
        tls=tls or FakeTls(),
    )


def step(
    step_id: str,
    action: str,
    *,
    target: str = "blender",
    parameters: dict | None = None,
    evidence: list[str] | None = None,
) -> dict:
    defaults = {
        "application.open": {},
        "application.invoke": {"window_id": "main-window", "control_id": "render-button"},
        "application.text": {
            "window_id": "main-window",
            "control_id": "prompt-field",
            "text": "Create a verified T rex mesh",
        },
        "application.keys": {"window_id": "main-window", "keys": ["CTRL+S"]},
        "application.script": {
            "window_id": "main-window",
            "script_id": "create-trex",
            "arguments": {"scale": 1},
        },
        "workspace.write": {"relative_path": "model/notes.txt", "content": "T rex notes"},
        "build.run": {"task_id": "build-preview"},
        "software.download": {
            "package_id": "blender",
            "version": "4.5.0",
            "source_id": "official-release",
            "sha256": DIGEST,
        },
        "software.install": {
            "package_id": "blender",
            "version": "4.5.0",
            "source_id": "official-release",
            "sha256": DIGEST,
            "elevated": False,
        },
        "verify.output": {"probe_id": "render-exists"},
    }
    return {
        "id": step_id,
        "action": action,
        "adapter": "registered-adapter",
        "target": target,
        "parameters": parameters if parameters is not None else defaults[action],
        "expected_evidence": evidence or [f"proof-{step_id}"],
    }


def plan(*steps: dict, goal: str = "Create and verify a T rex model") -> dict:
    return {
        "goal": goal,
        "target_computer": "MSI-AGENT47",
        "workspace": "trex-project",
        "steps": list(steps),
    }


class SavedGrantGate:
    def __init__(self, denied: set[str] = frozenset()) -> None:
        self.denied = denied
        self.reviews: list[tuple[str, bool]] = []

    def review(
        self,
        *,
        peer_id,
        capability,
        target_computer,
        summary,
        elevated,
    ):
        del peer_id, target_computer, summary
        self.reviews.append((capability, elevated))
        if capability in self.denied:
            return PeerPermissionDecision(False, False, "capability is not owner-granted")
        return PeerPermissionDecision(True, False, "saved owner grant")


class FakeRunner:
    def __init__(self, outcomes: list[StepExecution] | None = None) -> None:
        self.outcomes = list(outcomes or [])
        self.calls = []
        self.stops = []

    async def execute(self, context, selected_step):
        self.calls.append((context, selected_step))
        await asyncio.sleep(0)
        if self.outcomes:
            return self.outcomes.pop(0)
        return StepExecution(
            verified=True,
            summary=f"Verified {selected_step.id} from application output",
            evidence=selected_step.expected_evidence,
            checkpoint={"adapter_state": selected_step.id},
            target_verified_before=(
                True if selected_step.action.startswith("application.") else None
            ),
            target_verified_after=(
                True if selected_step.action.startswith("application.") else None
            ),
            artifact_sha256=(
                selected_step.parameters["sha256"]
                if selected_step.action.startswith("software.")
                else None
            ),
        )

    async def stop(self, peer_id, job_id):
        self.stops.append((peer_id, job_id))


class BlockingRunner(FakeRunner):
    def __init__(self) -> None:
        super().__init__()
        self.started = asyncio.Event()
        self.released = asyncio.Event()

    async def execute(self, context, selected_step):
        self.calls.append((context, selected_step))
        self.started.set()
        await self.released.wait()
        return StepExecution(
            verified=True,
            summary="Observed completion",
            evidence=selected_step.expected_evidence,
        )

    async def stop(self, peer_id, job_id):
        await super().stop(peer_id, job_id)
        self.released.set()


class MalformedRunner(FakeRunner):
    async def execute(self, context, selected_step):
        self.calls.append((context, selected_step))
        return {"verified": True}


def service(database, audit, *, gate=None, runner=None) -> PeerControlService:
    approvals = ApprovalService(database, audit, ttl_seconds=300)
    return PeerControlService(
        database,
        approvals,
        audit,
        permission_gate=gate,
        runner=runner,
    )


def test_plan_accepts_only_registered_actions_and_non_secret_typed_parameters() -> None:
    parsed = PeerControlPlan.from_mapping(
        plan(
            step("open", "application.open"),
            step("script", "application.script"),
            step("install", "software.install"),
            step("verify", "verify.output"),
        )
    )
    assert parsed.required_capabilities == (
        "application.launch",
        "desktop.navigate",
        "peer.control",
        "software.install",
        "telemetry.read",
    )
    assert "command" not in parsed.steps[2].parameters

    unsafe_steps = [
        step(
            "coordinates",
            "application.invoke",
            parameters={"window_id": "main", "control_id": "save", "x": 10, "y": 20},
        ),
        step(
            "shell",
            "build.run",
            parameters={"task_id": "build", "command": "powershell -enc unsafe"},
        ),
        step(
            "secret",
            "application.script",
            parameters={
                "window_id": "main",
                "script_id": "login",
                "arguments": {"api_token": "hidden"},
            },
        ),
        step(
            "unbound-script",
            "application.script",
            parameters={"script_id": "create-trex", "arguments": {"scale": 1}},
        ),
    ]
    for unsafe in unsafe_steps:
        with pytest.raises((TypeError, ValueError)):
            PeerControlPlan.from_mapping(plan(unsafe))


@pytest.mark.asyncio
async def test_default_policy_waits_for_local_approval_then_verifies_every_step(
    database, audit
) -> None:
    runner = FakeRunner()
    peer = service(database, audit, runner=runner)
    submitted = peer.submit(
        peer_id="macbook.peer",
        request_id="request-peer-job-0001",
        job_id="peer-job-trex-0001",
        plan=PeerControlPlan.from_mapping(
            plan(
                step("open", "application.open"),
                step("text", "application.text"),
                step("install", "software.install"),
                step("verify", "verify.output"),
            )
        ),
    )

    assert submitted["state"] == JobState.AWAITING_APPROVAL
    assert submitted["step_index"] == 0
    assert runner.calls == []
    assert "Create a verified T rex mesh" not in json.dumps(submitted)

    approval_id = submitted["approval_id"]
    assert approval_id
    approval = peer.approvals.get(approval_id)
    stored = peer.store.raw("macbook.peer", "peer-job-trex-0001")
    assert stored is not None
    assert approval["arguments"]["plan_sha256"] == peer.store.plan(stored).digest
    assert approval["arguments"]["goal"] == "Create and verify a T rex model"
    assert approval["arguments"]["steps"] == [
        {
            "id": "open",
            "action": "application.open",
            "adapter": "registered-adapter",
            "target": "blender",
            "elevated": False,
        },
        {
            "id": "text",
            "action": "application.text",
            "adapter": "registered-adapter",
            "target": "blender",
            "elevated": False,
        },
        {
            "id": "install",
            "action": "software.install",
            "adapter": "registered-adapter",
            "target": "blender",
            "elevated": False,
        },
        {
            "id": "verify",
            "action": "verify.output",
            "adapter": "registered-adapter",
            "target": "blender",
            "elevated": False,
        },
    ]
    assert "Create a verified T rex mesh" not in json.dumps(approval["arguments"])
    assert peer.approve(approval_id, "local-owner") == {
        "status": "queued",
        "accepted": True,
        "job_id": "peer-job-trex-0001",
    }
    with pytest.raises(ValueError, match="already approved"):
        peer.approve(approval_id, "local-owner")

    completed = await peer.run("macbook.peer", "peer-job-trex-0001", actor="local-owner")
    assert completed["state"] == JobState.COMPLETED
    assert completed["step_index"] == 4
    assert completed["result"]["verified"] is True
    assert [call[1].action for call in runner.calls] == [
        "application.open",
        "application.text",
        "software.install",
        "verify.output",
    ]


@pytest.mark.asyncio
async def test_saved_grants_queue_without_reprompt_and_denial_precedes_side_effect(
    database, audit
) -> None:
    gate = SavedGrantGate()
    runner = FakeRunner()
    peer = service(database, audit, gate=gate, runner=runner)
    queued = peer.submit(
        peer_id="macbook.peer",
        request_id="request-peer-job-0002",
        job_id="peer-job-saved-0001",
        plan=PeerControlPlan.from_mapping(
            plan(step("install", "software.install"), step("verify", "verify.output"))
        ),
    )
    assert queued["state"] == JobState.QUEUED
    assert queued["approval_id"] is None
    assert ("peer.control", False) in gate.reviews
    assert ("software.install", False) in gate.reviews
    assert (await peer.run("macbook.peer", "peer-job-saved-0001", actor="jarvis"))[
        "state"
    ] == JobState.COMPLETED

    denied_runner = FakeRunner()
    denied = service(
        database,
        audit,
        gate=SavedGrantGate({"software.install"}),
        runner=denied_runner,
    )
    with pytest.raises(PeerControlDenied):
        denied.submit(
            peer_id="macbook.peer",
            request_id="request-peer-job-0003",
            job_id="peer-job-denied-001",
            plan=PeerControlPlan.from_mapping(plan(step("install", "software.install"))),
        )
    assert denied.store.raw("macbook.peer", "peer-job-denied-001") is None
    assert denied_runner.calls == []


@pytest.mark.asyncio
async def test_physical_takeover_pauses_without_advancing_and_resume_is_exact(
    database, audit
) -> None:
    runner = FakeRunner(
        [
            StepExecution(
                verified=False,
                summary="Local input detected",
                physical_takeover=True,
            ),
            StepExecution(
                verified=True,
                summary="Named control invoked and observed",
                evidence=("proof-invoke",),
                target_verified_before=True,
                target_verified_after=True,
            ),
        ]
    )
    peer = service(database, audit, gate=SavedGrantGate(), runner=runner)
    peer.submit(
        peer_id="macbook.peer",
        request_id="request-peer-job-0004",
        job_id="peer-job-takeover-1",
        plan=PeerControlPlan.from_mapping(plan(step("invoke", "application.invoke"))),
    )
    paused = await peer.run("macbook.peer", "peer-job-takeover-1", actor="jarvis")
    assert paused["state"] == JobState.PAUSED
    assert paused["step_index"] == 0
    assert paused["error_code"] == "physical_takeover"
    assert runner.stops == [("macbook.peer", "peer-job-takeover-1")]

    completed = await peer.run("macbook.peer", "peer-job-takeover-1", actor="local-owner")
    assert completed["state"] == JobState.COMPLETED
    assert completed["step_index"] == 1


@pytest.mark.asyncio
async def test_target_change_and_artifact_mismatch_fail_closed(database, audit) -> None:
    cases = [
        (
            step("invoke", "application.invoke"),
            StepExecution(
                verified=True,
                summary="Wrong window took focus",
                evidence=("proof-invoke",),
                target_verified_before=True,
                target_verified_after=False,
            ),
            "target_identity_changed",
        ),
        (
            step("install", "software.install"),
            StepExecution(
                verified=True,
                summary="Installer returned",
                evidence=("proof-install",),
                artifact_sha256="b" * 64,
            ),
            "artifact_digest_mismatch",
        ),
    ]
    for index, (selected_step, outcome, error_code) in enumerate(cases):
        peer = service(
            database,
            audit,
            gate=SavedGrantGate(),
            runner=FakeRunner([outcome]),
        )
        job_id = f"peer-job-fail-{index:04d}"
        peer.submit(
            peer_id="macbook.peer",
            request_id=f"request-peer-fail-{index:04d}",
            job_id=job_id,
            plan=PeerControlPlan.from_mapping(plan(selected_step)),
        )
        failed = await peer.run("macbook.peer", job_id, actor="jarvis")
        assert failed["state"] == JobState.FAILED
        assert failed["step_index"] == 0
        assert failed["error_code"] == error_code


@pytest.mark.asyncio
async def test_malformed_runner_result_fails_closed(database, audit) -> None:
    peer = service(database, audit, gate=SavedGrantGate(), runner=MalformedRunner())
    peer.submit(
        peer_id="macbook.peer",
        request_id="request-peer-malformed-0001",
        job_id="peer-job-malformed-0001",
        plan=PeerControlPlan.from_mapping(plan(step("verify", "verify.output"))),
    )

    failed = await peer.run("macbook.peer", "peer-job-malformed-0001", actor="jarvis")

    assert failed["state"] == JobState.FAILED
    assert failed["step_index"] == 0
    assert failed["error_code"] == "adapter_failed"
    assert failed["result"] == {"error_type": "TypeError"}


@pytest.mark.asyncio
async def test_local_stop_interrupts_running_adapter_and_is_idempotent(database, audit) -> None:
    runner = BlockingRunner()
    peer = service(database, audit, gate=SavedGrantGate(), runner=runner)
    peer.submit(
        peer_id="macbook.peer",
        request_id="request-peer-stop-0001",
        job_id="peer-job-stop-0001",
        plan=PeerControlPlan.from_mapping(plan(step("verify", "verify.output"))),
    )
    running = asyncio.create_task(peer.run("macbook.peer", "peer-job-stop-0001", actor="jarvis"))
    await asyncio.wait_for(runner.started.wait(), timeout=2)
    cancelled = await peer.request_cancel("macbook.peer", "peer-job-stop-0001", actor="local-owner")
    assert cancelled["state"] == JobState.CANCELLED
    assert (await running)["state"] == JobState.CANCELLED
    assert runner.stops
    repeated = await peer.request_cancel("macbook.peer", "peer-job-stop-0001", actor="local-owner")
    assert repeated["state"] == JobState.CANCELLED


def test_restart_pauses_unknown_inflight_effect_and_plan_id_is_immutable(database, audit) -> None:
    gate = SavedGrantGate()
    first = service(database, audit, gate=gate, runner=FakeRunner())
    original = PeerControlPlan.from_mapping(plan(step("verify", "verify.output")))
    first.submit(
        peer_id="macbook.peer",
        request_id="request-peer-resume-01",
        job_id="peer-job-resume-001",
        plan=original,
    )
    first.store.claim_run("macbook.peer", "peer-job-resume-001")

    recovered = service(database, audit, gate=gate, runner=FakeRunner())
    status = recovered.status("macbook.peer", "peer-job-resume-001")
    assert status["state"] == JobState.PAUSED
    assert status["error_code"] == "process_restarted"
    assert status["step_index"] == 0

    with pytest.raises(PeerControlConflict):
        recovered.submit(
            peer_id="macbook.peer",
            request_id="request-peer-resume-02",
            job_id="peer-job-resume-001",
            plan=PeerControlPlan.from_mapping(
                plan(step("verify", "verify.output"), goal="A different effect")
            ),
        )


def test_enrollment_snapshot_exposes_only_authenticated_immutable_capabilities() -> None:
    enrolled = inference_enrollment()
    registry = PeerEnrollmentRegistry((enrolled,))

    snapshot = registry.snapshot()
    assert snapshot.generation == 0
    assert snapshot.peers == (enrolled,)
    assert snapshot.get("windows.node") is enrolled
    assert snapshot.get("unpaired.node") is None
    assert enrolled.models == frozenset({"llama3.2:3b", "qwen2.5-coder:3b"})
    assert enrolled.scopes == frozenset({"compute.chat"})
    assert enrolled.signer_key_id == "local.primary"
    assert enrolled.tls_trust_id == "peer.ca.primary"
    assert enrolled.sign(b"canonical request") == b"s" * 64
    assert enrolled.signer.payloads == [b"canonical request"]
    context = enrolled.create_tls_context()
    assert context.check_hostname
    assert context.verify_mode == ssl.CERT_REQUIRED

    with pytest.raises(AttributeError):
        snapshot.generation = 9
    with pytest.raises(AttributeError):
        enrolled.origin = "https://attacker.test"


def test_registry_restores_durable_generation_and_advances_monotonically() -> None:
    enrolled = inference_enrollment()
    recovered = PeerEnrollmentSnapshot(41, (enrolled,))

    registry = PeerEnrollmentRegistry.from_snapshot(recovered)

    assert registry.snapshot() is recovered
    assert registry.authorize(
        generation=41,
        peer_id="windows.node",
        origin="https://windows.node.test:8471",
        peer_key_id="windows.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        signer_key_id="local.primary",
        tls_trust_id="peer.ca.primary",
        scope="compute.chat",
        model="llama3.2:3b",
    )

    replacement = registry.replace_authenticated((enrolled,))
    assert replacement.generation == 42
    assert not registry.authorize(
        generation=41,
        peer_id="windows.node",
        origin="https://windows.node.test:8471",
        peer_key_id="windows.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        signer_key_id="local.primary",
        tls_trust_id="peer.ca.primary",
        scope="compute.chat",
        model="llama3.2:3b",
    )

    with pytest.raises(TypeError, match="PeerEnrollmentSnapshot"):
        PeerEnrollmentRegistry.from_snapshot(object())


@pytest.mark.parametrize(
    ("changed", "value"),
    [
        ("peer_id", "unknown.node"),
        ("origin", "https://other.node.test:8471"),
        ("peer_key_id", "windows.revoked"),
        ("peer_key_sha256", "c" * 64),
        ("signer_key_id", "local.revoked"),
        ("tls_trust_id", "untrusted.ca"),
        ("scope", "compute.embed"),
        ("model", "unadvertised:latest"),
    ],
)
def test_live_authorization_requires_every_enrollment_binding(changed, value) -> None:
    registry = PeerEnrollmentRegistry((inference_enrollment(),))
    request = {
        "generation": registry.snapshot().generation,
        "peer_id": "windows.node",
        "origin": "https://windows.node.test:8471",
        "peer_key_id": "windows.primary",
        "peer_key_sha256": PEER_KEY_DIGEST,
        "signer_key_id": "local.primary",
        "tls_trust_id": "peer.ca.primary",
        "scope": "compute.chat",
        "model": "llama3.2:3b",
    }
    assert registry.authorize(**request)

    request[changed] = value
    assert not registry.authorize(**request)


def test_capability_replacement_is_atomic_and_revokes_old_provider_bindings() -> None:
    original = inference_enrollment()
    registry = PeerEnrollmentRegistry((original,))
    old_snapshot = registry.snapshot()

    reduced = inference_enrollment(models=frozenset({"qwen2.5-coder:3b"}))
    new_snapshot = registry.replace_authenticated((reduced,))

    assert new_snapshot.generation == old_snapshot.generation + 1
    assert registry.snapshot() is new_snapshot
    assert old_snapshot.peers == (original,)
    assert registry.authorize(
        generation=new_snapshot.generation,
        peer_id="windows.node",
        origin="https://windows.node.test:8471",
        peer_key_id="windows.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        signer_key_id="local.primary",
        tls_trust_id="peer.ca.primary",
        scope="compute.chat",
        model="qwen2.5-coder:3b",
    )
    assert not registry.authorize(
        generation=old_snapshot.generation,
        peer_id="windows.node",
        origin="https://windows.node.test:8471",
        peer_key_id="windows.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        signer_key_id="local.primary",
        tls_trust_id="peer.ca.primary",
        scope="compute.chat",
        model="qwen2.5-coder:3b",
    )
    assert not registry.authorize(
        generation=new_snapshot.generation,
        peer_id="windows.node",
        origin="https://windows.node.test:8471",
        peer_key_id="windows.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        signer_key_id="local.primary",
        tls_trust_id="peer.ca.primary",
        scope="compute.chat",
        model="llama3.2:3b",
    )

    revoked = registry.replace_authenticated(())
    assert revoked.generation == new_snapshot.generation + 1
    assert revoked.peers == ()
    assert not registry.authorize(
        generation=revoked.generation,
        peer_id="windows.node",
        origin="https://windows.node.test:8471",
        peer_key_id="windows.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        signer_key_id="local.primary",
        tls_trust_id="peer.ca.primary",
        scope="compute.chat",
        model="qwen2.5-coder:3b",
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"origin": "http://windows.node.test:8471"},
        {"origin": "https://user@windows.node.test:8471"},
        {"origin": "https://windows.node.test:8471/federation"},
        {"origin": "https://WINDOWS.node.test:8471"},
        {"peer_key_sha256": "not-a-fingerprint"},
        {"scopes": frozenset({"compute.embed"})},
        {"scopes": frozenset({"compute.chat", "compute.embed"})},
        {"models": frozenset()},
    ],
)
def test_enrollment_rejects_noncanonical_or_overbroad_trust(overrides) -> None:
    with pytest.raises((TypeError, ValueError)):
        inference_enrollment(**overrides)


def test_insecure_tls_handle_fails_when_provider_requests_context() -> None:
    enrolled = inference_enrollment(tls=FakeTls(insecure=True))
    with pytest.raises(ValueError, match="verify certificates and hostnames"):
        enrolled.create_tls_context()


def test_signer_handle_cannot_return_malformed_signature() -> None:
    signer = FakeSigner()
    signer.sign = lambda payload: b"short"
    enrolled = inference_enrollment(signer=signer)
    with pytest.raises(ValueError, match="raw Ed25519 signature"):
        enrolled.sign(b"canonical request")


def test_duplicate_identity_or_origin_never_creates_ambiguous_route() -> None:
    first = inference_enrollment()
    same_identity = inference_enrollment(origin="https://windows-alt.node.test:8471")
    same_origin = inference_enrollment(peer_id="windows.backup")

    with pytest.raises(ValueError, match="identifiers must be unique"):
        PeerEnrollmentRegistry((first, same_identity))
    with pytest.raises(ValueError, match="origins must be unique"):
        PeerEnrollmentRegistry((first, same_origin))


def test_discovery_metadata_cannot_create_enrollment() -> None:
    registry = PeerEnrollmentRegistry()
    heartbeat = {
        "peer_id": "windows.node",
        "origin": "https://windows.node.test:8471",
        "models": ["llama3.2:3b"],
        "ready": True,
    }

    assert heartbeat["ready"] is True
    assert registry.snapshot().peers == ()
    assert not registry.authorize(
        generation=registry.snapshot().generation,
        peer_id=heartbeat["peer_id"],
        origin=heartbeat["origin"],
        peer_key_id="windows.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        signer_key_id="local.primary",
        tls_trust_id="peer.ca.primary",
        scope="compute.chat",
        model=heartbeat["models"][0],
    )
