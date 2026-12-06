"""Persistent, approval-aware execution boundary for paired-computer jobs.

The signed federation layer authenticates who submitted a job.  This module then
applies target-local permission policy, persists a resumable plan, and delegates
only typed actions to a registered platform runner.  It intentionally accepts no
raw coordinates, executable paths, command lines, installer commands, or script
source.  Platform adapters map stable identifiers to local applications, controls,
build tasks, packages, and verification probes.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import ssl
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol
from urllib.parse import urlsplit

from ..audit import AuditLog, utc_now
from ..database import Database
from ..services import ApprovalService

PEER_CONTROL_APPROVAL_TOOL = "peer_control_job"
PEER_INFERENCE_SCOPE = "compute.chat"
MAX_PLAN_BYTES = 256 * 1024

_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._:/+-]{0,254}[A-Za-z0-9])?$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SECRET_FIELD_RE = re.compile(
    r"(?:^|_)(?:api_?key|credential|passphrase|password|private_?key|secret|token)(?:$|_)",
    re.IGNORECASE,
)
_SECRET_VALUE_RE = re.compile(
    r"(?:\bBearer\s+[A-Za-z0-9._~+/-]{12,}|\bsk-[A-Za-z0-9_-]{16,})",
    re.IGNORECASE,
)

_ACTION_CAPABILITIES = {
    "application.open": "application.launch",
    "application.invoke": "desktop.navigate",
    "application.text": "desktop.navigate",
    "application.keys": "desktop.navigate",
    "application.script": "desktop.navigate",
    "workspace.write": "workspace.write",
    "build.run": "terminal.execute",
    "software.download": "software.download",
    "software.install": "software.install",
    "verify.output": "telemetry.read",
}
_PARAMETER_FIELDS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "application.open": (frozenset(), frozenset({"document_id"})),
    "application.invoke": (frozenset({"window_id", "control_id"}), frozenset()),
    "application.text": (
        frozenset({"window_id", "control_id", "text"}),
        frozenset(),
    ),
    "application.keys": (frozenset({"window_id", "keys"}), frozenset()),
    "application.script": (
        frozenset({"window_id", "script_id"}),
        frozenset({"arguments"}),
    ),
    "workspace.write": (
        frozenset({"relative_path", "content"}),
        frozenset({"expected_sha256"}),
    ),
    "build.run": (frozenset({"task_id"}), frozenset()),
    "software.download": (
        frozenset({"package_id", "version", "source_id", "sha256"}),
        frozenset(),
    ),
    "software.install": (
        frozenset({"package_id", "version", "source_id", "sha256"}),
        frozenset({"elevated"}),
    ),
    "verify.output": (frozenset({"probe_id"}), frozenset()),
}
_TARGET_LOCKED_ACTIONS = frozenset(
    {"application.invoke", "application.text", "application.keys", "application.script"}
)
_CHECKSUM_ACTIONS = frozenset({"software.download", "software.install"})
_ALLOWED_KEYS = frozenset(
    {
        "BACKSPACE",
        "CTRL+A",
        "CTRL+C",
        "CTRL+S",
        "CTRL+V",
        "CTRL+Z",
        "DELETE",
        "DOWN",
        "END",
        "ENTER",
        "ESCAPE",
        "HOME",
        "LEFT",
        "PAGEDOWN",
        "PAGEUP",
        "RIGHT",
        "SHIFT+TAB",
        "SPACE",
        "TAB",
        "UP",
    }
)


class PeerSignerHandle(Protocol):
    """Opaque owner of a local signing key; snapshots never contain key bytes."""

    @property
    def key_id(self) -> str: ...

    def sign(self, payload: bytes) -> bytes: ...


class PeerTlsHandle(Protocol):
    """Opaque owner of peer-specific TLS trust configuration."""

    @property
    def trust_id(self) -> str: ...

    def create_context(self) -> ssl.SSLContext: ...


def _canonical_peer_origin(value: Any) -> str:
    """Return one exact HTTPS server root suitable for enrollment comparison."""

    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("peer origin must be a nonempty canonical HTTPS URL")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("peer origin contains an invalid port or address") from exc
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("peer origin must be an HTTPS server root without credentials")

    raw_host = parsed.hostname.rstrip(".")
    if not raw_host:
        raise ValueError("peer origin requires a host")
    try:
        address = ipaddress.ip_address(raw_host)
        host = address.compressed
        if address.version == 6:
            host = f"[{host}]"
    except ValueError:
        try:
            host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("peer origin host is not valid IDNA") from exc
        if any(not _HOST_LABEL_RE.fullmatch(label) for label in host.split(".")):
            raise ValueError("peer origin host is invalid")
    if port is not None and not (1 <= port <= 65_535):
        raise ValueError("peer origin port must be between 1 and 65535")
    authority = host if port in {None, 443} else f"{host}:{port}"
    canonical = f"https://{authority}"
    if value.rstrip("/") != canonical:
        raise ValueError(f"peer origin must use canonical form: {canonical}")
    return canonical


def _bounded_names(
    values: Any,
    field_name: str,
    *,
    maximum: int = 64,
    pattern: re.Pattern[str] = _IDENTIFIER_RE,
) -> frozenset[str]:
    if isinstance(values, str):
        raise TypeError(f"{field_name} must be a collection of names")
    try:
        normalized = frozenset(values)
    except TypeError as exc:
        raise TypeError(f"{field_name} must be a collection of names") from exc
    if not normalized or len(normalized) > maximum:
        raise ValueError(f"{field_name} must contain between 1 and {maximum} names")
    for value in normalized:
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise ValueError(f"{field_name} contains an invalid name")
    return normalized


@dataclass(frozen=True, slots=True)
class PeerInferenceEnrollment:
    """One authenticated peer capability, independent of discovery telemetry."""

    peer_id: str
    origin: str
    peer_key_id: str
    peer_key_sha256: str
    models: frozenset[str]
    scopes: frozenset[str]
    signer: PeerSignerHandle
    tls: PeerTlsHandle

    def __post_init__(self) -> None:
        _identifier(self.peer_id, "peer_id")
        _identifier(self.peer_key_id, "peer_key_id")
        if not isinstance(self.peer_key_sha256, str) or not _SHA256_RE.fullmatch(
            self.peer_key_sha256
        ):
            raise ValueError("peer_key_sha256 must be a lowercase SHA-256 digest")
        object.__setattr__(self, "origin", _canonical_peer_origin(self.origin))
        models = _bounded_names(self.models, "models", pattern=_MODEL_RE)
        scopes = _bounded_names(self.scopes, "scopes", maximum=16)
        if scopes != frozenset({PEER_INFERENCE_SCOPE}):
            raise ValueError("peer inference enrollment requires only compute.chat scope")
        signer_key_id = getattr(self.signer, "key_id", None)
        trust_id = getattr(self.tls, "trust_id", None)
        _identifier(signer_key_id, "signer.key_id")
        _identifier(trust_id, "tls.trust_id")
        if not callable(getattr(self.signer, "sign", None)):
            raise TypeError("signer must provide sign(payload)")
        if not callable(getattr(self.tls, "create_context", None)):
            raise TypeError("tls must provide create_context()")
        object.__setattr__(self, "models", models)
        object.__setattr__(self, "scopes", scopes)

    @property
    def signer_key_id(self) -> str:
        return self.signer.key_id

    @property
    def tls_trust_id(self) -> str:
        return self.tls.trust_id

    def sign(self, payload: bytes) -> bytes:
        if not isinstance(payload, bytes):
            raise TypeError("federation signing payload must be bytes")
        signature = self.signer.sign(payload)
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise ValueError("peer signer must return one raw Ed25519 signature")
        return signature

    def create_tls_context(self) -> ssl.SSLContext:
        context = self.tls.create_context()
        if not isinstance(context, ssl.SSLContext):
            raise TypeError("TLS handle must return an SSLContext")
        if context.verify_mode == ssl.CERT_NONE or not context.check_hostname:
            raise ValueError("peer TLS context must verify certificates and hostnames")
        if context.minimum_version < ssl.TLSVersion.TLSv1_2:
            raise ValueError("peer TLS context must require TLS 1.2 or newer")
        return context


@dataclass(frozen=True, slots=True)
class PeerEnrollmentSnapshot:
    """One immutable generation used to construct a consistent routing table."""

    generation: int
    peers: tuple[PeerInferenceEnrollment, ...]

    def __post_init__(self) -> None:
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError("enrollment generation must be a nonnegative integer")
        peers = tuple(self.peers)
        if len(peers) > 64:
            raise ValueError("at most 64 inference peers may be enrolled")
        if any(not isinstance(peer, PeerInferenceEnrollment) for peer in peers):
            raise TypeError("snapshot peers must be PeerInferenceEnrollment records")
        identities = [peer.peer_id for peer in peers]
        origins = [peer.origin for peer in peers]
        if len(set(identities)) != len(identities):
            raise ValueError("enrolled peer identifiers must be unique")
        if len(set(origins)) != len(origins):
            raise ValueError("enrolled peer origins must be unique")
        object.__setattr__(self, "peers", peers)

    def get(self, peer_id: str) -> PeerInferenceEnrollment | None:
        return next((peer for peer in self.peers if peer.peer_id == peer_id), None)


class PeerEnrollmentResolver(Protocol):
    """Read-only interface consumed by inference runtime and provider factories."""

    def snapshot(self) -> PeerEnrollmentSnapshot: ...

    def authorize(
        self,
        *,
        generation: int,
        peer_id: str,
        origin: str,
        peer_key_id: str,
        peer_key_sha256: str,
        signer_key_id: str,
        tls_trust_id: str,
        scope: str,
        model: str,
    ) -> bool: ...


class PeerEnrollmentRegistry:
    """Atomic, live authorization view populated only by authenticated enrollment."""

    def __init__(self, peers: Sequence[PeerInferenceEnrollment] = ()) -> None:
        self._lock = threading.RLock()
        self._snapshot = PeerEnrollmentSnapshot(0, tuple(peers))

    @classmethod
    def from_snapshot(cls, snapshot: PeerEnrollmentSnapshot) -> PeerEnrollmentRegistry:
        """Restore a durable generation without replaying it as fresh enrollment."""

        if not isinstance(snapshot, PeerEnrollmentSnapshot):
            raise TypeError("snapshot must be a PeerEnrollmentSnapshot")
        registry = cls()
        registry._snapshot = snapshot
        return registry

    def snapshot(self) -> PeerEnrollmentSnapshot:
        with self._lock:
            return self._snapshot

    def replace_authenticated(
        self, peers: Sequence[PeerInferenceEnrollment]
    ) -> PeerEnrollmentSnapshot:
        """Atomically publish owner-enrolled, authenticated peer capabilities."""

        with self._lock:
            replacement = PeerEnrollmentSnapshot(
                self._snapshot.generation + 1,
                tuple(peers),
            )
            self._snapshot = replacement
            return replacement

    def authorize(
        self,
        *,
        generation: int,
        peer_id: str,
        origin: str,
        peer_key_id: str,
        peer_key_sha256: str,
        signer_key_id: str,
        tls_trust_id: str,
        scope: str,
        model: str,
    ) -> bool:
        """Check all bound trust and capability fields against the current generation."""

        try:
            canonical_origin = _canonical_peer_origin(origin)
        except (TypeError, ValueError):
            return False
        with self._lock:
            enrollment = self._snapshot.get(peer_id)
            return bool(
                generation == self._snapshot.generation
                and enrollment is not None
                and canonical_origin == enrollment.origin
                and peer_key_id == enrollment.peer_key_id
                and peer_key_sha256 == enrollment.peer_key_sha256
                and signer_key_id == enrollment.signer_key_id
                and tls_trust_id == enrollment.tls_trust_id
                and scope in enrollment.scopes
                and model in enrollment.models
            )


class PeerControlError(RuntimeError):
    """Base class for safe paired-computer control failures."""


class PeerControlDenied(PeerControlError):
    """The local policy rejected a peer or inner capability before execution."""


class PeerControlConflict(PeerControlError):
    """A stable job identifier was reused with a different plan."""


class PeerControlUnavailable(PeerControlError):
    """The selected local adapter is temporarily unavailable."""


class PhysicalTakeover(PeerControlError):
    """Local human input interrupted application automation."""


class JobState(StrEnum):
    AWAITING_APPROVAL = "awaiting_approval"
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


TERMINAL_STATES = frozenset({JobState.COMPLETED, JobState.CANCELLED, JobState.FAILED})


def _identifier(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a stable 1-128 character identifier")
    return value


def _text(value: Any, field_name: str, *, maximum: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum or "\x00" in value:
        raise ValueError(f"{field_name} must contain 1 to {maximum} non-NUL characters")
    if _SECRET_VALUE_RE.search(value):
        raise ValueError(f"{field_name} appears to contain secret material")
    return value


def _relative_path(value: Any) -> str:
    path = _text(value, "relative_path", maximum=512)
    if path.startswith(("/", "\\")) or "\\" in path or ":" in path:
        raise ValueError("relative_path must stay beneath its registered workspace")
    if any(part in {"", ".", ".."} for part in path.split("/")):
        raise ValueError("relative_path contains traversal or an empty component")
    return path


def _safe_json(value: Any, *, depth: int = 0) -> Any:
    if depth > 8:
        raise ValueError("structured parameters exceed the nesting limit")
    if value is None or isinstance(value, (bool, int, str)):
        if isinstance(value, str):
            if len(value) > 65_536 or "\x00" in value:
                raise ValueError("structured string value is too large or contains NUL")
            if _SECRET_VALUE_RE.search(value):
                raise ValueError("structured parameters appear to contain secret material")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("structured numeric values must be finite")
        return value
    if isinstance(value, list):
        if len(value) > 256:
            raise ValueError("structured list contains too many items")
        return [_safe_json(item, depth=depth + 1) for item in value]
    if isinstance(value, Mapping):
        if len(value) > 128:
            raise ValueError("structured object contains too many fields")
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > 128:
                raise ValueError("structured object keys must be bounded strings")
            if _SECRET_FIELD_RE.search(key):
                raise ValueError("secret-bearing fields are forbidden in persistent peer jobs")
            normalized[key] = _safe_json(item, depth=depth + 1)
        return normalized
    raise TypeError("structured parameters must contain only JSON-compatible values")


@dataclass(frozen=True, slots=True)
class PeerControlStep:
    """One typed adapter call with a separately evaluated local capability."""

    id: str
    action: str
    adapter: str
    target: str
    parameters: Mapping[str, Any]
    expected_evidence: tuple[str, ...]

    @property
    def capability(self) -> str:
        return _ACTION_CAPABILITIES[self.action]

    @property
    def elevated(self) -> bool:
        return self.action == "software.install" and self.parameters.get("elevated") is True

    @classmethod
    def from_mapping(cls, value: Any) -> PeerControlStep:
        if not isinstance(value, Mapping):
            raise TypeError("peer-control step must be an object")
        required = {"id", "action", "adapter", "target", "parameters", "expected_evidence"}
        if set(value) != required:
            raise ValueError(f"peer-control step fields must be exactly {sorted(required)}")
        action = value["action"]
        if action not in _ACTION_CAPABILITIES:
            raise ValueError("peer-control step action is not supported")
        parameters = _safe_json(value["parameters"])
        if not isinstance(parameters, dict):
            raise TypeError("step parameters must be an object")
        required_parameters, optional_parameters = _PARAMETER_FIELDS[action]
        fields = set(parameters)
        if not required_parameters <= fields or not fields <= (
            required_parameters | optional_parameters
        ):
            raise ValueError(
                f"invalid parameters for {action}; required={sorted(required_parameters)}, "
                f"allowed={sorted(required_parameters | optional_parameters)}"
            )
        evidence = value["expected_evidence"]
        if not isinstance(evidence, list) or not (1 <= len(evidence) <= 8):
            raise ValueError("expected_evidence must contain between 1 and 8 identifiers")
        normalized_evidence = tuple(_identifier(item, "evidence") for item in evidence)
        if len(set(normalized_evidence)) != len(normalized_evidence):
            raise ValueError("expected_evidence identifiers must be unique")

        if action in _TARGET_LOCKED_ACTIONS:
            _identifier(parameters["window_id"], "window_id")
        if action in {"application.invoke", "application.text"}:
            _identifier(parameters["control_id"], "control_id")
        if action == "application.text":
            _text(parameters["text"], "text", maximum=16_384)
        if action == "application.keys":
            keys = parameters["keys"]
            if (
                not isinstance(keys, list)
                or not (1 <= len(keys) <= 32)
                or any(key not in _ALLOWED_KEYS for key in keys)
            ):
                raise ValueError("keys must use the bounded application key allowlist")
        if action == "application.script":
            _identifier(parameters["script_id"], "script_id")
        if action == "workspace.write":
            _relative_path(parameters["relative_path"])
            _text(parameters["content"], "content", maximum=131_072)
            expected = parameters.get("expected_sha256")
            if expected is not None and (
                not isinstance(expected, str) or not _SHA256_RE.fullmatch(expected)
            ):
                raise ValueError("expected_sha256 must be a lowercase SHA-256 digest")
        if action == "build.run":
            _identifier(parameters["task_id"], "task_id")
        if action in _CHECKSUM_ACTIONS:
            for field_name in ("package_id", "version", "source_id"):
                _identifier(parameters[field_name], field_name)
            if not isinstance(parameters["sha256"], str) or not _SHA256_RE.fullmatch(
                parameters["sha256"]
            ):
                raise ValueError("sha256 must be a lowercase artifact digest")
            if "elevated" in parameters and not isinstance(parameters["elevated"], bool):
                raise ValueError("elevated must be boolean")
        if action == "verify.output":
            _identifier(parameters["probe_id"], "probe_id")
        if action == "application.open" and "document_id" in parameters:
            _identifier(parameters["document_id"], "document_id")

        return cls(
            id=_identifier(value["id"], "step id"),
            action=action,
            adapter=_identifier(value["adapter"], "adapter"),
            target=_identifier(value["target"], "target"),
            parameters=parameters,
            expected_evidence=normalized_evidence,
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action,
            "adapter": self.adapter,
            "target": self.target,
            "parameters": dict(self.parameters),
            "expected_evidence": list(self.expected_evidence),
        }


@dataclass(frozen=True, slots=True)
class PeerControlPlan:
    """A bounded, restart-safe sequence; the goal is never treated as executable text."""

    goal: str
    target_computer: str
    workspace: str
    steps: tuple[PeerControlStep, ...]

    @classmethod
    def from_mapping(cls, value: Any) -> PeerControlPlan:
        if not isinstance(value, Mapping):
            raise TypeError("peer-control plan must be an object")
        required = {"goal", "target_computer", "workspace", "steps"}
        if set(value) != required:
            raise ValueError(f"peer-control plan fields must be exactly {sorted(required)}")
        raw_steps = value["steps"]
        if not isinstance(raw_steps, list) or not (1 <= len(raw_steps) <= 64):
            raise ValueError("peer-control plan must contain between 1 and 64 steps")
        steps = tuple(PeerControlStep.from_mapping(step) for step in raw_steps)
        if len({step.id for step in steps}) != len(steps):
            raise ValueError("peer-control step identifiers must be unique")
        plan = cls(
            goal=_text(value["goal"], "goal", maximum=2_000),
            target_computer=_identifier(value["target_computer"], "target_computer"),
            workspace=_identifier(value["workspace"], "workspace"),
            steps=steps,
        )
        if len(plan.canonical_bytes()) > MAX_PLAN_BYTES:
            raise ValueError(f"peer-control plan exceeds {MAX_PLAN_BYTES} bytes")
        return plan

    @property
    def required_capabilities(self) -> tuple[str, ...]:
        return tuple(sorted({"peer.control", *(step.capability for step in self.steps)}))

    def to_mapping(self) -> dict[str, Any]:
        return {
            "goal": self.goal,
            "target_computer": self.target_computer,
            "workspace": self.workspace,
            "steps": [step.to_mapping() for step in self.steps],
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.to_mapping(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


@dataclass(frozen=True, slots=True)
class PeerPermissionDecision:
    allowed: bool
    confirmation_required: bool
    reason: str


class PeerPermissionGate(Protocol):
    """Adapter for the owner-managed saved-grant policy implemented by the OS shell."""

    def review(
        self,
        *,
        peer_id: str,
        capability: str,
        target_computer: str,
        summary: str,
        elevated: bool,
    ) -> PeerPermissionDecision: ...


class ConfirmEveryPeerEffect:
    """Fail-safe default when no saved-grant evaluator has been wired."""

    def review(
        self,
        *,
        peer_id: str,
        capability: str,
        target_computer: str,
        summary: str,
        elevated: bool,
    ) -> PeerPermissionDecision:
        del peer_id, capability, target_computer, summary, elevated
        return PeerPermissionDecision(True, True, "target-local approval is required")


@dataclass(frozen=True, slots=True)
class StepContext:
    peer_id: str
    job_id: str
    request_id: str
    step_index: int
    workspace: str


@dataclass(frozen=True, slots=True)
class StepExecution:
    """Proof returned by a local adapter after observing actual application output."""

    verified: bool
    summary: str
    evidence: tuple[str, ...] = ()
    checkpoint: Mapping[str, Any] | None = None
    target_verified_before: bool | None = None
    target_verified_after: bool | None = None
    physical_takeover: bool = False
    retryable: bool = False
    artifact_sha256: str | None = None

    def __post_init__(self) -> None:
        _text(self.summary, "execution summary", maximum=2_000)
        if len(self.evidence) > 32:
            raise ValueError("execution evidence contains too many entries")
        for item in self.evidence:
            _identifier(item, "execution evidence")
        if self.checkpoint is not None:
            normalized = _safe_json(self.checkpoint)
            if not isinstance(normalized, dict):
                raise ValueError("execution checkpoint must be an object")
            object.__setattr__(self, "checkpoint", normalized)
        if self.artifact_sha256 is not None and not _SHA256_RE.fullmatch(self.artifact_sha256):
            raise ValueError("artifact_sha256 must be a lowercase SHA-256 digest")


class PeerControlRunner(Protocol):
    """Platform adapter; implementations must keep the local Stop path responsive."""

    async def execute(self, context: StepContext, step: PeerControlStep) -> StepExecution: ...

    async def stop(self, peer_id: str, job_id: str) -> None: ...


class PeerJobStore:
    """SQLite-backed job state with atomic claims and restart recovery."""

    def __init__(self, database: Database) -> None:
        self.database = database
        self._lock = threading.RLock()
        with self.database.transaction() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS peer_control_jobs (
                    peer_id TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    plan_sha256 TEXT NOT NULL CHECK(length(plan_sha256)=64),
                    plan_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN (
                        'awaiting_approval','queued','running','paused',
                        'completed','cancelled','failed'
                    )),
                    step_index INTEGER NOT NULL DEFAULT 0,
                    cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK(cancel_requested IN (0,1)),
                    approval_id TEXT UNIQUE,
                    checkpoint_json TEXT,
                    result_json TEXT,
                    error_code TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (peer_id, job_id)
                )"""
            )
            connection.execute(
                """CREATE INDEX IF NOT EXISTS idx_peer_control_jobs_state_updated
                ON peer_control_jobs(state, updated_at)"""
            )
        self.recover_interrupted()

    def recover_interrupted(self) -> int:
        """Pause in-flight work after a process restart; never replay an unknown effect."""

        with self._lock, self.database.transaction() as connection:
            cursor = connection.execute(
                """UPDATE peer_control_jobs
                SET state='paused', error_code='process_restarted', updated_at=?
                WHERE state='running'""",
                (utc_now(),),
            )
        return cursor.rowcount

    def create(
        self,
        *,
        peer_id: str,
        job_id: str,
        request_id: str,
        plan: PeerControlPlan,
        state: JobState,
        approval_id: str | None,
    ) -> None:
        now = utc_now()
        with self._lock, self.database.transaction() as connection:
            connection.execute(
                """INSERT INTO peer_control_jobs
                (peer_id,job_id,request_id,plan_sha256,plan_json,state,approval_id,
                 created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (
                    peer_id,
                    job_id,
                    request_id,
                    plan.digest,
                    plan.canonical_bytes().decode("utf-8"),
                    state.value,
                    approval_id,
                    now,
                    now,
                ),
            )

    def raw(self, peer_id: str, job_id: str) -> dict[str, Any] | None:
        return self.database.query_one(
            "SELECT * FROM peer_control_jobs WHERE peer_id=? AND job_id=?",
            (peer_id, job_id),
        )

    @staticmethod
    def plan(row: Mapping[str, Any]) -> PeerControlPlan:
        return PeerControlPlan.from_mapping(json.loads(row["plan_json"]))

    def authorize(self, peer_id: str, job_id: str, approval_id: str) -> None:
        with self._lock, self.database.transaction() as connection:
            cursor = connection.execute(
                """UPDATE peer_control_jobs SET state='queued',updated_at=?
                WHERE peer_id=? AND job_id=? AND approval_id=? AND state='awaiting_approval'""",
                (utc_now(), peer_id, job_id, approval_id),
            )
        if cursor.rowcount != 1:
            raise PeerControlConflict("peer job is not awaiting this approval")

    def claim_run(self, peer_id: str, job_id: str) -> dict[str, Any]:
        with self._lock, self.database.transaction() as connection:
            cursor = connection.execute(
                """UPDATE peer_control_jobs
                SET state='running',error_code=NULL,updated_at=?
                WHERE peer_id=? AND job_id=? AND state IN ('queued','paused')
                AND cancel_requested=0""",
                (utc_now(), peer_id, job_id),
            )
        if cursor.rowcount != 1:
            row = self.raw(peer_id, job_id)
            if row is None:
                raise KeyError("Peer-control job not found")
            raise PeerControlConflict(f"peer job cannot run from state {row['state']}")
        row = self.raw(peer_id, job_id)
        assert row is not None
        return row

    def finish_step(
        self,
        peer_id: str,
        job_id: str,
        *,
        expected_index: int,
        checkpoint: Mapping[str, Any],
        result: Mapping[str, Any],
        completed: bool,
    ) -> None:
        checkpoint_json = json.dumps(_safe_json(checkpoint), sort_keys=True, separators=(",", ":"))
        result_json = json.dumps(_safe_json(result), sort_keys=True, separators=(",", ":"))
        with self._lock, self.database.transaction() as connection:
            cursor = connection.execute(
                """UPDATE peer_control_jobs
                SET state=?,step_index=step_index+1,checkpoint_json=?,result_json=?,updated_at=?
                WHERE peer_id=? AND job_id=? AND state='running' AND step_index=?
                AND cancel_requested=0""",
                (
                    JobState.COMPLETED.value if completed else JobState.RUNNING.value,
                    checkpoint_json,
                    result_json,
                    utc_now(),
                    peer_id,
                    job_id,
                    expected_index,
                ),
            )
        if cursor.rowcount != 1:
            raise PeerControlConflict("peer job changed while recording step evidence")

    def interrupt(
        self,
        peer_id: str,
        job_id: str,
        *,
        state: JobState,
        error_code: str,
        result: Mapping[str, Any] | None = None,
    ) -> None:
        if state not in {JobState.PAUSED, JobState.FAILED, JobState.CANCELLED}:
            raise ValueError("interrupt state must be paused, failed, or cancelled")
        encoded = (
            json.dumps(_safe_json(result), sort_keys=True, separators=(",", ":"))
            if result is not None
            else None
        )
        with self._lock, self.database.transaction() as connection:
            cursor = connection.execute(
                """UPDATE peer_control_jobs
                SET state=?,error_code=?,result_json=COALESCE(?,result_json),updated_at=?
                WHERE peer_id=? AND job_id=? AND state NOT IN ('completed','cancelled','failed')""",
                (state.value, error_code, encoded, utc_now(), peer_id, job_id),
            )
        if cursor.rowcount != 1:
            row = self.raw(peer_id, job_id)
            if row is None:
                raise KeyError("Peer-control job not found")

    def request_cancel(self, peer_id: str, job_id: str) -> tuple[dict[str, Any], bool]:
        row = self.raw(peer_id, job_id)
        if row is None:
            raise KeyError("Peer-control job not found")
        if JobState(row["state"]) in TERMINAL_STATES:
            return row, False
        was_running = row["state"] == JobState.RUNNING.value
        state = JobState.RUNNING.value if was_running else JobState.CANCELLED.value
        with self._lock, self.database.transaction() as connection:
            connection.execute(
                """UPDATE peer_control_jobs
                SET cancel_requested=1,state=?,error_code='operator_stop',updated_at=?
                WHERE peer_id=? AND job_id=? AND state NOT IN ('completed','cancelled','failed')""",
                (state, utc_now(), peer_id, job_id),
            )
        current = self.raw(peer_id, job_id)
        assert current is not None
        return current, was_running


class PeerControlService:
    """Queue, authorize, run, pause, resume, and stop paired-computer jobs."""

    def __init__(
        self,
        database: Database,
        approvals: ApprovalService,
        audit: AuditLog,
        *,
        permission_gate: PeerPermissionGate | None = None,
        runner: PeerControlRunner | None = None,
    ) -> None:
        self.store = PeerJobStore(database)
        self.approvals = approvals
        self.audit = audit
        self.permission_gate = permission_gate or ConfirmEveryPeerEffect()
        self.runner = runner
        self._submit_lock = threading.RLock()

    def _reviews(self, peer_id: str, plan: PeerControlPlan) -> tuple[PeerPermissionDecision, ...]:
        reviews = [
            self.permission_gate.review(
                peer_id=peer_id,
                capability="peer.control",
                target_computer=plan.target_computer,
                summary=plan.goal,
                elevated=False,
            )
        ]
        reviews.extend(
            self.permission_gate.review(
                peer_id=peer_id,
                capability=step.capability,
                target_computer=plan.target_computer,
                summary=f"{step.action} via {step.adapter}",
                elevated=step.elevated,
            )
            for step in plan.steps
        )
        denied = next((review for review in reviews if not review.allowed), None)
        if denied is not None:
            raise PeerControlDenied(denied.reason or "target-local policy denied the job")
        return tuple(reviews)

    def submit(
        self,
        *,
        peer_id: str,
        request_id: str,
        job_id: str,
        plan: PeerControlPlan,
    ) -> dict[str, Any]:
        _identifier(peer_id, "peer_id")
        _identifier(request_id, "request_id")
        _identifier(job_id, "job_id")
        with self._submit_lock:
            existing = self.store.raw(peer_id, job_id)
            if existing is not None:
                if existing["plan_sha256"] != plan.digest:
                    raise PeerControlConflict("job_id was already bound to a different plan")
                return self.status(peer_id, job_id)

            reviews = self._reviews(peer_id, plan)
            needs_confirmation = any(review.confirmation_required for review in reviews)
            approval_id: str | None = None
            state = JobState.QUEUED
            if needs_confirmation:
                approval = self.approvals.create(
                    f"federation:{peer_id}",
                    PEER_CONTROL_APPROVAL_TOOL,
                    {
                        "peer_id": peer_id,
                        "job_id": job_id,
                        "request_id": request_id,
                        "plan_sha256": plan.digest,
                        "goal": plan.goal,
                        "target_computer": plan.target_computer,
                        "required_capabilities": list(plan.required_capabilities),
                        "step_count": len(plan.steps),
                        "steps": [
                            {
                                "id": step.id,
                                "action": step.action,
                                "adapter": step.adapter,
                                "target": step.target,
                                "elevated": step.elevated,
                            }
                            for step in plan.steps
                        ],
                    },
                    "A paired-computer job requires approval on this target",
                )
                approval_id = approval["id"]
                state = JobState.AWAITING_APPROVAL
            self.store.create(
                peer_id=peer_id,
                job_id=job_id,
                request_id=request_id,
                plan=plan,
                state=state,
                approval_id=approval_id,
            )
        self.audit.append(
            f"federation:{peer_id}",
            "peer_control.job.submitted",
            f"peer_job:{job_id}",
            {
                "request_id": request_id,
                "state": state.value,
                "step_count": len(plan.steps),
                "plan_sha256": plan.digest,
            },
        )
        return self.status(peer_id, job_id)

    def approve(self, approval_id: str, actor: str) -> dict[str, Any]:
        pending = self.approvals.get(approval_id)
        if pending is None:
            raise KeyError("Approval request not found")
        if pending.get("tool_name") != PEER_CONTROL_APPROVAL_TOOL:
            raise PeerControlConflict("approval is not for a peer-control job")
        claimed = self.approvals.claim_for_execution(approval_id, actor)
        arguments = claimed.get("arguments", {})
        peer_id = arguments.get("peer_id")
        job_id = arguments.get("job_id")
        try:
            self.store.authorize(peer_id, job_id, approval_id)
        except Exception as exc:
            self.approvals.record_execution(
                approval_id,
                succeeded=False,
                actor=actor,
                result={"error_type": type(exc).__name__, "accepted": False},
            )
            raise
        result = {"status": "queued", "accepted": True, "job_id": job_id}
        self.approvals.record_execution(approval_id, succeeded=True, actor=actor, result=result)
        self.audit.append(
            actor,
            "peer_control.job.approved",
            f"peer_job:{job_id}",
            {"peer_id": peer_id, "approval_id": approval_id},
        )
        return result

    def _reconcile_approval(self, row: Mapping[str, Any]) -> None:
        approval_id = row.get("approval_id")
        if row["state"] != JobState.AWAITING_APPROVAL.value or not approval_id:
            return
        approval = self.approvals.get(approval_id)
        if approval is not None and approval["status"] in {"denied", "expired", "failed"}:
            self.store.interrupt(
                row["peer_id"],
                row["job_id"],
                state=JobState.CANCELLED,
                error_code=f"approval_{approval['status']}",
            )

    def status(self, peer_id: str, job_id: str) -> dict[str, Any]:
        row = self.store.raw(peer_id, job_id)
        if row is None:
            raise KeyError("Peer-control job not found")
        self._reconcile_approval(row)
        row = self.store.raw(peer_id, job_id)
        assert row is not None
        plan = self.store.plan(row)
        checkpoint = json.loads(row["checkpoint_json"]) if row["checkpoint_json"] else None
        result = json.loads(row["result_json"]) if row["result_json"] else None
        return {
            "job_id": row["job_id"],
            "request_id": row["request_id"],
            "state": row["state"],
            "goal": plan.goal,
            "target_computer": plan.target_computer,
            "workspace": plan.workspace,
            "required_capabilities": list(plan.required_capabilities),
            "step_index": row["step_index"],
            "step_count": len(plan.steps),
            "cancel_requested": bool(row["cancel_requested"]),
            "approval_id": row["approval_id"],
            "checkpoint": checkpoint,
            "result": result,
            "error_code": row["error_code"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def request_cancel(self, peer_id: str, job_id: str, *, actor: str) -> dict[str, Any]:
        _, was_running = self.store.request_cancel(peer_id, job_id)
        if was_running and self.runner is not None:
            await self.runner.stop(peer_id, job_id)
            self.store.interrupt(
                peer_id,
                job_id,
                state=JobState.CANCELLED,
                error_code="operator_stop",
            )
        self.audit.append(
            actor,
            "peer_control.job.stop_requested",
            f"peer_job:{job_id}",
            {"peer_id": peer_id, "was_running": was_running},
        )
        return self.status(peer_id, job_id)

    async def run(self, peer_id: str, job_id: str, *, actor: str) -> dict[str, Any]:
        row = self.store.claim_run(peer_id, job_id)
        plan = self.store.plan(row)
        if self.runner is None:
            self.store.interrupt(
                peer_id,
                job_id,
                state=JobState.PAUSED,
                error_code="runner_unavailable",
            )
            return self.status(peer_id, job_id)

        while True:
            row = self.store.raw(peer_id, job_id)
            assert row is not None
            if row["cancel_requested"]:
                await self.runner.stop(peer_id, job_id)
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.CANCELLED,
                    error_code="operator_stop",
                )
                break
            step_index = int(row["step_index"])
            if step_index >= len(plan.steps):
                break
            step = plan.steps[step_index]
            context = StepContext(
                peer_id=peer_id,
                job_id=job_id,
                request_id=row["request_id"],
                step_index=step_index,
                workspace=plan.workspace,
            )
            try:
                execution = await self.runner.execute(context, step)
                if not isinstance(execution, StepExecution):
                    raise TypeError("peer-control runner must return StepExecution")
            except PhysicalTakeover:
                await self.runner.stop(peer_id, job_id)
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.PAUSED,
                    error_code="physical_takeover",
                )
                break
            except PeerControlUnavailable:
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.PAUSED,
                    error_code="adapter_unavailable",
                )
                break
            # Adapter implementations are external boundaries and may raise
            # arbitrary failures; normalize them into persisted job state.
            except Exception as exc:  # noqa: BLE001
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.FAILED,
                    error_code="adapter_failed",
                    result={"error_type": type(exc).__name__},
                )
                break

            current = self.store.raw(peer_id, job_id)
            assert current is not None
            if current["cancel_requested"]:
                await self.runner.stop(peer_id, job_id)
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.CANCELLED,
                    error_code="operator_stop",
                )
                break
            if execution.physical_takeover:
                await self.runner.stop(peer_id, job_id)
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.PAUSED,
                    error_code="physical_takeover",
                )
                break
            if not execution.verified:
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.PAUSED if execution.retryable else JobState.FAILED,
                    error_code="verification_incomplete",
                    result={"summary": execution.summary},
                )
                break
            if step.action in _TARGET_LOCKED_ACTIONS and (
                execution.target_verified_before is not True
                or execution.target_verified_after is not True
            ):
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.FAILED,
                    error_code="target_identity_changed",
                )
                break
            if not set(step.expected_evidence) <= set(execution.evidence):
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.FAILED,
                    error_code="expected_evidence_missing",
                )
                break
            if step.action in _CHECKSUM_ACTIONS and (
                execution.artifact_sha256 != step.parameters["sha256"]
            ):
                self.store.interrupt(
                    peer_id,
                    job_id,
                    state=JobState.FAILED,
                    error_code="artifact_digest_mismatch",
                )
                break

            completed = step_index + 1 == len(plan.steps)
            checkpoint = {
                "step_id": step.id,
                "step_index": step_index,
                "summary": execution.summary,
                **dict(execution.checkpoint or {}),
            }
            result = {
                "verified": True,
                "step_id": step.id,
                "evidence": list(execution.evidence),
            }
            self.store.finish_step(
                peer_id,
                job_id,
                expected_index=step_index,
                checkpoint=checkpoint,
                result=result,
                completed=completed,
            )
            self.audit.append(
                actor,
                "peer_control.step.verified",
                f"peer_job:{job_id}",
                {
                    "peer_id": peer_id,
                    "step_id": step.id,
                    "step_index": step_index,
                    "action": step.action,
                },
            )
            if completed:
                break

        status = self.status(peer_id, job_id)
        self.audit.append(
            actor,
            f"peer_control.job.{status['state']}",
            f"peer_job:{job_id}",
            {"peer_id": peer_id, "step_index": status["step_index"]},
        )
        return status

    async def handle(self, *, peer_id: str, request_id: str, request: Any) -> dict[str, Any]:
        operation = request.operation
        if operation == "submit":
            return self.submit(
                peer_id=peer_id,
                request_id=request_id,
                job_id=request.job_id,
                plan=PeerControlPlan.from_mapping(request.plan),
            )
        if operation == "status":
            return self.status(peer_id, request.job_id)
        if operation == "cancel":
            return await self.request_cancel(peer_id, request.job_id, actor=f"federation:{peer_id}")
        raise ValueError("unsupported peer-control operation")


__all__ = [
    "PEER_CONTROL_APPROVAL_TOOL",
    "PEER_INFERENCE_SCOPE",
    "ConfirmEveryPeerEffect",
    "JobState",
    "PeerControlConflict",
    "PeerControlDenied",
    "PeerControlError",
    "PeerControlPlan",
    "PeerControlRunner",
    "PeerControlService",
    "PeerControlStep",
    "PeerControlUnavailable",
    "PeerEnrollmentRegistry",
    "PeerEnrollmentResolver",
    "PeerEnrollmentSnapshot",
    "PeerInferenceEnrollment",
    "PeerPermissionDecision",
    "PeerPermissionGate",
    "PeerSignerHandle",
    "PeerTlsHandle",
    "PhysicalTakeover",
    "StepContext",
    "StepExecution",
]
