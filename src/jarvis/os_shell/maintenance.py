"""Guarded maintenance cleanup and workspace actions with rollback and audit evidence."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import shutil
import stat
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ..audit import AuditLog
from .guardrails import GuardrailBoundary

DEFAULT_CLEANUP_PATTERNS: tuple[str, ...] = ("*.tmp", "*.bak", "*.pyc", "*.pyo")
DEFAULT_MAX_ENTRIES = 500
HARD_MAX_ENTRIES = 5000
DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
DEFAULT_PLAN_TTL_SECONDS = 900
_HASH_CHUNK_BYTES = 65_536


class MaintenanceError(RuntimeError):
    """Raised when a maintenance or workspace action violates policy or integrity checks."""


class MaintenanceCancelled(MaintenanceError):
    """Raised when a maintenance preview, apply, or workspace action is cancelled."""


class CleanupPartialRollback(MaintenanceError):
    """Cleanup failed and its rollback left files in quarantine as a recoverable batch."""

    def __init__(self, message: str, *, batch_id: str, evidence: dict[str, Any]) -> None:
        super().__init__(message)
        self.batch_id = batch_id
        self.evidence = evidence


class CleanupCancelledPartial(CleanupPartialRollback, MaintenanceCancelled):
    """Cleanup was cancelled and its rollback left files in quarantine."""


class _QuarantineUnlinkError(MaintenanceError):
    """Raised when rollback copied and verified the target, but unlinking quarantine failed."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _no_symlink_components(path: Path, stop_at: Path) -> bool:
    """Return True only when neither path nor any intermediate component up to stop_at is a symlink."""
    current = path
    while True:
        try:
            if current.is_symlink():
                return False
        except OSError:
            return False
        if current == stop_at:
            return True
        parent = current.parent
        if parent == current:
            return False
        current = parent


def _normalize_roots(allowed_roots: Sequence[Path]) -> tuple[Path, ...]:
    roots = tuple(Path(root).expanduser().resolve() for root in allowed_roots)
    if not roots:
        raise MaintenanceError("At least one allowed root is required")
    return roots


def _resolve_confined_dir(
    raw_path: str | Path,
    allowed_roots: tuple[Path, ...],
    *,
    deny_hidden_paths: bool,
) -> tuple[Path, Path]:
    if not isinstance(raw_path, (str, Path)):
        raise MaintenanceError("Target directory must be a path")
    text = str(raw_path).strip()
    if not text:
        raise MaintenanceError("Target directory must not be empty")
    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        candidate = allowed_roots[0] / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise MaintenanceError(f"Target directory could not be resolved: {text}") from exc
    matching_root = next(
        (root for root in allowed_roots if resolved == root or resolved.is_relative_to(root)),
        None,
    )
    if matching_root is None:
        raise MaintenanceError("Target directory is outside allowed roots")
    if candidate.is_symlink():
        raise MaintenanceError("Target directory must not be a symlink")
    if candidate.is_relative_to(matching_root) and not _no_symlink_components(
        candidate, matching_root
    ):
        raise MaintenanceError("Target directory traverses a symlink")
    if not _no_symlink_components(resolved, matching_root):
        raise MaintenanceError("Target directory traverses a symlink")
    if not resolved.is_dir():
        raise MaintenanceError("Target path must be an existing directory")
    if deny_hidden_paths:
        relative = resolved.relative_to(matching_root)
        if any(part.startswith(".") for part in relative.parts):
            raise MaintenanceError("Hidden target directories are blocked by policy")
    return resolved, matching_root


def _validate_patterns(patterns: Sequence[str]) -> tuple[str, ...]:
    if isinstance(patterns, (str, bytes)) or not isinstance(patterns, Sequence) or not patterns:
        raise MaintenanceError("At least one cleanup pattern is required")
    if len(patterns) > 32:
        raise MaintenanceError("Too many cleanup patterns requested")
    cleaned: list[str] = []
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern.strip():
            raise MaintenanceError("Cleanup patterns must be non-empty strings")
        value = pattern.strip()
        if len(value) > 128 or "\x00" in value or value.startswith(("/", "\\")) or ".." in value:
            raise MaintenanceError(f"Unsafe cleanup pattern: {value}")
        cleaned.append(value)
    return tuple(dict.fromkeys(cleaned))


def _matches_pattern(relative_posix: str, filename: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if "/" in pattern:
            if fnmatch.fnmatchcase(relative_posix, pattern):
                return True
        elif fnmatch.fnmatchcase(filename, pattern):
            return True
    return False


def _copy_verified_with_fsync(source: Path, destination: Path, *, label: str) -> None:
    expected_hash = _sha256_file(source)
    created = False
    try:
        with source.open("rb") as src, destination.open("xb") as dst:
            created = True
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        shutil.copystat(source, destination)
    except Exception:
        if created:
            destination.unlink(missing_ok=True)
        raise
    if _sha256_file(destination) != expected_hash:
        destination.unlink(missing_ok=True)
        raise MaintenanceError(f"{label} verification failed for {destination.name}")


def _move_to_quarantine(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(destination.parent, 0o700)
    except OSError:
        pass
    try:
        os.replace(source, destination)
    except OSError:
        # Cross-device fallback: copy with metadata, fsync, verify digest, then unlink source.
        _copy_verified_with_fsync(source, destination, label="Quarantine copy")
        try:
            source.unlink()
        except Exception:
            destination.unlink(missing_ok=True)
            raise


def _restore_from_quarantine(quarantine_path: Path, original_path: Path) -> None:
    original_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(quarantine_path, original_path)
    except OSError:
        _copy_verified_with_fsync(quarantine_path, original_path, label="Rollback")
        try:
            quarantine_path.unlink()
        except OSError as exc:
            raise _QuarantineUnlinkError(
                f"Restored {original_path.name} but failed to remove quarantine copy: {exc}"
            ) from exc


@dataclass(frozen=True, slots=True)
class CleanupCandidate:
    relative_path: str
    size_bytes: int
    mtime_ns: int
    sha256: str


@dataclass(frozen=True, slots=True)
class CleanupPlan:
    plan_id: str
    root: Path
    matching_root: Path
    patterns: tuple[str, ...]
    candidates: tuple[CleanupCandidate, ...]
    total_bytes: int
    skipped_symlinks: int
    skipped_hidden: int
    truncated: bool
    plan_sha256: str
    created_at: datetime
    expires_at: datetime

    def summary(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "plan_sha256": self.plan_sha256,
            "root": str(self.root),
            "patterns": list(self.patterns),
            "candidate_count": len(self.candidates),
            "total_bytes": self.total_bytes,
            "skipped_symlinks": self.skipped_symlinks,
            "skipped_hidden": self.skipped_hidden,
            "truncated": self.truncated,
            "candidates": [
                {
                    "relative_path": item.relative_path,
                    "size_bytes": item.size_bytes,
                    "sha256": item.sha256,
                }
                for item in self.candidates
            ],
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }


@dataclass(frozen=True, slots=True)
class QuarantinedItem:
    relative_path: str
    original_path: Path
    quarantine_path: Path
    size_bytes: int
    sha256: str


@dataclass(slots=True)
class CleanupBatch:
    batch_id: str
    plan_id: str
    plan_sha256: str
    root: Path
    matching_root: Path
    quarantine_dir: Path
    items: tuple[QuarantinedItem, ...]
    moved_bytes: int
    status: str
    applied_at: datetime
    rolled_back_at: datetime | None = None
    restored_paths: set[str] = field(default_factory=set)
    pending_quarantine_unlink: set[str] = field(default_factory=set)

    def evidence(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "plan_id": self.plan_id,
            "plan_sha256": self.plan_sha256,
            "root": str(self.root),
            "quarantine_dir": str(self.quarantine_dir),
            "moved_count": len(self.items),
            "moved_bytes": self.moved_bytes,
            "restored_count": len(self.restored_paths),
            "status": self.status,
            "applied_at": self.applied_at.isoformat(),
            "rolled_back_at": self.rolled_back_at.isoformat() if self.rolled_back_at else None,
        }


@dataclass(slots=True)
class WorkspaceSession:
    session_id: str
    workspace: Path
    matching_root: Path
    label: str
    opened_at: datetime
    status: str = "open"
    closed_at: datetime | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def evidence(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "workspace": str(self.workspace),
            "label": self.label,
            "status": self.status,
            "opened_at": self.opened_at.isoformat(),
            "closed_at": self.closed_at.isoformat() if self.closed_at else None,
            "metadata": dict(self.metadata),
        }


class MaintenanceService:
    """Preview, reversibly apply, cancel, and roll back bounded cleanup plans."""

    def __init__(
        self,
        boundary: GuardrailBoundary,
        audit: AuditLog,
        *,
        allowed_roots: Sequence[Path],
        quarantine_root: Path,
        deny_hidden_paths: bool = True,
        plan_ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.boundary = boundary
        self.audit = audit
        self._allowed_roots = _normalize_roots(allowed_roots)
        self._quarantine_root = Path(quarantine_root).expanduser().resolve()
        self._deny_hidden_paths = deny_hidden_paths
        if plan_ttl_seconds < 1:
            raise MaintenanceError("plan_ttl_seconds must be positive")
        self._plan_ttl_seconds = plan_ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._plans: dict[str, CleanupPlan] = {}
        self._applied_plans: set[str] = set()
        self._batches: dict[str, CleanupBatch] = {}

    def get_plan(self, plan_id: str) -> CleanupPlan | None:
        with self._lock:
            return self._plans.get(plan_id)

    def get_batch(self, batch_id: str) -> CleanupBatch | None:
        with self._lock:
            return self._batches.get(batch_id)

    def list_batches(self) -> list[CleanupBatch]:
        with self._lock:
            return list(self._batches.values())

    def preview_cleanup(
        self,
        target_dir: str | Path,
        *,
        patterns: Sequence[str] = DEFAULT_CLEANUP_PATTERNS,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        actor: str = "assistant",
        cancel_event: threading.Event | None = None,
    ) -> CleanupPlan:
        """Scan a confined directory without mutating files and return a bound CleanupPlan."""
        if isinstance(max_entries, bool) or not 1 <= max_entries <= HARD_MAX_ENTRIES:
            raise MaintenanceError(f"max_entries must be between 1 and {HARD_MAX_ENTRIES}")
        if isinstance(max_total_bytes, bool) or max_total_bytes < 1:
            raise MaintenanceError("max_total_bytes must be positive")

        validated_patterns = _validate_patterns(patterns)
        root, matching_root = _resolve_confined_dir(
            target_dir,
            self._allowed_roots,
            deny_hidden_paths=self._deny_hidden_paths,
        )
        if root == self._quarantine_root or root.is_relative_to(self._quarantine_root):
            raise MaintenanceError("Quarantine directory cannot be used as a cleanup target")

        self.boundary.request(
            "cleanup.preview",
            {"root": str(root), "patterns": list(validated_patterns)},
            actor=actor,
        )

        if cancel_event is not None and cancel_event.is_set():
            self.audit.append(
                actor,
                "os_shell.cleanup_preview_cancelled",
                f"cleanup:{root}",
                {"reason": "cancelled_before_scan"},
            )
            raise MaintenanceCancelled("Cleanup preview was cancelled")

        candidates: list[CleanupCandidate] = []
        total_bytes = 0
        skipped_symlinks = 0
        skipped_hidden = 0
        truncated = False

        for current_dir, dir_names, file_names in os.walk(root, topdown=True, followlinks=False):
            if cancel_event is not None and cancel_event.is_set():
                self.audit.append(
                    actor,
                    "os_shell.cleanup_preview_cancelled",
                    f"cleanup:{root}",
                    {"reason": "cancelled_during_scan", "scanned_candidates": len(candidates)},
                )
                raise MaintenanceCancelled("Cleanup preview was cancelled")

            current_path = Path(current_dir)
            dir_names.sort()
            file_names.sort()

            kept_dirs: list[str] = []
            for dirname in dir_names:
                subdir = current_path / dirname
                if subdir == self._quarantine_root or subdir.is_relative_to(self._quarantine_root):
                    continue
                if subdir.is_symlink():
                    skipped_symlinks += 1
                    continue
                if self._deny_hidden_paths and dirname.startswith("."):
                    skipped_hidden += 1
                    continue
                kept_dirs.append(dirname)
            dir_names[:] = kept_dirs

            for filename in file_names:
                if cancel_event is not None and cancel_event.is_set():
                    self.audit.append(
                        actor,
                        "os_shell.cleanup_preview_cancelled",
                        f"cleanup:{root}",
                        {"reason": "cancelled_during_scan", "scanned_candidates": len(candidates)},
                    )
                    raise MaintenanceCancelled("Cleanup preview was cancelled")

                file_path = current_path / filename
                try:
                    info = file_path.lstat()
                except OSError:
                    continue
                if stat.S_ISLNK(info.st_mode):
                    skipped_symlinks += 1
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if self._deny_hidden_paths and filename.startswith("."):
                    skipped_hidden += 1
                    continue

                relative_posix = file_path.relative_to(root).as_posix()
                if not _matches_pattern(relative_posix, filename, validated_patterns):
                    continue

                if len(candidates) >= max_entries or total_bytes + info.st_size > max_total_bytes:
                    truncated = True
                    break

                candidates.append(
                    CleanupCandidate(
                        relative_path=relative_posix,
                        size_bytes=info.st_size,
                        mtime_ns=info.st_mtime_ns,
                        sha256=_sha256_file(file_path),
                    )
                )
                total_bytes += info.st_size

            if truncated:
                break

        candidates.sort(key=lambda item: item.relative_path)
        now = self._clock()
        plan_id = str(uuid.uuid4())
        plan_sha256 = _canonical_sha256(
            {
                "root": str(root),
                "patterns": list(validated_patterns),
                "candidates": [
                    {
                        "relative_path": item.relative_path,
                        "size_bytes": item.size_bytes,
                        "mtime_ns": item.mtime_ns,
                        "sha256": item.sha256,
                    }
                    for item in candidates
                ],
                "total_bytes": total_bytes,
            }
        )
        plan = CleanupPlan(
            plan_id=plan_id,
            root=root,
            matching_root=matching_root,
            patterns=validated_patterns,
            candidates=tuple(candidates),
            total_bytes=total_bytes,
            skipped_symlinks=skipped_symlinks,
            skipped_hidden=skipped_hidden,
            truncated=truncated,
            plan_sha256=plan_sha256,
            created_at=now,
            expires_at=now + timedelta(seconds=self._plan_ttl_seconds),
        )
        with self._lock:
            self._plans[plan_id] = plan

        self.audit.append(
            actor,
            "os_shell.cleanup_previewed",
            f"cleanup_plan:{plan_id}",
            {
                "plan_sha256": plan_sha256,
                "root": str(root),
                "candidate_count": len(candidates),
                "total_bytes": total_bytes,
                "skipped_symlinks": skipped_symlinks,
                "skipped_hidden": skipped_hidden,
                "truncated": truncated,
            },
        )
        return plan

    def request_cleanup_apply(self, plan_id: str, *, actor: str = "assistant") -> dict[str, Any]:
        plan = self._require_valid_plan(plan_id)
        return self.boundary.request(
            "cleanup.apply",
            {
                "plan_id": plan.plan_id,
                "plan_sha256": plan.plan_sha256,
                "root": str(plan.root),
                "candidate_count": len(plan.candidates),
                "total_bytes": plan.total_bytes,
            },
            actor=actor,
        )

    def apply_cleanup_approval(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str = "hud",
        cancel_event: threading.Event | None = None,
    ) -> CleanupBatch:
        """Consume one approved cleanup.apply request and quarantine matched files."""
        applied_batch: CleanupBatch | None = None

        def handler(action: str, arguments: dict[str, Any]) -> dict[str, Any]:
            nonlocal applied_batch
            if action != "cleanup.apply":
                raise MaintenanceError("Unexpected approval action for cleanup")
            plan_id = arguments.get("plan_id")
            plan_sha256 = arguments.get("plan_sha256")
            if not isinstance(plan_id, str) or not isinstance(plan_sha256, str):
                raise MaintenanceError("Cleanup approval is missing plan binding")
            applied_batch = self._execute_cleanup_plan(
                plan_id=plan_id,
                expected_sha256=plan_sha256,
                actor=actor,
                cancel_event=cancel_event,
            )
            return applied_batch.evidence()

        self.boundary.execute_approval(
            request_id,
            actor=actor,
            confirmation_channel=confirmation_channel,
            handler=handler,
        )
        if applied_batch is None:  # pragma: no cover - defensive invariant
            raise MaintenanceError("Cleanup batch did not produce an execution record")
        return applied_batch

    def _require_valid_plan(
        self,
        plan_id: str,
        *,
        expected_sha256: str | None = None,
    ) -> CleanupPlan:
        with self._lock:
            plan = self._plans.get(plan_id)
            if plan is None:
                raise MaintenanceError("Cleanup plan was not found")
            if plan_id in self._applied_plans:
                raise MaintenanceError("Cleanup plan has already been applied")
        if self._clock() >= plan.expires_at:
            raise MaintenanceError("Cleanup plan has expired; run a fresh preview")
        if expected_sha256 is not None and plan.plan_sha256 != expected_sha256:
            raise MaintenanceError("Cleanup plan digest does not match reviewed preview")
        return plan

    def _rollback_items(
        self,
        items: Sequence[QuarantinedItem],
        *,
        matching_root: Path,
        restored_paths: set[str] | None = None,
        pending_quarantine_unlink: set[str] | None = None,
    ) -> tuple[int, list[str]]:
        restored = 0
        errors: list[str] = []
        for item in reversed(items):
            if restored_paths is not None and item.relative_path in restored_paths:
                continue
            try:
                if not _no_symlink_components(item.original_path.parent, matching_root):
                    raise MaintenanceError(
                        f"Original parent directory became a symlink: {item.relative_path}"
                    )
                if (
                    pending_quarantine_unlink is not None
                    and item.relative_path in pending_quarantine_unlink
                ):
                    if item.original_path.is_symlink():
                        raise MaintenanceError(
                            f"Original target became a symlink: {item.relative_path}"
                        )
                    if item.original_path.exists():
                        if (
                            not item.original_path.is_file()
                            or _sha256_file(item.original_path) != item.sha256
                        ):
                            raise MaintenanceError(
                                f"Original target already exists; refusing overwrite: "
                                f"{item.relative_path}"
                            )
                        item.quarantine_path.unlink(missing_ok=True)
                        pending_quarantine_unlink.discard(item.relative_path)
                        if restored_paths is not None:
                            restored_paths.add(item.relative_path)
                        restored += 1
                        continue
                    pending_quarantine_unlink.discard(item.relative_path)
                if item.original_path.exists() or item.original_path.is_symlink():
                    raise MaintenanceError(
                        f"Original target already exists; refusing overwrite: {item.relative_path}"
                    )
                if not item.quarantine_path.is_file() or item.quarantine_path.is_symlink():
                    raise MaintenanceError(
                        f"Quarantined file missing for rollback: {item.relative_path}"
                    )
                if _sha256_file(item.quarantine_path) != item.sha256:
                    raise MaintenanceError(
                        f"Quarantined file digest mismatch for {item.relative_path}"
                    )
                try:
                    _restore_from_quarantine(item.quarantine_path, item.original_path)
                except _QuarantineUnlinkError:
                    if pending_quarantine_unlink is not None:
                        pending_quarantine_unlink.add(item.relative_path)
                    raise
                if restored_paths is not None:
                    restored_paths.add(item.relative_path)
                restored += 1
            except Exception as exc:  # noqa: BLE001 - continue restoring remaining entries
                errors.append(f"{item.relative_path}: {exc}")
        return restored, errors

    def _execute_cleanup_plan(
        self,
        *,
        plan_id: str,
        expected_sha256: str,
        actor: str,
        cancel_event: threading.Event | None = None,
    ) -> CleanupBatch:
        plan = self._require_valid_plan(plan_id, expected_sha256=expected_sha256)
        if not _no_symlink_components(plan.root, plan.matching_root) or not plan.root.is_dir():
            raise MaintenanceError("Cleanup root is no longer a valid confined directory")

        batch_id = str(uuid.uuid4())
        quarantine_dir = self._quarantine_root / batch_id
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._quarantine_root, 0o700)
            os.chmod(quarantine_dir, 0o700)
        except OSError:
            pass

        moved: list[QuarantinedItem] = []
        moved_bytes = 0

        def rollback_partial(reason: str) -> tuple[int, list[str]]:
            restored_paths: set[str] = set()
            pending_quarantine_unlink: set[str] = set()
            restored, errors = self._rollback_items(
                moved,
                matching_root=plan.matching_root,
                restored_paths=restored_paths,
                pending_quarantine_unlink=pending_quarantine_unlink,
            )
            if not errors:
                shutil.rmtree(quarantine_dir, ignore_errors=True)
            else:
                now = self._clock()
                partial_batch = CleanupBatch(
                    batch_id=batch_id,
                    plan_id=plan.plan_id,
                    plan_sha256=plan.plan_sha256,
                    root=plan.root,
                    matching_root=plan.matching_root,
                    quarantine_dir=quarantine_dir,
                    items=tuple(moved),
                    moved_bytes=moved_bytes,
                    status="rollback_partial",
                    applied_at=now,
                    rolled_back_at=now,
                    restored_paths=restored_paths,
                    pending_quarantine_unlink=pending_quarantine_unlink,
                )
                with self._lock:
                    self._applied_plans.add(plan.plan_id)
                    self._batches[batch_id] = partial_batch
            self.audit.append(
                actor,
                "os_shell.cleanup_aborted",
                f"cleanup_plan:{plan.plan_id}",
                {
                    "batch_id": batch_id,
                    "reason": reason,
                    "restored_count": restored,
                    "rollback_errors": errors,
                    "quarantine_retained": bool(errors),
                },
            )
            return restored, errors

        try:
            for candidate in plan.candidates:
                if cancel_event is not None and cancel_event.is_set():
                    _restored, rollback_errors = rollback_partial("cancelled")
                    if rollback_errors:
                        raise CleanupCancelledPartial(
                            batch_id=batch_id,
                            evidence=self._partial_batch_evidence(batch_id),
                            message=f"Cleanup execution was cancelled; partial rollback retained as "
                            f"batch {batch_id} ({len(rollback_errors)} error(s): "
                            f"{rollback_errors[0]})",
                        )
                    raise MaintenanceCancelled("Cleanup execution was cancelled and rolled back")

                source = plan.root / candidate.relative_path
                if not _no_symlink_components(source.parent, plan.matching_root):
                    raise MaintenanceError(
                        f"Symlink component appeared in target path: {candidate.relative_path}"
                    )
                try:
                    info = source.lstat()
                except OSError as exc:
                    raise MaintenanceError(
                        f"Target disappeared before cleanup: {candidate.relative_path}"
                    ) from exc
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    raise MaintenanceError(
                        f"Target changed type before cleanup: {candidate.relative_path}"
                    )
                if (
                    info.st_size != candidate.size_bytes
                    or info.st_mtime_ns != candidate.mtime_ns
                    or _sha256_file(source) != candidate.sha256
                ):
                    raise MaintenanceError(
                        f"Target changed since cleanup preview: {candidate.relative_path}"
                    )

                destination = quarantine_dir / candidate.relative_path
                _move_to_quarantine(source, destination)
                moved.append(
                    QuarantinedItem(
                        relative_path=candidate.relative_path,
                        original_path=source,
                        quarantine_path=destination,
                        size_bytes=candidate.size_bytes,
                        sha256=candidate.sha256,
                    )
                )
                moved_bytes += candidate.size_bytes
        except MaintenanceCancelled:
            raise
        except Exception as exc:
            _restored, rollback_errors = rollback_partial(type(exc).__name__)
            if rollback_errors:
                raise CleanupPartialRollback(
                    batch_id=batch_id,
                    evidence=self._partial_batch_evidence(batch_id),
                    message=f"{exc}; partial rollback retained as batch {batch_id} "
                    f"({len(rollback_errors)} error(s): {rollback_errors[0]})",
                ) from exc
            if isinstance(exc, MaintenanceError):
                raise
            raise MaintenanceError(f"Cleanup execution failed and rolled back: {exc}") from exc

        batch = CleanupBatch(
            batch_id=batch_id,
            plan_id=plan.plan_id,
            plan_sha256=plan.plan_sha256,
            root=plan.root,
            matching_root=plan.matching_root,
            quarantine_dir=quarantine_dir,
            items=tuple(moved),
            moved_bytes=moved_bytes,
            status="applied",
            applied_at=self._clock(),
        )
        with self._lock:
            self._applied_plans.add(plan.plan_id)
            self._batches[batch_id] = batch

        self.audit.append(
            actor,
            "os_shell.cleanup_applied",
            f"cleanup_batch:{batch_id}",
            {
                "plan_id": plan.plan_id,
                "plan_sha256": plan.plan_sha256,
                "moved_count": len(moved),
                "moved_bytes": moved_bytes,
            },
        )
        return batch

    def _partial_batch_evidence(self, batch_id: str) -> dict[str, Any]:
        with self._lock:
            batch = self._batches.get(batch_id)
            return batch.evidence() if batch is not None else {"batch_id": batch_id}

    def rollback_cleanup(
        self,
        batch_id: str,
        *,
        actor: str,
        reason: str = "operator_rollback",
    ) -> dict[str, Any]:
        """Restore quarantined files from a completed cleanup batch in reverse order."""
        with self._lock:
            batch = self._batches.get(batch_id)
            if batch is None:
                raise MaintenanceError("Cleanup batch was not found")
            if batch.status == "rolled_back":
                raise MaintenanceError("Cleanup batch has already been rolled back")
            if batch.status not in {"applied", "rollback_partial"}:
                raise MaintenanceError(f"Cleanup batch cannot be rolled back from {batch.status}")

        restored, errors = self._rollback_items(
            batch.items,
            matching_root=batch.matching_root,
            restored_paths=batch.restored_paths,
            pending_quarantine_unlink=batch.pending_quarantine_unlink,
        )
        with self._lock:
            batch.rolled_back_at = self._clock()
            batch.status = "rolled_back" if not errors else "rollback_partial"
            total_restored = len(batch.restored_paths)
        if not errors:
            shutil.rmtree(batch.quarantine_dir, ignore_errors=True)

        evidence = {
            "batch_id": batch.batch_id,
            "plan_id": batch.plan_id,
            "reason": reason,
            "status": batch.status,
            "restored_count": restored,
            "total_restored_count": total_restored,
            "errors": errors,
        }
        self.audit.append(
            actor,
            "os_shell.cleanup_rolled_back",
            f"cleanup_batch:{batch_id}",
            evidence,
        )
        if errors:
            raise MaintenanceError(f"Cleanup rollback had {len(errors)} error(s): {errors[0]}")
        return evidence


class WorkspaceManager:
    """Open and close configured workspaces strictly inside allowed roots."""

    def __init__(
        self,
        boundary: GuardrailBoundary,
        audit: AuditLog,
        *,
        allowed_roots: Sequence[Path],
        deny_hidden_paths: bool = True,
        opener: Callable[[Path, str], dict[str, Any] | None] | None = None,
        closer: Callable[[WorkspaceSession], dict[str, Any] | None] | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.boundary = boundary
        self.audit = audit
        self._allowed_roots = _normalize_roots(allowed_roots)
        self._deny_hidden_paths = deny_hidden_paths
        self._opener = opener
        self._closer = closer
        self._clock = clock
        self._lock = threading.RLock()
        self._sessions: dict[str, WorkspaceSession] = {}

    def get_session(self, session_id: str) -> WorkspaceSession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def list_sessions(self) -> list[WorkspaceSession]:
        with self._lock:
            return list(self._sessions.values())

    def resolve_workspace(self, workspace: str | Path) -> tuple[Path, Path]:
        return _resolve_confined_dir(
            workspace,
            self._allowed_roots,
            deny_hidden_paths=self._deny_hidden_paths,
        )

    def request_open(
        self,
        workspace: str | Path,
        *,
        actor: str = "assistant",
        label: str = "",
    ) -> dict[str, Any]:
        resolved, _matching_root = self.resolve_workspace(workspace)
        clean_label = label.strip()[:120] if isinstance(label, str) else ""
        return self.boundary.request(
            "workspace.open",
            {"workspace": str(resolved), "label": clean_label},
            actor=actor,
        )

    def open_workspace_approval(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str = "hud",
        cancel_event: threading.Event | None = None,
    ) -> WorkspaceSession:
        session: WorkspaceSession | None = None

        def handler(action: str, arguments: dict[str, Any]) -> dict[str, Any]:
            nonlocal session
            if action != "workspace.open":
                raise MaintenanceError("Unexpected approval action for workspace")
            raw_workspace = arguments.get("workspace")
            label = arguments.get("label", "")
            if not isinstance(raw_workspace, str) or not isinstance(label, str):
                raise MaintenanceError("Workspace approval payload is invalid")
            session = self._execute_open(
                workspace=raw_workspace,
                label=label,
                actor=actor,
                cancel_event=cancel_event,
            )
            return session.evidence()

        self.boundary.execute_approval(
            request_id,
            actor=actor,
            confirmation_channel=confirmation_channel,
            handler=handler,
        )
        if session is None:  # pragma: no cover - defensive invariant
            raise MaintenanceError("Workspace open did not produce a session")
        return session

    def _execute_open(
        self,
        *,
        workspace: str | Path,
        label: str,
        actor: str,
        cancel_event: threading.Event | None = None,
    ) -> WorkspaceSession:
        resolved, matching_root = self.resolve_workspace(workspace)
        if cancel_event is not None and cancel_event.is_set():
            self.audit.append(
                actor,
                "os_shell.workspace_open_cancelled",
                f"workspace:{resolved}",
                {"label": label},
            )
            raise MaintenanceCancelled("Workspace open was cancelled")

        extra: dict[str, Any] = {}
        if self._opener is not None:
            opened_meta = self._opener(resolved, label)
            if opened_meta is not None:
                if not isinstance(opened_meta, dict):
                    raise MaintenanceError("Workspace opener must return a dict or None")
                extra = dict(opened_meta)

        session_id = str(uuid.uuid4())
        session = WorkspaceSession(
            session_id=session_id,
            workspace=resolved,
            matching_root=matching_root,
            label=label,
            opened_at=self._clock(),
            metadata=extra,
        )
        with self._lock:
            self._sessions[session_id] = session

        self.audit.append(
            actor,
            "os_shell.workspace_opened",
            f"workspace_session:{session_id}",
            {"workspace": str(resolved), "label": label},
        )
        return session

    def close_workspace(
        self,
        session_id: str,
        *,
        actor: str,
        reason: str = "operator_close",
    ) -> dict[str, Any]:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                raise MaintenanceError("Workspace session was not found")
            if session.status == "closed":
                raise MaintenanceError("Workspace session is already closed")

        close_meta: dict[str, Any] = {}
        if self._closer is not None:
            result = self._closer(session)
            if result is not None:
                if not isinstance(result, dict):
                    raise MaintenanceError("Workspace closer must return a dict or None")
                close_meta = dict(result)

        session.status = "closed"
        session.closed_at = self._clock()
        evidence = {
            "session_id": session.session_id,
            "workspace": str(session.workspace),
            "reason": reason,
            "status": session.status,
            "closed_at": session.closed_at.isoformat(),
            **close_meta,
        }
        self.audit.append(
            actor,
            "os_shell.workspace_closed",
            f"workspace_session:{session_id}",
            evidence,
        )
        return evidence
