"""Hot/cold memory tiering with bounded caches, integrity checks, and backpressure."""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import os
import tempfile
import threading
import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from ..audit import AuditLog
from ..database import Database
from ..privacy import redact_sensitive_text

OverflowPolicy = Literal["demote_lru", "reject"]


class StorageTierError(RuntimeError):
    """Base failure for tiered hot/cold memory operations."""


class StorageBackpressureError(StorageTierError):
    """Raised when hot or cold tier capacity limits reject additional writes."""


class ColdArchiveIntegrityError(StorageTierError):
    """Raised when a cold archive is missing, tampered with, or escapes cold_root."""


def _require_positive_int(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    if len(left) != len(right) or not left:
        return -1.0
    numerator = sum(a * b for a, b in zip(left, right, strict=True))
    denominator = math.sqrt(sum(a * a for a in left)) * math.sqrt(sum(b * b for b in right))
    return numerator / denominator if denominator else 0.0


def _validate_embedding(embedding: Sequence[float] | None) -> list[float]:
    if embedding is None:
        return []
    result: list[float] = []
    for value in embedding:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("Embedding values must be numeric")
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("Embedding values must be finite")
        result.append(number)
    return result


def _item_byte_size(content: str, metadata: Mapping[str, Any], embedding: Sequence[float]) -> int:
    metadata_bytes = len(json.dumps(dict(metadata), sort_keys=True, separators=(",", ":")).encode())
    embedding_bytes = len(json.dumps(list(embedding), separators=(",", ":")).encode())
    return len(content.encode("utf-8")) + metadata_bytes + embedding_bytes


@dataclass(frozen=True, slots=True)
class StorageTierPolicy:
    """Bounds governing hot cache, hot SQLite tier, cold archives, and backpressure."""

    max_hot_items: int = 500
    max_hot_bytes: int = 8 * 1024 * 1024
    max_hot_cache_items: int = 128
    max_hot_cache_bytes: int = 2 * 1024 * 1024
    hot_ttl_seconds: float | None = None
    max_cold_bytes: int = 64 * 1024 * 1024
    max_batch_items: int = 100
    max_pending_demotions: int = 256
    overflow_policy: OverflowPolicy = "demote_lru"

    def __post_init__(self) -> None:
        _require_positive_int(self.max_hot_items, "max_hot_items")
        _require_positive_int(self.max_hot_bytes, "max_hot_bytes")
        _require_positive_int(self.max_hot_cache_items, "max_hot_cache_items")
        _require_positive_int(self.max_hot_cache_bytes, "max_hot_cache_bytes")
        _require_positive_int(self.max_cold_bytes, "max_cold_bytes")
        _require_positive_int(self.max_batch_items, "max_batch_items")
        _require_positive_int(self.max_pending_demotions, "max_pending_demotions")
        if self.hot_ttl_seconds is not None and (
            isinstance(self.hot_ttl_seconds, bool)
            or not isinstance(self.hot_ttl_seconds, (int, float))
            or not math.isfinite(self.hot_ttl_seconds)
            or self.hot_ttl_seconds <= 0
        ):
            raise ValueError("hot_ttl_seconds must be positive or None")
        if self.overflow_policy not in {"demote_lru", "reject"}:
            raise ValueError("overflow_policy must be 'demote_lru' or 'reject'")


class TieredMemoryStore:
    """Manage bounded hot SQLite/LRU memory and SHA-256-verified cold archives."""

    def __init__(
        self,
        database: Database,
        cold_root: str | Path,
        *,
        audit: AuditLog | None = None,
        policy: StorageTierPolicy | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.database = database
        self.cold_root = Path(cold_root).expanduser().resolve()
        self.audit = audit
        self.policy = policy or StorageTierPolicy()
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.RLock()
        self._hot_cache: OrderedDict[str, tuple[dict[str, Any], int]] = OrderedDict()
        self._hot_cache_bytes = 0
        self._pending_demotions = 0
        self._backpressure_events = 0
        self.cold_root.mkdir(parents=True, exist_ok=True)
        self._initialize_tables()

    def _now_dt(self) -> datetime:
        current = self._clock()
        if current.tzinfo is None:
            return current.replace(tzinfo=UTC)
        return current.astimezone(UTC)

    def _now_iso(self) -> str:
        return self._now_dt().isoformat()

    def _audit_event(self, actor: str, action: str, resource: str, details: dict[str, Any]) -> None:
        if self.audit is not None:
            self.audit.append(actor, action, resource, details)

    def _initialize_tables(self) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS memory_tier_state (
                    item_id TEXT PRIMARY KEY REFERENCES memory_items(id) ON DELETE CASCADE,
                    pinned_hot INTEGER NOT NULL DEFAULT 0 CHECK(pinned_hot IN (0, 1)),
                    access_count INTEGER NOT NULL DEFAULT 1,
                    last_accessed_at TEXT NOT NULL,
                    byte_size INTEGER NOT NULL CHECK(byte_size >= 0)
                )"""
            )
            connection.execute(
                """CREATE INDEX IF NOT EXISTS idx_memory_tier_lru
                ON memory_tier_state(pinned_hot, last_accessed_at ASC)"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS memory_cold_index (
                    item_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    content_preview TEXT NOT NULL,
                    embedding_model TEXT NOT NULL,
                    byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
                    archive_file TEXT NOT NULL,
                    archive_sha256 TEXT NOT NULL,
                    line_index INTEGER NOT NULL CHECK(line_index >= 0),
                    demoted_at TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE INDEX IF NOT EXISTS idx_memory_cold_archive
                ON memory_cold_index(archive_file, line_index)"""
            )

    def _resolve_archive(self, relative_path: str) -> Path:
        if not relative_path or Path(relative_path).is_absolute():
            raise ColdArchiveIntegrityError("Cold archive path must stay inside cold_root")
        candidate = (self.cold_root / relative_path).resolve()
        if not candidate.is_relative_to(self.cold_root):
            raise ColdArchiveIntegrityError("Cold archive path escapes cold_root")
        return candidate

    def _cache_put(self, item: dict[str, Any], byte_size: int) -> None:
        item_id = item["id"]
        if item_id in self._hot_cache:
            _, old_size = self._hot_cache.pop(item_id)
            self._hot_cache_bytes -= old_size
        if (
            byte_size > self.policy.max_hot_cache_bytes
            or self.policy.max_hot_cache_items < 1
        ):
            return
        while self._hot_cache and (
            len(self._hot_cache) >= self.policy.max_hot_cache_items
            or self._hot_cache_bytes + byte_size > self.policy.max_hot_cache_bytes
        ):
            _, (_, evicted_size) = self._hot_cache.popitem(last=False)
            self._hot_cache_bytes -= evicted_size
        self._hot_cache[item_id] = (dict(item), byte_size)
        self._hot_cache_bytes += byte_size

    def _cache_evict(self, item_id: str) -> None:
        removed = self._hot_cache.pop(item_id, None)
        if removed is not None:
            self._hot_cache_bytes -= removed[1]

    def _hot_usage(self) -> tuple[int, int]:
        row = self.database.query_one(
            """SELECT COUNT(*) AS item_count,
                      COALESCE(SUM(COALESCE(
                          t.byte_size,
                          length(CAST(m.content AS BLOB))
                          + length(CAST(m.metadata_json AS BLOB))
                          + length(CAST(m.embedding_json AS BLOB))
                      )), 0) AS total_bytes
               FROM memory_items m
               LEFT JOIN memory_tier_state t ON t.item_id = m.id"""
        )
        assert row is not None
        return int(row["item_count"]), int(row["total_bytes"])

    def _cold_disk_bytes(self) -> int:
        if not self.cold_root.exists():
            return 0
        total = 0
        for entry in self.cold_root.rglob("*.jsonl.gz"):
            if entry.is_file():
                total += entry.stat().st_size
        return total

    def stats(self) -> dict[str, Any]:
        """Return bounded hot, cache, cold, and backpressure metrics."""
        with self._lock:
            hot_items, hot_bytes = self._hot_usage()
            cold_row = self.database.query_one(
                """SELECT COUNT(*) AS item_count,
                          COALESCE(SUM(byte_size), 0) AS logical_bytes
                   FROM memory_cold_index"""
            )
            assert cold_row is not None
            return {
                "hot_items": hot_items,
                "hot_bytes": hot_bytes,
                "hot_cache_items": len(self._hot_cache),
                "hot_cache_bytes": self._hot_cache_bytes,
                "cold_items": int(cold_row["item_count"]),
                "cold_logical_bytes": int(cold_row["logical_bytes"]),
                "cold_disk_bytes": self._cold_disk_bytes(),
                "pending_demotions": self._pending_demotions,
                "backpressure_events": self._backpressure_events,
                "max_hot_items": self.policy.max_hot_items,
                "max_hot_bytes": self.policy.max_hot_bytes,
                "max_cold_bytes": self.policy.max_cold_bytes,
                "overflow_policy": self.policy.overflow_policy,
            }

    def _write_cold_archive(self, records: Sequence[dict[str, Any]]) -> tuple[str, str, int]:
        now = self._now_dt()
        subdir = now.strftime("%Y-%m")
        target_dir = self.cold_root / subdir
        target_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:12]}.jsonl.gz"
        relative = f"{subdir}/{filename}"
        destination = self._resolve_archive(relative)

        payload_lines = [
            json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
            for record in records
        ]
        compressed = gzip.compress("".join(payload_lines).encode("utf-8"), mtime=0)
        current_disk = self._cold_disk_bytes()
        if current_disk + len(compressed) > self.policy.max_cold_bytes:
            self._backpressure_events += 1
            self._audit_event(
                "system",
                "memory.backpressure_triggered",
                "memory:cold",
                {
                    "reason": "cold_quota_exceeded",
                    "current_cold_bytes": current_disk,
                    "incoming_bytes": len(compressed),
                    "max_cold_bytes": self.policy.max_cold_bytes,
                },
            )
            raise StorageBackpressureError("Cold memory storage quota exceeded")

        digest = hashlib.sha256(compressed).hexdigest()
        fd, temp_name = tempfile.mkstemp(prefix=".cold-", suffix=".tmp", dir=target_dir)
        temp_path = Path(temp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(compressed)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, destination)
        except Exception:
            temp_path.unlink(missing_ok=True)
            raise
        return relative, digest, len(compressed)

    def _verify_and_read_archive(
        self, archive_file: str, expected_sha256: str
    ) -> list[dict[str, Any]]:
        path = self._resolve_archive(archive_file)
        if not path.is_file():
            self._audit_event(
                "system",
                "memory.cold_integrity_failed",
                f"memory_cold:{archive_file}",
                {"reason": "archive_missing"},
            )
            raise ColdArchiveIntegrityError(f"Cold archive missing: {archive_file}")
        raw_compressed = path.read_bytes()
        actual_sha256 = hashlib.sha256(raw_compressed).hexdigest()
        if actual_sha256 != expected_sha256:
            self._audit_event(
                "system",
                "memory.cold_integrity_failed",
                f"memory_cold:{archive_file}",
                {"reason": "sha256_mismatch", "expected": expected_sha256, "actual": actual_sha256},
            )
            raise ColdArchiveIntegrityError(f"Cold archive digest mismatch: {archive_file}")
        try:
            text = gzip.decompress(raw_compressed).decode("utf-8")
            records = [json.loads(line) for line in text.splitlines() if line.strip()]
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._audit_event(
                "system",
                "memory.cold_integrity_failed",
                f"memory_cold:{archive_file}",
                {"reason": "corrupt_payload", "error_type": type(exc).__name__},
            )
            raise ColdArchiveIntegrityError(f"Cold archive is corrupt: {archive_file}") from exc
        return records

    def _ensure_hot_capacity(self, incoming_bytes: int, *, actor: str) -> None:
        if incoming_bytes > self.policy.max_hot_bytes:
            self._backpressure_events += 1
            raise StorageBackpressureError("Single memory item exceeds hot tier byte budget")
        hot_items, hot_bytes = self._hot_usage()
        needs_space = (
            hot_items + 1 > self.policy.max_hot_items
            or hot_bytes + incoming_bytes > self.policy.max_hot_bytes
        )
        if not needs_space:
            return
        if self.policy.overflow_policy == "reject":
            self._backpressure_events += 1
            self._audit_event(
                actor,
                "memory.backpressure_triggered",
                "memory:hot",
                {
                    "reason": "hot_capacity_reject",
                    "hot_items": hot_items,
                    "hot_bytes": hot_bytes,
                },
            )
            raise StorageBackpressureError("Hot memory tier is at capacity")

        needed_items = max(0, (hot_items + 1) - self.policy.max_hot_items)
        needed_bytes = max(0, (hot_bytes + incoming_bytes) - self.policy.max_hot_bytes)
        demoted = self._demote_for_space(
            min_items=needed_items,
            min_bytes=needed_bytes,
            actor=actor,
        )
        hot_items_after, hot_bytes_after = self._hot_usage()
        if (
            hot_items_after + 1 > self.policy.max_hot_items
            or hot_bytes_after + incoming_bytes > self.policy.max_hot_bytes
        ):
            self._backpressure_events += 1
            self._audit_event(
                actor,
                "memory.backpressure_triggered",
                "memory:hot",
                {
                    "reason": "no_evictable_hot_items",
                    "demoted": len(demoted),
                    "hot_items": hot_items_after,
                    "hot_bytes": hot_bytes_after,
                },
            )
            raise StorageBackpressureError("Hot memory tier capacity exhausted by pinned items")

    def _demote_for_space(
        self,
        *,
        min_items: int,
        min_bytes: int,
        actor: str,
    ) -> list[str]:
        rows = self.database.query_all(
            """SELECT m.id, m.created_at, m.source, m.content, m.metadata_json,
                      m.embedding_json, m.embedding_model,
                      COALESCE(t.pinned_hot, 0) AS pinned_hot,
                      COALESCE(t.last_accessed_at, m.created_at) AS last_accessed_at,
                      COALESCE(
                          t.byte_size,
                          length(CAST(m.content AS BLOB))
                          + length(CAST(m.metadata_json AS BLOB))
                          + length(CAST(m.embedding_json AS BLOB))
                      ) AS byte_size
               FROM memory_items m
               LEFT JOIN memory_tier_state t ON t.item_id = m.id
               WHERE COALESCE(t.pinned_hot, 0) = 0
               ORDER BY last_accessed_at ASC, m.created_at ASC"""
        )
        selected: list[dict[str, Any]] = []
        freed_bytes = 0
        for row in rows:
            if len(selected) >= min_items and freed_bytes >= min_bytes:
                break
            if len(selected) >= self.policy.max_batch_items:
                break
            selected.append(row)
            freed_bytes += int(row["byte_size"])
        if not selected:
            return []
        return self._demote_rows(selected, reason="capacity_lru", actor=actor)

    def _demote_rows(
        self,
        rows: Sequence[dict[str, Any]],
        *,
        reason: str,
        actor: str,
    ) -> list[str]:
        if not rows:
            return []
        if self._pending_demotions + len(rows) > self.policy.max_pending_demotions:
            self._backpressure_events += 1
            raise StorageBackpressureError("Demotion batch exceeds pending demotion queue limit")

        self._pending_demotions += len(rows)
        try:
            demoted_at = self._now_iso()
            records: list[dict[str, Any]] = []
            for row in rows:
                records.append(
                    {
                        "id": row["id"],
                        "created_at": row["created_at"],
                        "source": row["source"],
                        "content": row["content"],
                        "metadata": json.loads(row["metadata_json"]),
                        "embedding": json.loads(row["embedding_json"]),
                        "embedding_model": row["embedding_model"],
                        "demoted_at": demoted_at,
                    }
                )
            archive_file, archive_sha256, compressed_bytes = self._write_cold_archive(records)
            archive_path = self._resolve_archive(archive_file)
            try:
                with self.database.transaction() as connection:
                    for index, (row, record) in enumerate(zip(rows, records, strict=True)):
                        preview = redact_sensitive_text(str(record["content"]))[:160]
                        connection.execute(
                            """INSERT OR REPLACE INTO memory_cold_index
                            (item_id, created_at, source, content_preview, embedding_model,
                             byte_size, archive_file, archive_sha256, line_index, demoted_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (
                                record["id"],
                                record["created_at"],
                                record["source"],
                                preview,
                                record["embedding_model"],
                                int(row["byte_size"]),
                                archive_file,
                                archive_sha256,
                                index,
                                demoted_at,
                            ),
                        )
                        connection.execute("DELETE FROM memory_items WHERE id=?", (record["id"],))
            except Exception:
                archive_path.unlink(missing_ok=True)
                raise

            for record in records:
                self._cache_evict(record["id"])
            demoted_ids = [record["id"] for record in records]
            self._audit_event(
                actor,
                "memory.demoted_to_cold",
                f"memory_cold:{archive_file}",
                {
                    "count": len(demoted_ids),
                    "reason": reason,
                    "archive_sha256": archive_sha256,
                    "compressed_bytes": compressed_bytes,
                },
            )
            return demoted_ids
        finally:
            self._pending_demotions = max(0, self._pending_demotions - len(rows))

    def ingest(
        self,
        content: str,
        *,
        source: str = "user",
        metadata: Mapping[str, Any] | None = None,
        embedding: Sequence[float] | None = None,
        embedding_model: str = "manual",
        pinned_hot: bool = False,
        item_id: str | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        """Store one sanitized memory in the hot tier, enforcing capacity backpressure."""
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Memory content must be a non-empty string")
        if not isinstance(source, str) or not source.strip():
            raise ValueError("Memory source must be a non-empty string")
        if not isinstance(embedding_model, str) or not embedding_model.strip():
            raise ValueError("embedding_model must be a non-empty string")

        sanitized = redact_sensitive_text(content)
        normalized_metadata = dict(metadata or {})
        vector = _validate_embedding(embedding)
        byte_size = _item_byte_size(sanitized, normalized_metadata, vector)
        chosen_id = item_id or str(uuid.uuid4())
        now_iso = self._now_iso()

        with self._lock:
            self._ensure_hot_capacity(byte_size, actor=actor)
            metadata_json = json.dumps(normalized_metadata, sort_keys=True, separators=(",", ":"))
            embedding_json = json.dumps(vector, separators=(",", ":"))
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO memory_items (
                        id, created_at, source, content,
                        metadata_json, embedding_json, embedding_model
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        chosen_id,
                        now_iso,
                        source.strip(),
                        sanitized,
                        metadata_json,
                        embedding_json,
                        embedding_model.strip(),
                    ),
                )
                connection.execute(
                    """INSERT INTO memory_tier_state
                    (item_id, pinned_hot, access_count, last_accessed_at, byte_size)
                    VALUES (?, ?, 1, ?, ?)""",
                    (chosen_id, 1 if pinned_hot else 0, now_iso, byte_size),
                )
            record = {
                "id": chosen_id,
                "created_at": now_iso,
                "source": source.strip(),
                "content": sanitized,
                "metadata": normalized_metadata,
                "embedding_model": embedding_model.strip(),
                "tier": "hot",
                "pinned_hot": pinned_hot,
                "access_count": 1,
                "last_accessed_at": now_iso,
                "byte_size": byte_size,
            }
            self._cache_put(record, byte_size)
            return record

    def set_pinned_hot(self, item_id: str, pinned: bool) -> bool:
        """Mark or unmark a hot-tier item as exempt from LRU/TTL demotion."""
        with self._lock:
            row = self.database.query_one(
                """SELECT m.id, m.created_at, m.content, m.metadata_json, m.embedding_json
                   FROM memory_items m WHERE m.id=?""",
                (item_id,),
            )
            if row is None:
                return False
            byte_size = (
                len(row["content"].encode("utf-8"))
                + len(row["metadata_json"].encode("utf-8"))
                + len(row["embedding_json"].encode("utf-8"))
            )
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO memory_tier_state
                    (item_id, pinned_hot, access_count, last_accessed_at, byte_size)
                    VALUES (?, ?, 1, ?, ?)
                    ON CONFLICT(item_id) DO UPDATE SET pinned_hot=excluded.pinned_hot""",
                    (item_id, 1 if pinned else 0, self._now_iso(), byte_size),
                )
            cached = self._hot_cache.get(item_id)
            if cached is not None:
                cached[0]["pinned_hot"] = pinned
            return True

    def get(
        self,
        item_id: str,
        *,
        promote_cold: bool = True,
        actor: str = "system",
    ) -> dict[str, Any] | None:
        """Fetch an item from hot cache, hot SQLite, or cold archive."""
        with self._lock:
            cached = self._hot_cache.get(item_id)
            if cached is not None:
                record, byte_size = cached
                self._hot_cache.move_to_end(item_id)
                now_iso = self._now_iso()
                record["access_count"] = int(record.get("access_count", 0)) + 1
                record["last_accessed_at"] = now_iso
                with self.database.transaction() as connection:
                    connection.execute(
                        """INSERT INTO memory_tier_state
                        (item_id, pinned_hot, access_count, last_accessed_at, byte_size)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(item_id) DO UPDATE SET
                        access_count=memory_tier_state.access_count + 1,
                        last_accessed_at=excluded.last_accessed_at""",
                        (item_id, 1 if record.get("pinned_hot") else 0, 1, now_iso, byte_size),
                    )
                return dict(record)

            hot_row = self.database.query_one(
                """SELECT m.*, COALESCE(t.pinned_hot, 0) AS pinned_hot,
                          COALESCE(t.access_count, 0) AS access_count,
                          t.byte_size AS tier_byte_size
                   FROM memory_items m
                   LEFT JOIN memory_tier_state t ON t.item_id = m.id
                   WHERE m.id=?""",
                (item_id,),
            )
            if hot_row is not None:
                now_iso = self._now_iso()
                byte_size = (
                    int(hot_row["tier_byte_size"])
                    if hot_row["tier_byte_size"] is not None
                    else (
                        len(hot_row["content"].encode("utf-8"))
                        + len(hot_row["metadata_json"].encode("utf-8"))
                        + len(hot_row["embedding_json"].encode("utf-8"))
                    )
                )
                new_count = int(hot_row["access_count"]) + 1
                with self.database.transaction() as connection:
                    connection.execute(
                        """INSERT INTO memory_tier_state
                        (item_id, pinned_hot, access_count, last_accessed_at, byte_size)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(item_id) DO UPDATE SET
                        access_count=memory_tier_state.access_count + 1,
                        last_accessed_at=excluded.last_accessed_at""",
                        (item_id, int(hot_row["pinned_hot"]), new_count, now_iso, byte_size),
                    )
                record = {
                    "id": hot_row["id"],
                    "created_at": hot_row["created_at"],
                    "source": hot_row["source"],
                    "content": hot_row["content"],
                    "metadata": json.loads(hot_row["metadata_json"]),
                    "embedding_model": hot_row["embedding_model"],
                    "tier": "hot",
                    "pinned_hot": bool(hot_row["pinned_hot"]),
                    "access_count": new_count,
                    "last_accessed_at": now_iso,
                    "byte_size": byte_size,
                }
                self._cache_put(record, byte_size)
                return record

            cold_row = self.database.query_one(
                "SELECT * FROM memory_cold_index WHERE item_id=?", (item_id,)
            )
            if cold_row is None:
                return None
            if promote_cold:
                return self.promote_to_hot(item_id, actor=actor)
            records = self._verify_and_read_archive(
                cold_row["archive_file"], cold_row["archive_sha256"]
            )
            index = int(cold_row["line_index"])
            if index >= len(records) or records[index].get("id") != item_id:
                raise ColdArchiveIntegrityError("Cold archive index does not match record id")
            record = records[index]
            return {
                "id": record["id"],
                "created_at": record["created_at"],
                "source": record["source"],
                "content": record["content"],
                "metadata": record["metadata"],
                "embedding_model": record["embedding_model"],
                "tier": "cold",
                "pinned_hot": False,
                "byte_size": int(cold_row["byte_size"]),
            }

    def demote_expired(self, *, actor: str = "system") -> list[str]:
        """Move unpinned hot items older than hot_ttl_seconds into cold storage."""
        if self.policy.hot_ttl_seconds is None:
            return []
        cutoff = (self._now_dt() - timedelta(seconds=self.policy.hot_ttl_seconds)).isoformat()
        with self._lock:
            rows = self.database.query_all(
                """SELECT m.id, m.created_at, m.source, m.content, m.metadata_json,
                          m.embedding_json, m.embedding_model,
                          COALESCE(t.last_accessed_at, m.created_at) AS last_accessed_at,
                          COALESCE(
                              t.byte_size,
                              length(CAST(m.content AS BLOB))
                              + length(CAST(m.metadata_json AS BLOB))
                              + length(CAST(m.embedding_json AS BLOB))
                          ) AS byte_size
                   FROM memory_items m
                   LEFT JOIN memory_tier_state t ON t.item_id = m.id
                   WHERE COALESCE(t.pinned_hot, 0) = 0
                   AND COALESCE(t.last_accessed_at, m.created_at) <= ?
                   ORDER BY last_accessed_at ASC
                   LIMIT ?""",
                (cutoff, self.policy.max_batch_items),
            )
            return self._demote_rows(rows, reason="ttl_expired", actor=actor)

    def demote_lru(self, count: int = 1, *, actor: str = "system") -> list[str]:
        """Explicitly demote up to count oldest unpinned hot items to cold storage."""
        _require_positive_int(count, "count")
        with self._lock:
            bounded = min(count, self.policy.max_batch_items)
            return self._demote_for_space(min_items=bounded, min_bytes=0, actor=actor)

    def promote_to_hot(self, item_id: str, *, actor: str = "system") -> dict[str, Any]:
        """Verify and rehydrate a cold item back into the hot tier."""
        with self._lock:
            cold_row = self.database.query_one(
                "SELECT * FROM memory_cold_index WHERE item_id=?", (item_id,)
            )
            if cold_row is None:
                raise KeyError(f"Cold memory item not found: {item_id}")
            records = self._verify_and_read_archive(
                cold_row["archive_file"], cold_row["archive_sha256"]
            )
            index = int(cold_row["line_index"])
            if index >= len(records) or records[index].get("id") != item_id:
                raise ColdArchiveIntegrityError("Cold archive entry mismatch during promotion")
            record = records[index]
            sanitized = redact_sensitive_text(str(record["content"]))
            metadata = dict(record.get("metadata") or {})
            vector = _validate_embedding(record.get("embedding"))
            byte_size = _item_byte_size(sanitized, metadata, vector)
            self._ensure_hot_capacity(byte_size, actor=actor)
            now_iso = self._now_iso()
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT OR REPLACE INTO memory_items (
                        id, created_at, source, content,
                        metadata_json, embedding_json, embedding_model
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        item_id,
                        record["created_at"],
                        record["source"],
                        sanitized,
                        json.dumps(metadata, sort_keys=True, separators=(",", ":")),
                        json.dumps(vector, separators=(",", ":")),
                        record["embedding_model"],
                    ),
                )
                connection.execute(
                    """INSERT INTO memory_tier_state
                    (item_id, pinned_hot, access_count, last_accessed_at, byte_size)
                    VALUES (?, 0, 1, ?, ?)""",
                    (item_id, now_iso, byte_size),
                )
                connection.execute("DELETE FROM memory_cold_index WHERE item_id=?", (item_id,))
            hot_record = {
                "id": item_id,
                "created_at": record["created_at"],
                "source": record["source"],
                "content": sanitized,
                "metadata": metadata,
                "embedding_model": record["embedding_model"],
                "tier": "hot",
                "pinned_hot": False,
                "access_count": 1,
                "last_accessed_at": now_iso,
                "byte_size": byte_size,
            }
            self._cache_put(hot_record, byte_size)
            self._audit_event(
                actor,
                "memory.promoted_to_hot",
                f"memory:{item_id}",
                {"archive_file": cold_row["archive_file"]},
            )
            return hot_record

    def search(
        self,
        query_embedding: Sequence[float],
        *,
        limit: int = 8,
        min_score: float = -1.0,
        include_cold: bool = False,
    ) -> list[dict[str, Any]]:
        """Rank hot items (and optionally verified cold items) by cosine similarity."""
        _require_positive_int(limit, "limit")
        vector = _validate_embedding(query_embedding)
        with self._lock:
            ranked: list[dict[str, Any]] = []
            hot_rows = self.database.query_all("SELECT * FROM memory_items")
            for row in hot_rows:
                score = _cosine_similarity(vector, json.loads(row["embedding_json"]))
                if score < min_score:
                    continue
                ranked.append(
                    {
                        "id": row["id"],
                        "created_at": row["created_at"],
                        "source": row["source"],
                        "content": row["content"],
                        "metadata": json.loads(row["metadata_json"]),
                        "embedding_model": row["embedding_model"],
                        "tier": "hot",
                        "score": score,
                    }
                )
            if include_cold:
                cold_rows = self.database.query_all(
                    "SELECT * FROM memory_cold_index ORDER BY archive_file, line_index"
                )
                archive_cache: dict[str, list[dict[str, Any]]] = {}
                for cold_row in cold_rows:
                    archive_file = cold_row["archive_file"]
                    if archive_file not in archive_cache:
                        archive_cache[archive_file] = self._verify_and_read_archive(
                            archive_file, cold_row["archive_sha256"]
                        )
                    records = archive_cache[archive_file]
                    idx = int(cold_row["line_index"])
                    if idx >= len(records) or records[idx].get("id") != cold_row["item_id"]:
                        raise ColdArchiveIntegrityError("Cold archive index mismatch during search")
                    record = records[idx]
                    score = _cosine_similarity(vector, record.get("embedding") or [])
                    if score < min_score:
                        continue
                    ranked.append(
                        {
                            "id": record["id"],
                            "created_at": record["created_at"],
                            "source": record["source"],
                            "content": record["content"],
                            "metadata": record.get("metadata") or {},
                            "embedding_model": record["embedding_model"],
                            "tier": "cold",
                            "score": score,
                        }
                    )
            ranked.sort(key=lambda item: item["score"], reverse=True)
            return ranked[:limit]

    def delete(self, item_id: str) -> bool:
        """Delete an item from hot cache, hot SQLite, and cold index."""
        with self._lock:
            self._cache_evict(item_id)
            with self.database.transaction() as connection:
                hot_deleted = connection.execute(
                    "DELETE FROM memory_items WHERE id=?", (item_id,)
                ).rowcount
                cold_deleted = connection.execute(
                    "DELETE FROM memory_cold_index WHERE item_id=?", (item_id,)
                ).rowcount
            return (hot_deleted + cold_deleted) > 0

    def compact_cold(self, *, actor: str = "system") -> dict[str, int]:
        """Garbage-collect cold archives whose entries were promoted or deleted."""
        with self._lock:
            referenced = {
                row["archive_file"]
                for row in self.database.query_all(
                    "SELECT DISTINCT archive_file FROM memory_cold_index"
                )
            }
            removed_files = 0
            reclaimed_bytes = 0
            for path in list(self.cold_root.rglob("*.jsonl.gz")):
                relative = path.relative_to(self.cold_root).as_posix()
                if relative not in referenced:
                    size = path.stat().st_size
                    path.unlink(missing_ok=True)
                    removed_files += 1
                    reclaimed_bytes += size
            if removed_files:
                self._audit_event(
                    actor,
                    "memory.cold_compacted",
                    "memory:cold",
                    {"removed_files": removed_files, "reclaimed_bytes": reclaimed_bytes},
                )
            return {"removed_files": removed_files, "reclaimed_bytes": reclaimed_bytes}
