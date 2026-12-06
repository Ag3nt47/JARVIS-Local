from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from jarvis.os_shell.storage_tiers import (
    ColdArchiveIntegrityError,
    StorageBackpressureError,
    StorageTierPolicy,
    TieredMemoryStore,
)


def test_hot_ingest_redacts_secrets_and_evicts_cache_lru(database, audit, tmp_path: Path) -> None:
    policy = StorageTierPolicy(
        max_hot_items=10,
        max_hot_cache_items=2,
        max_hot_cache_bytes=4096,
    )
    store = TieredMemoryStore(database, tmp_path / "cold", audit=audit, policy=policy)

    first = store.ingest("token sk-1234567890abcdef1234567890", embedding=[1.0, 0.0])
    second = store.ingest("second working memory", embedding=[0.0, 1.0])
    third = store.ingest("third working memory", embedding=[0.5, 0.5])

    assert "sk-1234567890abcdef1234567890" not in first["content"]
    stats = store.stats()
    assert stats["hot_items"] == 3
    assert stats["hot_cache_items"] == 2

    # First item fell out of in-memory hot cache but remains in SQLite hot tier.
    reloaded = store.get(first["id"])
    assert reloaded is not None
    assert reloaded["tier"] == "hot"
    assert reloaded["access_count"] == 2
    assert store.get(second["id"]) is not None
    assert store.get(third["id"]) is not None


def test_lru_demotion_preserves_pinned_hot_and_promotes_verified_cold(
    database, audit, tmp_path: Path
) -> None:
    now = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

    def clock() -> datetime:
        nonlocal now
        now = now + timedelta(seconds=10)
        return now

    policy = StorageTierPolicy(
        max_hot_items=2,
        max_hot_cache_items=2,
        overflow_policy="demote_lru",
    )
    store = TieredMemoryStore(database, tmp_path / "cold", audit=audit, policy=policy, clock=clock)

    pinned = store.ingest("pinned system memory", embedding=[1.0, 0.0], pinned_hot=True)
    older = store.ingest("older unpinned memory", embedding=[0.0, 1.0])
    newer = store.ingest("newer unpinned memory", embedding=[0.7, 0.7])

    stats = store.stats()
    assert stats["hot_items"] == 2
    assert stats["cold_items"] == 1

    # Pinned and newer remain hot; older was demoted to cold.
    hot_ids = {row["id"] for row in database.query_all("SELECT id FROM memory_items")}
    assert hot_ids == {pinned["id"], newer["id"]}

    cold_view = store.get(older["id"], promote_cold=False)
    assert cold_view is not None
    assert cold_view["tier"] == "cold"

    # Promoting cold item rehydrates it and rotates the next unpinned hot item to cold.
    promoted = store.promote_to_hot(older["id"])
    assert promoted["tier"] == "hot"
    assert promoted["content"] == "older unpinned memory"

    hot_ids_after = {row["id"] for row in database.query_all("SELECT id FROM memory_items")}
    assert hot_ids_after == {pinned["id"], older["id"]}

    reclaimed = store.compact_cold()
    assert reclaimed["removed_files"] >= 0
    assert audit.verify()["valid"] is True


def test_ttl_expiration_and_search_hot_vs_cold(database, audit, tmp_path: Path) -> None:
    current = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    policy = StorageTierPolicy(max_hot_items=10, hot_ttl_seconds=60.0)
    store = TieredMemoryStore(
        database, tmp_path / "cold", audit=audit, policy=policy, clock=lambda: current
    )

    old_item = store.ingest("old security note", embedding=[1.0, 0.0])
    pinned_old = store.ingest("pinned invariant", embedding=[0.9, 0.1], pinned_hot=True)

    current = current + timedelta(seconds=120)
    fresh_item = store.ingest("fresh note", embedding=[0.0, 1.0])
    demoted = store.demote_expired()

    assert demoted == [old_item["id"]]
    hot_only = store.search([1.0, 0.0], include_cold=False)
    assert [item["id"] for item in hot_only] == [pinned_old["id"], fresh_item["id"]]

    with_cold = store.search([1.0, 0.0], include_cold=True)
    assert with_cold[0]["id"] == old_item["id"]
    assert with_cold[0]["tier"] == "cold"


def test_cold_archive_tamper_and_path_traversal_fail_closed(
    database, audit, tmp_path: Path
) -> None:
    store = TieredMemoryStore(database, tmp_path / "cold", audit=audit)
    item = store.ingest("sensitive audit memory", embedding=[1.0, 0.0])
    assert store.demote_lru(1) == [item["id"]]

    row = database.query_one(
        "SELECT archive_file FROM memory_cold_index WHERE item_id=?", (item["id"],)
    )
    assert row is not None
    archive_path = (tmp_path / "cold" / row["archive_file"]).resolve()
    archive_path.write_bytes(b"corrupted-or-tampered-bytes")

    with pytest.raises(ColdArchiveIntegrityError, match="digest mismatch"):
        store.promote_to_hot(item["id"])

    with database.transaction() as connection:
        connection.execute(
            "UPDATE memory_cold_index SET archive_file=? WHERE item_id=?",
            ("../outside.jsonl.gz", item["id"]),
        )
    with pytest.raises(ColdArchiveIntegrityError, match="escapes cold_root"):
        store.get(item["id"])


def test_backpressure_reject_policy_pinned_exhaustion_and_cold_quota(
    database, audit, tmp_path: Path
) -> None:
    reject_store = TieredMemoryStore(
        database,
        tmp_path / "cold_reject",
        audit=audit,
        policy=StorageTierPolicy(max_hot_items=1, overflow_policy="reject"),
    )
    reject_store.ingest("only item", embedding=[1.0, 0.0])
    with pytest.raises(StorageBackpressureError, match="at capacity"):
        reject_store.ingest("second item", embedding=[0.0, 1.0])

    # Clear hot item and test pinned exhaustion under demote_lru.
    database.execute("DELETE FROM memory_items")
    pinned_store = TieredMemoryStore(
        database,
        tmp_path / "cold_pinned",
        audit=audit,
        policy=StorageTierPolicy(max_hot_items=1, overflow_policy="demote_lru"),
    )
    pinned_store.ingest("pinned item", embedding=[1.0, 0.0], pinned_hot=True)
    with pytest.raises(StorageBackpressureError, match="pinned"):
        pinned_store.ingest("overflow item", embedding=[0.0, 1.0])

    # Cold disk quota saturation fails closed with StorageBackpressureError.
    database.execute("DELETE FROM memory_items")
    tiny_cold_store = TieredMemoryStore(
        database,
        tmp_path / "cold_tiny",
        audit=audit,
        policy=StorageTierPolicy(max_hot_items=1, max_cold_bytes=16, overflow_policy="demote_lru"),
    )
    tiny_cold_store.ingest("first item", embedding=[1.0, 0.0])
    with pytest.raises(StorageBackpressureError, match="quota exceeded"):
        tiny_cold_store.ingest("second item", embedding=[0.0, 1.0])


def test_interoperates_with_external_memory_items_rows(database, audit, tmp_path: Path) -> None:
    with database.transaction() as connection:
        connection.execute(
            """INSERT INTO memory_items
            (id, created_at, source, content, metadata_json, embedding_json, embedding_model)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                "ext-1",
                "2026-12-01T00:00:00+00:00",
                "service",
                "legacy memory row",
                json.dumps({"origin": "MemoryService"}),
                json.dumps([0.2, 0.8]),
                "nomic",
            ),
        )
    store = TieredMemoryStore(database, tmp_path / "cold", audit=audit)
    assert store.demote_lru(1) == ["ext-1"]
    promoted = store.promote_to_hot("ext-1")
    assert promoted["metadata"] == {"origin": "MemoryService"}
