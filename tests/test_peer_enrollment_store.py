from __future__ import annotations

import json
import ssl
from pathlib import Path

import pytest

from jarvis.database import Database
from jarvis.os_shell.peer_control import PeerInferenceEnrollment
from jarvis.os_shell.peer_enrollment_store import (
    PeerEnrollmentCustodyError,
    PeerEnrollmentStore,
    PeerEnrollmentStoreError,
    SavedPeerEnrollment,
)

PEER_KEY_DIGEST = "b" * 64


class FakeSigner:
    def __init__(
        self,
        key_id: str = "local.primary",
        *,
        private_material: str = "test-private-material",
    ) -> None:
        self.key_id = key_id
        self.private_material = private_material

    def sign(self, payload: bytes) -> bytes:
        del payload
        return b"s" * 64


class FakeTls:
    def __init__(
        self,
        trust_id: str = "peer.ca.primary",
        *,
        certificate_material: str = "test-certificate-material",
    ) -> None:
        self.trust_id = trust_id
        self.certificate_material = certificate_material

    def create_context(self) -> ssl.SSLContext:
        return ssl.create_default_context()


class FakeCustody:
    def __init__(
        self,
        *,
        signers: dict[str, FakeSigner] | None = None,
        trusts: dict[str, FakeTls] | None = None,
    ) -> None:
        self.signers = signers or {"keychain:jarvis/local.primary": FakeSigner()}
        self.trusts = trusts or {"trust:jarvis/windows.primary": FakeTls()}
        self.signer_requests: list[str] = []
        self.tls_requests: list[str] = []

    def load_signer(self, reference: str) -> FakeSigner:
        self.signer_requests.append(reference)
        return self.signers[reference]

    def load_tls(self, reference: str) -> FakeTls:
        self.tls_requests.append(reference)
        return self.trusts[reference]


class UnusedCustody:
    def load_signer(self, reference: str):
        raise AssertionError(f"revoked signer was loaded: {reference}")

    def load_tls(self, reference: str):
        raise AssertionError(f"revoked TLS trust was loaded: {reference}")


class BrokenCustody(FakeCustody):
    def load_signer(self, reference: str) -> FakeSigner:
        del reference
        raise ArithmeticError("custody backend failed")


def enrollment(
    *,
    peer_id: str = "windows.node",
    origin: str = "https://windows.node.test:8471",
    signer: FakeSigner | None = None,
    tls: FakeTls | None = None,
) -> PeerInferenceEnrollment:
    return PeerInferenceEnrollment(
        peer_id=peer_id,
        origin=origin,
        peer_key_id=f"{peer_id}.primary",
        peer_key_sha256=PEER_KEY_DIGEST,
        models=frozenset({"llama3.2:3b", "qwen2.5-coder:3b"}),
        scopes=frozenset({"compute.chat"}),
        signer=signer or FakeSigner(),
        tls=tls or FakeTls(),
    )


def saved(
    value: PeerInferenceEnrollment | None = None,
    *,
    signer_ref: str = "keychain:jarvis/local.primary",
    tls_ref: str = "trust:jarvis/windows.primary",
) -> SavedPeerEnrollment:
    return SavedPeerEnrollment.from_enrollment(
        value or enrollment(),
        signer_ref=signer_ref,
        tls_ref=tls_ref,
    )


def open_database(path: Path) -> Database:
    database = Database(path)
    database.initialize()
    return database


def test_snapshot_recovers_same_generation_and_opaque_custody_after_restart(
    tmp_path: Path,
) -> None:
    path = tmp_path / "jarvis.sqlite3"
    first = open_database(path)
    try:
        store = PeerEnrollmentStore(first)
        assert store.replace_authenticated((saved(),)) == 1
    finally:
        first.close()

    second = open_database(path)
    try:
        custody = FakeCustody()
        snapshot = PeerEnrollmentStore(second).load_snapshot(custody)

        assert snapshot.generation == 1
        assert len(snapshot.peers) == 1
        recovered = snapshot.peers[0]
        assert recovered.peer_id == "windows.node"
        assert recovered.origin == "https://windows.node.test:8471"
        assert recovered.peer_key_id == "windows.node.primary"
        assert recovered.peer_key_sha256 == PEER_KEY_DIGEST
        assert recovered.models == frozenset({"llama3.2:3b", "qwen2.5-coder:3b"})
        assert recovered.signer_key_id == "local.primary"
        assert recovered.tls_trust_id == "peer.ca.primary"
        assert recovered.sign(b"request") == b"s" * 64
        assert recovered.create_tls_context().check_hostname
        assert custody.signer_requests == ["keychain:jarvis/local.primary"]
        assert custody.tls_requests == ["trust:jarvis/windows.primary"]
    finally:
        second.close()


def test_revocation_survives_restart_and_never_resolves_old_custody(tmp_path: Path) -> None:
    path = tmp_path / "jarvis.sqlite3"
    first = open_database(path)
    try:
        store = PeerEnrollmentStore(first)
        assert store.replace_authenticated((saved(),)) == 1
        assert store.revoke_authenticated("windows.node") == 2
        assert store.revoke_authenticated("windows.node") == 2
    finally:
        first.close()

    second = open_database(path)
    try:
        store = PeerEnrollmentStore(second)
        snapshot = store.load_snapshot(UnusedCustody())

        assert snapshot.generation == 2
        assert snapshot.peers == ()
        assert store.saved() == ()
        records = store.saved(include_revoked=True)
        assert len(records) == 1
        assert records[0].peer_id == "windows.node"
        assert records[0].revoked is True
    finally:
        second.close()


def test_complete_replacement_is_atomic_and_revokes_omitted_peers(database: Database) -> None:
    store = PeerEnrollmentStore(database)
    windows = saved()
    linux = saved(
        enrollment(
            peer_id="linux.node",
            origin="https://linux.node.test:8471",
        ),
        tls_ref="trust:jarvis/linux.primary",
    )
    assert store.replace_authenticated((windows, linux)) == 1

    duplicate_origin = saved(
        enrollment(
            peer_id="backup.node",
            origin="https://windows.node.test:8471",
        ),
        tls_ref="trust:jarvis/backup.primary",
    )
    with pytest.raises(ValueError, match="origins must be unique"):
        store.replace_authenticated((windows, duplicate_origin))

    assert (
        store.load_snapshot(
            FakeCustody(
                trusts={
                    "trust:jarvis/windows.primary": FakeTls(),
                    "trust:jarvis/linux.primary": FakeTls(),
                }
            )
        ).generation
        == 1
    )
    assert store.replace_authenticated((linux,)) == 2
    assert [record.peer_id for record in store.saved()] == ["linux.node"]
    all_records = {record.peer_id: record for record in store.saved(include_revoked=True)}
    assert all_records["windows.node"].revoked is True
    assert all_records["linux.node"].revoked is False


@pytest.mark.parametrize("mismatch", ["missing", "signer", "tls", "backend"])
def test_custody_resolution_fails_closed(database: Database, mismatch: str) -> None:
    store = PeerEnrollmentStore(database)
    store.replace_authenticated((saved(),))
    if mismatch == "missing":
        custody = FakeCustody(signers={"unrelated": FakeSigner()})
    elif mismatch == "signer":
        custody = FakeCustody(
            signers={"keychain:jarvis/local.primary": FakeSigner("local.rotated")}
        )
    elif mismatch == "tls":
        custody = FakeCustody(trusts={"trust:jarvis/windows.primary": FakeTls("peer.ca.rotated")})
    else:
        custody = BrokenCustody()

    with pytest.raises(PeerEnrollmentCustodyError):
        store.load_snapshot(custody)


def test_store_serializes_only_public_bindings_and_opaque_references(tmp_path: Path) -> None:
    private_marker = "PRIVATE-ED25519-MATERIAL-MUST-NEVER-PERSIST"
    certificate_marker = "PRIVATE-CA-BUNDLE-MUST-NEVER-PERSIST"
    path = tmp_path / "jarvis.sqlite3"
    database = open_database(path)
    try:
        live = enrollment(
            signer=FakeSigner(private_material=private_marker),
            tls=FakeTls(certificate_material=certificate_marker),
        )
        store = PeerEnrollmentStore(database)
        store.replace_authenticated((saved(live),))

        columns = [
            row["name"]
            for row in database.query_all("PRAGMA table_info(peer_inference_enrollments)")
        ]
        assert columns == [
            "peer_id",
            "origin",
            "peer_key_id",
            "peer_key_sha256",
            "models_json",
            "scopes_json",
            "signer_ref",
            "signer_key_id",
            "tls_ref",
            "tls_trust_id",
            "state",
            "created_at",
            "updated_at",
            "revoked_at",
        ]
        row = database.query_one("SELECT * FROM peer_inference_enrollments")
        assert row is not None
        serialized = json.dumps(row, sort_keys=True, default=str)
        assert private_marker not in serialized
        assert certificate_marker not in serialized
        assert row["signer_ref"] == "keychain:jarvis/local.primary"
        assert row["tls_ref"] == "trust:jarvis/windows.primary"
        database.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        database.close()

    raw_database = path.read_bytes()
    assert private_marker.encode() not in raw_database
    assert certificate_marker.encode() not in raw_database


def test_noncanonical_saved_sets_are_rejected_as_tampering(database: Database) -> None:
    store = PeerEnrollmentStore(database)
    store.replace_authenticated((saved(),))
    database.execute(
        """UPDATE peer_inference_enrollments
        SET models_json='["qwen2.5-coder:3b","llama3.2:3b"]'"""
    )

    with pytest.raises(PeerEnrollmentStoreError, match="canonical name set"):
        store.load_snapshot(FakeCustody())
