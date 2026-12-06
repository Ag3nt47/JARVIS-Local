"""Durable public bindings for authenticated peer-inference enrollment.

The store persists only canonical peer capabilities and opaque references to
owner-managed signing and TLS custody.  Private keys, certificates, signer
objects, TLS contexts, discovery telemetry and route preferences are never
serialized here.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from ..audit import utc_now
from ..database import Database
from .peer_control import (
    PeerEnrollmentSnapshot,
    PeerInferenceEnrollment,
    PeerSignerHandle,
    PeerTlsHandle,
)

_REFERENCE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._:/+-]{0,254}[A-Za-z0-9])?$")


class PeerEnrollmentStoreError(RuntimeError):
    """Saved enrollment state is unavailable, corrupt or internally inconsistent."""


class PeerEnrollmentConflict(PeerEnrollmentStoreError):
    """A complete enrollment replacement contains conflicting durable bindings."""


class PeerEnrollmentCustodyError(PeerEnrollmentStoreError):
    """An opaque key or trust reference cannot be resolved to its bound identity."""


class PeerEnrollmentCustody(Protocol):
    """Resolve non-secret references without exposing custody material to the store."""

    def load_signer(self, reference: str) -> PeerSignerHandle: ...

    def load_tls(self, reference: str) -> PeerTlsHandle: ...


class _ValidationSigner:
    def __init__(self, key_id: str) -> None:
        self.key_id = key_id

    def sign(self, payload: bytes) -> bytes:
        del payload
        return bytes(64)


class _ValidationTls:
    def __init__(self, trust_id: str) -> None:
        self.trust_id = trust_id

    def create_context(self):
        raise RuntimeError("validation-only TLS handle cannot create contexts")


def _reference(value: str, field: str) -> str:
    if not isinstance(value, str) or not _REFERENCE_RE.fullmatch(value):
        raise ValueError(f"{field} must be a bounded opaque reference")
    return value


@dataclass(frozen=True, slots=True)
class SavedPeerEnrollment:
    """Serializable public bindings plus opaque custody references for one peer."""

    peer_id: str
    origin: str
    peer_key_id: str
    peer_key_sha256: str
    models: frozenset[str]
    scopes: frozenset[str]
    signer_ref: str
    signer_key_id: str
    tls_ref: str
    tls_trust_id: str
    revoked: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.revoked, bool):
            raise TypeError("revoked must be boolean")
        _reference(self.signer_ref, "signer_ref")
        _reference(self.tls_ref, "tls_ref")
        validated = PeerInferenceEnrollment(
            peer_id=self.peer_id,
            origin=self.origin,
            peer_key_id=self.peer_key_id,
            peer_key_sha256=self.peer_key_sha256,
            models=self.models,
            scopes=self.scopes,
            signer=_ValidationSigner(self.signer_key_id),
            tls=_ValidationTls(self.tls_trust_id),
        )
        object.__setattr__(self, "origin", validated.origin)
        object.__setattr__(self, "models", validated.models)
        object.__setattr__(self, "scopes", validated.scopes)

    @classmethod
    def from_enrollment(
        cls,
        enrollment: PeerInferenceEnrollment,
        *,
        signer_ref: str,
        tls_ref: str,
    ) -> SavedPeerEnrollment:
        """Capture public bindings from an already authenticated live enrollment."""

        if not isinstance(enrollment, PeerInferenceEnrollment):
            raise TypeError("enrollment must be PeerInferenceEnrollment")
        return cls(
            peer_id=enrollment.peer_id,
            origin=enrollment.origin,
            peer_key_id=enrollment.peer_key_id,
            peer_key_sha256=enrollment.peer_key_sha256,
            models=enrollment.models,
            scopes=enrollment.scopes,
            signer_ref=signer_ref,
            signer_key_id=enrollment.signer_key_id,
            tls_ref=tls_ref,
            tls_trust_id=enrollment.tls_trust_id,
        )

    def materialize(self, custody: PeerEnrollmentCustody) -> PeerInferenceEnrollment:
        """Resolve references and verify that custody still matches every saved binding."""

        if self.revoked:
            raise PeerEnrollmentCustodyError("revoked peer enrollment cannot be materialized")
        try:
            signer = custody.load_signer(self.signer_ref)
            tls = custody.load_tls(self.tls_ref)
        except Exception as exc:
            raise PeerEnrollmentCustodyError(
                f"custody is unavailable for enrolled peer {self.peer_id}"
            ) from exc
        try:
            if getattr(signer, "key_id", None) != self.signer_key_id:
                raise PeerEnrollmentCustodyError(
                    f"signer identity changed for enrolled peer {self.peer_id}"
                )
            if getattr(tls, "trust_id", None) != self.tls_trust_id:
                raise PeerEnrollmentCustodyError(
                    f"TLS trust identity changed for enrolled peer {self.peer_id}"
                )
            return PeerInferenceEnrollment(
                peer_id=self.peer_id,
                origin=self.origin,
                peer_key_id=self.peer_key_id,
                peer_key_sha256=self.peer_key_sha256,
                models=self.models,
                scopes=self.scopes,
                signer=signer,
                tls=tls,
            )
        except PeerEnrollmentCustodyError:
            raise
        except (TypeError, ValueError) as exc:
            raise PeerEnrollmentCustodyError(
                f"custody handle is invalid for enrolled peer {self.peer_id}"
            ) from exc


class PeerEnrollmentStore:
    """Atomically persist complete authenticated enrollment generations."""

    def __init__(self, database: Database) -> None:
        if not isinstance(database, Database):
            raise TypeError("database must be Database")
        self.database = database
        with self.database.transaction() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS peer_inference_enrollment_meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    generation INTEGER NOT NULL CHECK(generation >= 0),
                    updated_at TEXT NOT NULL
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS peer_inference_enrollments (
                    peer_id TEXT PRIMARY KEY,
                    origin TEXT NOT NULL,
                    peer_key_id TEXT NOT NULL,
                    peer_key_sha256 TEXT NOT NULL,
                    models_json TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    signer_ref TEXT NOT NULL,
                    signer_key_id TEXT NOT NULL,
                    tls_ref TEXT NOT NULL,
                    tls_trust_id TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('active','revoked')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    revoked_at TEXT
                )"""
            )
            connection.execute(
                """CREATE UNIQUE INDEX IF NOT EXISTS idx_peer_inference_active_origin
                ON peer_inference_enrollments(origin) WHERE state = 'active'"""
            )
            connection.execute(
                """INSERT OR IGNORE INTO peer_inference_enrollment_meta
                (singleton, generation, updated_at) VALUES (1, 0, ?)""",
                (utc_now(),),
            )

    @staticmethod
    def _encode(values: frozenset[str]) -> str:
        return json.dumps(sorted(values), ensure_ascii=True, separators=(",", ":"))

    @staticmethod
    def _decode_names(raw: object, field: str) -> frozenset[str]:
        if not isinstance(raw, str):
            raise PeerEnrollmentStoreError(f"saved {field} is not text")
        try:
            values = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise PeerEnrollmentStoreError(f"saved {field} is not valid JSON") from exc
        if (
            not isinstance(values, list)
            or not values
            or any(not isinstance(value, str) for value in values)
            or values != sorted(set(values))
        ):
            raise PeerEnrollmentStoreError(f"saved {field} is not a canonical name set")
        return frozenset(values)

    @classmethod
    def _from_row(cls, row: dict[str, object]) -> SavedPeerEnrollment:
        try:
            state = row["state"]
            if state not in {"active", "revoked"}:
                raise ValueError("invalid state")
            return SavedPeerEnrollment(
                peer_id=row["peer_id"],
                origin=row["origin"],
                peer_key_id=row["peer_key_id"],
                peer_key_sha256=row["peer_key_sha256"],
                models=cls._decode_names(row["models_json"], "models"),
                scopes=cls._decode_names(row["scopes_json"], "scopes"),
                signer_ref=row["signer_ref"],
                signer_key_id=row["signer_key_id"],
                tls_ref=row["tls_ref"],
                tls_trust_id=row["tls_trust_id"],
                revoked=state == "revoked",
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise PeerEnrollmentStoreError("saved peer enrollment is invalid") from exc

    @staticmethod
    def _replacement(
        records: Sequence[SavedPeerEnrollment],
    ) -> tuple[SavedPeerEnrollment, ...]:
        if isinstance(records, (str, bytes)) or not isinstance(records, Sequence):
            raise TypeError("records must be a sequence of saved enrollments")
        replacement = tuple(records)
        if len(replacement) > 64:
            raise ValueError("at most 64 peer enrollments may be saved")
        if any(not isinstance(record, SavedPeerEnrollment) for record in replacement):
            raise TypeError("records must contain only SavedPeerEnrollment values")
        if any(record.revoked for record in replacement):
            raise ValueError("authenticated replacement cannot publish revoked records")
        identities = [record.peer_id for record in replacement]
        origins = [record.origin for record in replacement]
        if len(set(identities)) != len(identities):
            raise ValueError("saved peer identifiers must be unique")
        if len(set(origins)) != len(origins):
            raise ValueError("saved peer origins must be unique")
        return tuple(sorted(replacement, key=lambda record: record.peer_id))

    def _generation(self, connection) -> int:
        row = connection.execute(
            """SELECT generation FROM peer_inference_enrollment_meta
            WHERE singleton = 1"""
        ).fetchone()
        if row is None or type(row["generation"]) is not int or row["generation"] < 0:
            raise PeerEnrollmentStoreError("saved enrollment generation is invalid")
        return int(row["generation"])

    def replace_authenticated(self, records: Sequence[SavedPeerEnrollment]) -> int:
        """Persist one complete active set and revoke every omitted peer atomically."""

        replacement = self._replacement(records)
        now = utc_now()
        try:
            with self.database.transaction() as connection:
                generation = self._generation(connection) + 1
                connection.execute(
                    """UPDATE peer_inference_enrollments
                    SET state='revoked', updated_at=?, revoked_at=?
                    WHERE state='active'""",
                    (now, now),
                )
                for record in replacement:
                    connection.execute(
                        """INSERT INTO peer_inference_enrollments (
                            peer_id, origin, peer_key_id, peer_key_sha256,
                            models_json, scopes_json, signer_ref, signer_key_id,
                            tls_ref, tls_trust_id, state, created_at, updated_at, revoked_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL)
                        ON CONFLICT(peer_id) DO UPDATE SET
                            origin=excluded.origin,
                            peer_key_id=excluded.peer_key_id,
                            peer_key_sha256=excluded.peer_key_sha256,
                            models_json=excluded.models_json,
                            scopes_json=excluded.scopes_json,
                            signer_ref=excluded.signer_ref,
                            signer_key_id=excluded.signer_key_id,
                            tls_ref=excluded.tls_ref,
                            tls_trust_id=excluded.tls_trust_id,
                            state='active',
                            updated_at=excluded.updated_at,
                            revoked_at=NULL""",
                        (
                            record.peer_id,
                            record.origin,
                            record.peer_key_id,
                            record.peer_key_sha256,
                            self._encode(record.models),
                            self._encode(record.scopes),
                            record.signer_ref,
                            record.signer_key_id,
                            record.tls_ref,
                            record.tls_trust_id,
                            now,
                            now,
                        ),
                    )
                connection.execute(
                    """UPDATE peer_inference_enrollment_meta
                    SET generation=?, updated_at=? WHERE singleton=1""",
                    (generation, now),
                )
        except sqlite3.IntegrityError as exc:
            raise PeerEnrollmentConflict("saved peer enrollment bindings conflict") from exc
        return generation

    def revoke_authenticated(self, peer_id: str) -> int:
        """Persistently revoke one active peer, returning the resulting generation."""

        _reference(peer_id, "peer_id")
        now = utc_now()
        with self.database.transaction() as connection:
            generation = self._generation(connection)
            row = connection.execute(
                """SELECT state FROM peer_inference_enrollments
                WHERE peer_id=?""",
                (peer_id,),
            ).fetchone()
            if row is None or row["state"] == "revoked":
                return generation
            if row["state"] != "active":
                raise PeerEnrollmentStoreError("saved peer enrollment state is invalid")
            generation += 1
            connection.execute(
                """UPDATE peer_inference_enrollments
                SET state='revoked', updated_at=?, revoked_at=? WHERE peer_id=?""",
                (now, now, peer_id),
            )
            connection.execute(
                """UPDATE peer_inference_enrollment_meta
                SET generation=?, updated_at=? WHERE singleton=1""",
                (generation, now),
            )
            return generation

    def saved(self, *, include_revoked: bool = False) -> tuple[SavedPeerEnrollment, ...]:
        """Return public descriptors only; custody material is never loaded."""

        if not isinstance(include_revoked, bool):
            raise TypeError("include_revoked must be boolean")
        where = "" if include_revoked else "WHERE state='active'"
        rows = self.database.query_all(
            f"""SELECT peer_id, origin, peer_key_id, peer_key_sha256,
            models_json, scopes_json, signer_ref, signer_key_id,
            tls_ref, tls_trust_id, state
            FROM peer_inference_enrollments {where} ORDER BY peer_id"""
        )
        return tuple(self._from_row(row) for row in rows)

    def load_snapshot(self, custody: PeerEnrollmentCustody) -> PeerEnrollmentSnapshot:
        """Recover one coherent generation and fail closed on missing custody."""

        if not callable(getattr(custody, "load_signer", None)) or not callable(
            getattr(custody, "load_tls", None)
        ):
            raise TypeError("custody must resolve signer and TLS references")
        with self.database.transaction() as connection:
            generation = self._generation(connection)
            rows = [
                dict(row)
                for row in connection.execute(
                    """SELECT peer_id, origin, peer_key_id, peer_key_sha256,
                    models_json, scopes_json, signer_ref, signer_key_id,
                    tls_ref, tls_trust_id, state
                    FROM peer_inference_enrollments
                    WHERE state='active' ORDER BY peer_id"""
                ).fetchall()
            ]
        records = tuple(self._from_row(row) for row in rows)
        peers = tuple(record.materialize(custody) for record in records)
        try:
            return PeerEnrollmentSnapshot(generation, peers)
        except (TypeError, ValueError) as exc:
            raise PeerEnrollmentStoreError("saved enrollment snapshot is invalid") from exc


__all__ = [
    "PeerEnrollmentConflict",
    "PeerEnrollmentCustody",
    "PeerEnrollmentCustodyError",
    "PeerEnrollmentStore",
    "PeerEnrollmentStoreError",
    "SavedPeerEnrollment",
]
