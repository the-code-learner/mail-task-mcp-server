"""Crash-safe Core signed WASM package inventory with audited stage/active records.

The package BLOB and trust-root revision are persisted in the existing Core
broker SQLite file (not an extracted ZIP path). Every recovery re-verifies
the *entire* Ed25519 signed archive against current durable public roots,
requires exactly the original publisher trust revision and the active Core
installation generation/digest, and NEVER automatically issues any grants.

A STAGED record does NOT authorize plugin execution. It can be left by a
crash; explicit Core reconciliation must fail closed rather than activate it.
This OSS development ledger exposes no guest or public API.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import sqlite3
import time
from typing import Final

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_permissions_v10 import PermissionBroker
from .plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier, SignedWasmPackageDenied, VerifiedSignedWasm,
)
from .plugin_durable_publisher_trust_v10 import DurablePublisherTrustStore
from .plugin_tool_catalog_v10 import VerifiedArtifact, TENANT_RE

_MAX_BUNDLE: Final = 8 * 1024 * 1024


@dataclass(frozen=True)
class SignedPackageInventoryEntry:
    tenant_id: str
    installation_id: str
    plugin_id: str
    artifact_sha256: str
    package_sha256: str
    publisher_id: str
    publisher_key_id: str
    publisher_trust_revision: int
    generation: int
    plugin_version: str
    status: str
    revision: int


class CoreSignedPackageJournal:
    """Trusted Core durable package store, coupled to authority broker SQLite."""

    def __init__(
        self, *, authority: CoreAuthorityLedger,
        verifier: CoreSignedWasmPackageVerifier,
    ) -> None:
        if (
            not isinstance(authority, CoreAuthorityLedger)
            or not isinstance(verifier, CoreSignedWasmPackageVerifier)
            or not isinstance(verifier.trust, DurablePublisherTrustStore)
        ):
            raise TypeError("paired Core authority and durable Ed25519 trust roots required")
        self._authority = authority
        self._broker: PermissionBroker = authority._broker
        self._verifier = verifier
        with self._broker._lock, self._broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_signed_packages (
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    package_sha256 TEXT NOT NULL,
                    package_bytes BLOB NOT NULL,
                    publisher_id TEXT NOT NULL,
                    publisher_key_id TEXT NOT NULL,
                    publisher_trust_revision INTEGER NOT NULL,
                    generation INTEGER NOT NULL CHECK(generation>0),
                    plugin_version TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN
                        ('staged','active','disabled','failed')),
                    revision INTEGER NOT NULL CHECK(revision>0),
                    PRIMARY KEY(tenant_id,installation_id)
                );
                CREATE INDEX IF NOT EXISTS v10_signed_packages_plugin
                    ON v10_signed_packages(tenant_id,plugin_id,status);
                CREATE TABLE IF NOT EXISTS v10_signed_package_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    package_sha256 TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    event TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    at INTEGER NOT NULL
                );
            """)

    @staticmethod
    def _approve(actor: str, user_confirmed: bool) -> None:
        if (
            user_confirmed is not True
            or type(actor) is not str or not actor
            or actor.startswith("plugin:")
        ):
            raise SignedWasmPackageDenied("authenticated Core host approval required")

    def _audit(self, db: sqlite3.Connection, record: SignedPackageInventoryEntry,
               event: str, actor: str) -> None:
        db.execute(
            """INSERT INTO v10_signed_package_audit
               (tenant_id,installation_id,plugin_id,artifact_sha256,
                package_sha256,generation,event,actor,at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (record.tenant_id,record.installation_id,record.plugin_id,
             record.artifact_sha256,record.package_sha256,record.generation,
             event,actor,int(time.time())),
        )

    @staticmethod
    def _entry(row: sqlite3.Row) -> SignedPackageInventoryEntry:
        return SignedPackageInventoryEntry(
            row["tenant_id"],row["installation_id"],row["plugin_id"],
            row["artifact_sha256"],row["package_sha256"],
            row["publisher_id"],row["publisher_key_id"],
            row["publisher_trust_revision"],row["generation"],
            row["plugin_version"],row["status"],row["revision"],
        )

    def stage_by_host(
        self, *, package: bytes, tenant_id: str,
        installation_id: str, generation: int,
        actor: str, user_confirmed: bool,
    ) -> SignedPackageInventoryEntry:
        self._approve(actor,user_confirmed)
        if (
            type(tenant_id) is not str or not TENANT_RE.fullmatch(tenant_id)
            or type(generation) is not int or generation < 1
            or type(package) is not bytes
            or not 1 <= len(package) <= _MAX_BUNDLE
        ):
            raise SignedWasmPackageDenied("invalid signed package stage request")
        verified = self._verifier.verify(package,installation_id=installation_id)
        root = verified._root
        record = SignedPackageInventoryEntry(
            tenant_id,installation_id,verified.artifact.plugin_id,
            verified.artifact.artifact_sha256,
            hashlib.sha256(package).hexdigest(),
            verified.manifest.publisher_id, verified.manifest.publisher_key_id,
            root.revision,generation,verified.manifest.plugin_version,"staged",1,
        )
        with self._broker._lock, self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                occupied = db.execute(
                    # Authority installation IDs are Core-global, NOT tenant-local.
                    # Prevent a pending signed archive in another project from
                    # reserving the same future original installation identity.
                    "SELECT 1 FROM v10_signed_packages WHERE installation_id=?",
                    (installation_id,),
                ).fetchone()
                authority_existing = db.execute(
                    "SELECT 1 FROM v10_plugin_installations WHERE installation_id=?",
                    (installation_id,),
                ).fetchone()
                if occupied is not None or authority_existing is not None:
                    raise SignedWasmPackageDenied(
                        "existing signed installation requires explicit update protocol"
                    )
                self._verifier.trust.assert_original_revision(
                    publisher_id=record.publisher_id,
                    key_id=record.publisher_key_id,
                    plugin_id=record.plugin_id,
                    trust_revision=record.publisher_trust_revision,
                )
                db.execute(
                    """INSERT INTO v10_signed_packages
                       (tenant_id,installation_id,plugin_id,artifact_sha256,
                        package_sha256,package_bytes,publisher_id,publisher_key_id,
                        publisher_trust_revision,generation,plugin_version,status,revision)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1)""",
                    (tenant_id,installation_id,record.plugin_id,
                     record.artifact_sha256,record.package_sha256,package,
                     record.publisher_id,record.publisher_key_id,
                     record.publisher_trust_revision,generation,
                     record.plugin_version,"staged"),
                )
                self._audit(db,record,"stage",actor)
                db.commit()
            except Exception:
                db.rollback()
                raise
        return record

    def promote_by_host(
        self, *, staged: SignedPackageInventoryEntry,
        actor: str, user_confirmed: bool,
    ) -> SignedPackageInventoryEntry:
        self._approve(actor,user_confirmed)
        if not isinstance(staged,SignedPackageInventoryEntry) or staged.status!="staged":
            raise SignedWasmPackageDenied("Core staging receipt required")
        with self._broker._lock, self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                old = db.execute(
                    """SELECT * FROM v10_signed_packages
                       WHERE tenant_id=? AND installation_id=?""",
                    (staged.tenant_id,staged.installation_id),
                ).fetchone()
                if old is None or self._entry(old)!=staged:
                    raise SignedWasmPackageDenied("staged package replaced or superseded")
                active = db.execute(
                    """SELECT 1 FROM v10_plugin_installations
                       WHERE tenant_id=? AND installation_id=? AND plugin_id=?
                         AND artifact_sha256=? AND generation=? AND enabled=1""",
                    (staged.tenant_id,staged.installation_id,staged.plugin_id,
                     staged.artifact_sha256,staged.generation),
                ).fetchone()
                if active is None:
                    raise SignedWasmPackageDenied("Core authority did not activate exact staged incarnation")
                self._verifier.trust.assert_original_revision(
                    publisher_id=staged.publisher_id,
                    key_id=staged.publisher_key_id,
                    plugin_id=staged.plugin_id,
                    trust_revision=staged.publisher_trust_revision,
                )
                db.execute(
                    """UPDATE v10_signed_packages
                       SET status='active',revision=revision+1
                       WHERE tenant_id=? AND installation_id=?""",
                    (staged.tenant_id,staged.installation_id),
                )
                promoted = SignedPackageInventoryEntry(
                    staged.tenant_id,staged.installation_id,staged.plugin_id,
                    staged.artifact_sha256,staged.package_sha256,
                    staged.publisher_id,staged.publisher_key_id,
                    staged.publisher_trust_revision,staged.generation,
                    staged.plugin_version,"active",staged.revision+1,
                )
                self._audit(db,promoted,"promote",actor)
                db.commit()
                return promoted
            except Exception:
                db.rollback()
                raise

    def fail_stage_by_host(
        self, *, staged: SignedPackageInventoryEntry, actor: str,
        user_confirmed: bool,
    ) -> bool:
        self._approve(actor,user_confirmed)
        if not isinstance(staged,SignedPackageInventoryEntry):
            raise SignedWasmPackageDenied("Core staging receipt required")
        with self._broker._lock, self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                changed = db.execute(
                    """UPDATE v10_signed_packages
                       SET status='failed',revision=revision+1
                       WHERE tenant_id=? AND installation_id=? AND
                         package_sha256=? AND revision=? AND status='staged'""",
                    (staged.tenant_id,staged.installation_id,
                     staged.package_sha256,staged.revision),
                ).rowcount
                if changed:
                    self._audit(db,staged,"failed",actor)
                db.commit()
                return changed==1
            except Exception:
                db.rollback()
                raise

    def _record(self, tenant_id: str, installation_id: str) -> tuple[SignedPackageInventoryEntry,bytes]:
        with self._broker._lock, self._broker._connect() as db:
            row = db.execute(
                """SELECT * FROM v10_signed_packages
                   WHERE tenant_id=? AND installation_id=?""",
                (tenant_id,installation_id),
            ).fetchone()
        if row is None:
            raise SignedWasmPackageDenied("Core signed package not found")
        return self._entry(row),bytes(row["package_bytes"])

    def current_by_host(self, *, tenant_id: str, installation_id: str) -> SignedPackageInventoryEntry:
        record,_=self._record(tenant_id,installation_id)
        return record

    def load_active_verified_by_host(
        self, *, tenant_id: str, installation_id: str,
    ) -> tuple[SignedPackageInventoryEntry,VerifiedSignedWasm]:
        """Safe restart retrieval: revalidate ALL hashes, signature/root and authority.

        Does NOT launch a Runner, pin WIT, issue grants or change state.
        """
        record,package=self._record(tenant_id,installation_id)
        if record.status!="active":
            raise SignedWasmPackageDenied("staged/failed/disabled package must never auto-activate")
        if hashlib.sha256(package).hexdigest()!=record.package_sha256:
            raise SignedWasmPackageDenied("durable signed package content corrupted")
        verified=self._verifier.verify(
            package,installation_id=record.installation_id,
        )
        if (
            verified.artifact.plugin_id!=record.plugin_id
            or verified.artifact.artifact_sha256!=record.artifact_sha256
            or verified.manifest.plugin_version!=record.plugin_version
            or verified.manifest.publisher_id!=record.publisher_id
            or verified.manifest.publisher_key_id!=record.publisher_key_id
        ):
            raise SignedWasmPackageDenied("durable package identity or manifest changed")
        self._verifier.trust.assert_original_revision(
            publisher_id=record.publisher_id,
            key_id=record.publisher_key_id,
            plugin_id=record.plugin_id,
            trust_revision=record.publisher_trust_revision,
        )
        if not self._authority.is_active_installation(
            verified.artifact,tenant_id=record.tenant_id,generation=record.generation,
        ):
            raise SignedWasmPackageDenied("persisted package does not match active Core installation")
        return record,verified

    def disable_exact_by_host(
        self, *, tenant_id: str,installation_id: str,
        artifact_sha256: str,generation: int,actor: str,
    ) -> bool:
        """Fail closed on exact crashed worker; never disable a newer upgrade.

        The trusted Core supervisor is authorized to disable a crashed worker
        without asking a plugin for permission. This method cannot activate.
        """
        if (
            type(actor) is not str or actor!="host-runner-supervisor"
            or type(tenant_id) is not str
            or not TENANT_RE.fullmatch(tenant_id)
            or type(installation_id) is not str
            or type(artifact_sha256) is not str
            or type(generation) is not int or generation<1
        ):
            raise SignedWasmPackageDenied("trusted exact worker failure context required")
        with self._broker._lock,self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute(
                    """SELECT * FROM v10_signed_packages
                       WHERE tenant_id=? AND installation_id=?""",
                    (tenant_id,installation_id),
                ).fetchone()
                if (
                    row is None or row["status"]!="active"
                    or row["artifact_sha256"]!=artifact_sha256
                    or row["generation"]!=generation
                ):
                    db.rollback()
                    return False
                record=self._entry(row)
                db.execute(
                    """UPDATE v10_signed_packages
                       SET status='disabled',revision=revision+1
                       WHERE tenant_id=? AND installation_id=?""",
                    (tenant_id,installation_id),
                )
                self._audit(db,record,"worker_failed",actor)
                db.commit()
                return True
            except Exception:
                db.rollback()
                raise

    def audit_by_host(
        self, *, tenant_id: str,installation_id: str,limit: int=100,
    ) -> tuple[dict,...]:
        if type(limit) is not int or not 1<=limit<=500:
            raise ValueError("bounded Core package audit limit required")
        with self._broker._lock,self._broker._connect() as db:
            rows=db.execute(
                """SELECT id,tenant_id,installation_id,plugin_id,artifact_sha256,
                          package_sha256,generation,event,actor,at
                   FROM v10_signed_package_audit
                   WHERE tenant_id=? AND installation_id=?
                   ORDER BY id DESC LIMIT ?""",
                (tenant_id,installation_id,limit),
            ).fetchall()
        return tuple(dict(row) for row in rows)


__all__ = ["CoreSignedPackageJournal","SignedPackageInventoryEntry"]
