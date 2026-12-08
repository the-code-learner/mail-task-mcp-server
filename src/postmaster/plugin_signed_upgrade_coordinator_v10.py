"""Core-only staged signed WASM upgrade / explicit signed rollback (v10 draft).

The current publisher trust, signed inventory and Core authority ledger must
all agree on the exact active version. A signed replacement is verified and
compiled in a NEW separate Wasmtime subprocess before its host-owned stage
can become eligible for promotion.

The cutover uses ONE broker SQLite BEGIN IMMEDIATE that:
 * verifies the exact old tenant/installation/plugin/digest/generation,
 * revokes all old legacy and scoped grants,
 * atomically switches the Core authority installation to new sha/generation,
 * replaces the durable signed package BLOB and logs prior package history,
 * records auditable upgrade/rollback event and marks stage committed.

Any failed step BEFORE commit leaves the old version active and its Runner
untouched; failed steps AFTER commit disable the newly installed plugin and
terminate both Runner processes (fail-closed, NEVER implicit downgrade).
Rollback is a NEW explicitly approved, cryptographically reverified
generation, never restoration of old grants, publisher trust or generations.

Only the existing two-slot synthetic WIT Component Model is supported; no
production plugin manager or auto-update is exposed.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import secrets
import sqlite3
import threading
import time

from .plugin_authority_ledger_v10 import (
    CoreAuthorityLedger, _revoke_digest_grants,
)
from .plugin_core_wit_import_catalog_v10 import contact_fixture_manifest
from .plugin_durable_signed_installer_v10 import CoreDurableSignedWasmInstaller
from .plugin_scoped_permissions_v10 import revoke_installation_scoped_grants
from .plugin_signed_package_journal_v10 import (
    CoreSignedPackageJournal, SignedPackageInventoryEntry,
)
from .plugin_signed_wasm_installer_v10 import CoreSignedInstallation
from .plugin_signed_wasm_package_v10 import (
    SignedWasmPackageDenied, VerifiedSignedWasm,
)
from .plugin_tool_catalog_v10 import TENANT_RE


@dataclass(frozen=True)
class SignedUpgradeStage:
    ticket_id: str
    tenant_id: str
    installation_id: str
    old_sha256: str
    old_generation: int
    new_sha256: str
    new_generation: int
    new_package_sha256: str
    publisher_key_id: str
    publisher_trust_revision: int
    event: str


class CoreSignedUpgradeCoordinator:
    """Trusted Core upgrade & explicit signed rollback with SQLite cutover."""

    def __init__(self, *, durable: CoreDurableSignedWasmInstaller) -> None:
        if not isinstance(durable,CoreDurableSignedWasmInstaller):
            raise TypeError("paired Core signed package journal and runtime required")
        self.durable=durable
        self.journal=durable.journal
        self.installer=durable.installer
        self.authority: CoreAuthorityLedger=self.installer._authority
        self._broker=self.authority._broker
        self._lock=threading.RLock()
        with self._broker._lock,self._broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_signed_upgrade_stages (
                    ticket_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    old_sha256 TEXT NOT NULL,
                    old_generation INTEGER NOT NULL,
                    new_sha256 TEXT NOT NULL,
                    new_generation INTEGER NOT NULL,
                    new_package_sha256 TEXT NOT NULL,
                    package_bytes BLOB NOT NULL,
                    publisher_id TEXT NOT NULL,
                    publisher_key_id TEXT NOT NULL,
                    publisher_trust_revision INTEGER NOT NULL,
                    new_plugin_version TEXT NOT NULL,
                    event TEXT NOT NULL CHECK(event IN ('upgrade','rollback')),
                    actor TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN ('staged','committed','failed')),
                    created_at INTEGER NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS v10_one_live_signed_upgrade_stage
                   ON v10_signed_upgrade_stages(tenant_id,installation_id)
                   WHERE state='staged';
                CREATE TABLE IF NOT EXISTS v10_signed_package_history (
                    tenant_id TEXT NOT NULL,
                    installation_id TEXT NOT NULL,
                    plugin_id TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    artifact_sha256 TEXT NOT NULL,
                    package_sha256 TEXT NOT NULL,
                    package_bytes BLOB NOT NULL,
                    publisher_id TEXT NOT NULL,
                    publisher_key_id TEXT NOT NULL,
                    publisher_trust_revision INTEGER NOT NULL,
                    plugin_version TEXT NOT NULL,
                    archived_at INTEGER NOT NULL,
                    PRIMARY KEY(tenant_id,installation_id,generation)
                );
            """)

    @staticmethod
    def _approve(actor: str,user_confirmed: bool) -> None:
        if (
            user_confirmed is not True
            or type(actor) is not str or not actor
            or actor.startswith("plugin:")
        ):
            raise SignedWasmPackageDenied("authenticated Core upgrade/rollback consent required")

    @staticmethod
    def _semver(version: str) -> tuple[int,int,int]:
        try:
            values=tuple(int(x) for x in version.split("."))
        except (ValueError,TypeError,AttributeError) as exc:
            raise SignedWasmPackageDenied("invalid signed plugin version") from exc
        if len(values)!=3 or any(v<0 or v>1_000_000 for v in values):
            raise SignedWasmPackageDenied("unsupported signed plugin semantic version")
        return values

    def _check_old(
        self, old: CoreSignedInstallation,
    ) -> SignedPackageInventoryEntry:
        if not isinstance(old,CoreSignedInstallation):
            raise SignedWasmPackageDenied("exact active Core signed installation required")
        record, verified=self.journal.load_active_verified_by_host(
            tenant_id=old.tenant_id,
            installation_id=old.artifact.installation_id,
        )
        if (
            record.artifact_sha256!=old.artifact.artifact_sha256
            or record.plugin_id!=old.artifact.plugin_id
            or record.generation!=old.generation
            or old.contract.artifact!=old.artifact
            or old.contract.generation!=old.generation
        ):
            raise SignedWasmPackageDenied("stale signed installation cannot be upgraded")
        self.installer._catalog.assert_current(old.contract)
        return record

    def stage_by_host(
        self, *, current: CoreSignedInstallation, package: bytes,
        actor: str,user_confirmed: bool,
        allow_signer_rotation: bool=False,
        rollback: bool=False,
    ) -> tuple[SignedUpgradeStage,VerifiedSignedWasm]:
        self._approve(actor,user_confirmed)
        old=self._check_old(current)
        new=self.installer._verifier.verify(
            package,installation_id=current.artifact.installation_id,
        )
        if (
            new.artifact.plugin_id!=old.plugin_id
            or new.wit_contract!=contact_fixture_manifest()
            or new.manifest.publisher_id!=old.publisher_id
        ):
            raise SignedWasmPackageDenied("signed upgrade changes plugin/publisher or fixed WIT ABI")
        if (
            new.manifest.publisher_key_id!=old.publisher_key_id
            and allow_signer_rotation is not True
        ):
            raise SignedWasmPackageDenied("publisher key rotation needs separate explicit host approval")
        old_version=self._semver(old.plugin_version)
        new_version=self._semver(new.manifest.plugin_version)
        if (
            (not rollback and new_version<=old_version)
            or (rollback and new_version>=old_version)
        ):
            raise SignedWasmPackageDenied(
                "signed upgrades must increase version; rollback must explicitly decrease it"
            )
        if rollback:
            # Even trusted host code must not use rollback=True to install an
            # arbitrary lower-version signed archive. It MUST be the exact
            # bytes of an already-installed historical version with its
            # original approved publisher trust revision still current.
            rollback_sha=hashlib.sha256(package).hexdigest()
            with self._broker._lock,self._broker._connect() as history_db:
                old_signed=history_db.execute(
                    """SELECT publisher_id,publisher_key_id,
                              publisher_trust_revision,artifact_sha256
                       FROM v10_signed_package_history
                       WHERE tenant_id=? AND installation_id=? AND
                             package_sha256=?
                       ORDER BY generation DESC LIMIT 1""",
                    (old.tenant_id,old.installation_id,rollback_sha),
                ).fetchone()
            if (
                old_signed is None
                or old_signed["publisher_id"]!=new.manifest.publisher_id
                or old_signed["publisher_key_id"]!=new.manifest.publisher_key_id
                or old_signed["artifact_sha256"]!=new.artifact.artifact_sha256
            ):
                raise SignedWasmPackageDenied(
                    "rollback must exactly match a previously installed signed package"
                )
            self.installer._verifier.trust.assert_original_revision(
                publisher_id=new.manifest.publisher_id,
                key_id=new.manifest.publisher_key_id,
                plugin_id=new.artifact.plugin_id,
                trust_revision=int(old_signed["publisher_trust_revision"]),
            )
        next_gen=old.generation+1
        if next_gen>1_000_000:
            raise SignedWasmPackageDenied("Core signed generation limit exhausted")
        self.installer._catalog._check_services(new.wit_contract)
        ticket=SignedUpgradeStage(
            secrets.token_hex(16),old.tenant_id,old.installation_id,
            old.artifact_sha256,old.generation,
            new.artifact.artifact_sha256,next_gen,
            hashlib.sha256(package).hexdigest(),
            new.manifest.publisher_key_id,new._root.revision,
            "rollback" if rollback else "upgrade",
        )
        with self._lock,self._broker._lock,self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute(
                    """SELECT status,artifact_sha256,generation,package_sha256,
                              revision FROM v10_signed_packages
                       WHERE tenant_id=? AND installation_id=?""",
                    (old.tenant_id,old.installation_id),
                ).fetchone()
                installed=db.execute(
                    """SELECT plugin_id,artifact_sha256,generation,enabled
                       FROM v10_plugin_installations
                       WHERE tenant_id=? AND installation_id=?""",
                    (old.tenant_id,old.installation_id),
                ).fetchone()
                if (
                    row is None or row["status"]!="active"
                    or row["artifact_sha256"]!=old.artifact_sha256
                    or row["generation"]!=old.generation
                    or installed is None or installed["enabled"]!=1
                    or installed["plugin_id"]!=old.plugin_id
                    or installed["artifact_sha256"]!=old.artifact_sha256
                    or installed["generation"]!=old.generation
                ):
                    raise SignedWasmPackageDenied("old signed installation changed during stage")
                self.installer._verifier.trust.assert_original_revision(
                    publisher_id=new.manifest.publisher_id,
                    key_id=new.manifest.publisher_key_id,
                    plugin_id=new.artifact.plugin_id,
                    trust_revision=new._root.revision,
                )
                db.execute(
                    """INSERT INTO v10_signed_upgrade_stages
                       (ticket_id,tenant_id,installation_id,old_sha256,
                        old_generation,new_sha256,new_generation,
                        new_package_sha256,package_bytes,publisher_id,
                        publisher_key_id,publisher_trust_revision,
                        new_plugin_version,event,actor,state,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (ticket.ticket_id,ticket.tenant_id,ticket.installation_id,
                     ticket.old_sha256,ticket.old_generation,ticket.new_sha256,
                     ticket.new_generation,ticket.new_package_sha256,package,
                     new.manifest.publisher_id,new.manifest.publisher_key_id,
                     new._root.revision,new.manifest.plugin_version,
                     ticket.event,actor,"staged",int(time.time())),
                )
                db.execute(
                    """INSERT INTO v10_signed_package_audit
                       (tenant_id,installation_id,plugin_id,artifact_sha256,
                        package_sha256,generation,event,actor,at)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (ticket.tenant_id,ticket.installation_id,old.plugin_id,
                     ticket.new_sha256,ticket.new_package_sha256,
                     next_gen,"stage_"+ticket.event,actor,int(time.time())),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise
        return ticket,new

    def fail_stage_by_host(
        self, ticket: SignedUpgradeStage, *,
        actor: str,user_confirmed: bool,
    ) -> bool:
        self._approve(actor,user_confirmed)
        if not isinstance(ticket,SignedUpgradeStage):
            raise SignedWasmPackageDenied("Core signed upgrade stage required")
        with self._broker._lock,self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                changed=db.execute(
                    """UPDATE v10_signed_upgrade_stages SET state='failed'
                       WHERE ticket_id=? AND tenant_id=? AND installation_id=?
                         AND new_sha256=? AND state='staged'""",
                    (ticket.ticket_id,ticket.tenant_id,ticket.installation_id,
                     ticket.new_sha256),
                ).rowcount
                if changed:
                    db.execute(
                        """INSERT INTO v10_signed_package_audit
                           (tenant_id,installation_id,plugin_id,
                            artifact_sha256,package_sha256,generation,
                            event,actor,at)
                           SELECT tenant_id,installation_id,?,
                                  new_sha256,new_package_sha256,new_generation,
                                  'fail_stage',?,? FROM v10_signed_upgrade_stages
                           WHERE ticket_id=?""",
                        ("com.postmaster.multi-service",actor,
                         int(time.time()),ticket.ticket_id),
                    )
                db.commit()
                return changed==1
            except Exception:
                db.rollback()
                raise

    def commit_by_host(
        self, *, ticket: SignedUpgradeStage,
        old: SignedPackageInventoryEntry,
        new: VerifiedSignedWasm,
        actor: str,user_confirmed: bool,
    ) -> SignedPackageInventoryEntry:
        """Atomic old-grant revocation + new Core authority + signed BLOB swap."""
        self._approve(actor,user_confirmed)
        if (
            not isinstance(ticket,SignedUpgradeStage)
            or not isinstance(old,SignedPackageInventoryEntry)
            or not isinstance(new,VerifiedSignedWasm)
            or new.artifact.artifact_sha256!=ticket.new_sha256
            or new._root.revision!=ticket.publisher_trust_revision
        ):
            raise SignedWasmPackageDenied("untrusted signed upgrade stage identity")
        with self._lock,self._broker._lock,self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                stage=db.execute(
                    "SELECT * FROM v10_signed_upgrade_stages WHERE ticket_id=?",
                    (ticket.ticket_id,),
                ).fetchone()
                live=db.execute(
                    """SELECT * FROM v10_signed_packages
                       WHERE tenant_id=? AND installation_id=?""",
                    (ticket.tenant_id,ticket.installation_id),
                ).fetchone()
                installed=db.execute(
                    """SELECT * FROM v10_plugin_installations
                       WHERE installation_id=? AND tenant_id=?""",
                    (ticket.installation_id,ticket.tenant_id),
                ).fetchone()
                if (
                    stage is None or stage["state"]!="staged"
                    or stage["tenant_id"]!=ticket.tenant_id
                    or stage["installation_id"]!=ticket.installation_id
                    or stage["old_sha256"]!=ticket.old_sha256
                    or stage["old_generation"]!=ticket.old_generation
                    or stage["new_sha256"]!=ticket.new_sha256
                    or stage["new_generation"]!=ticket.new_generation
                    or stage["new_package_sha256"]!=ticket.new_package_sha256
                    or stage["publisher_key_id"]!=ticket.publisher_key_id
                    or stage["publisher_trust_revision"]!=ticket.publisher_trust_revision
                    or stage["event"]!=ticket.event
                    or hashlib.sha256(stage["package_bytes"]).hexdigest()
                        !=ticket.new_package_sha256
                    or live is None or self.journal._entry(live)!=old
                    or old.status!="active"
                    or installed is None or installed["enabled"]!=1
                    or installed["plugin_id"]!=old.plugin_id
                    or installed["artifact_sha256"]!=old.artifact_sha256
                    or installed["generation"]!=old.generation
                ):
                    raise SignedWasmPackageDenied("staged signed upgrade is stale, tampered or already used")
                self.installer._verifier.assert_verified_current(new)
                self.installer._verifier.trust.assert_original_revision(
                    publisher_id=new.manifest.publisher_id,
                    key_id=new.manifest.publisher_key_id,
                    plugin_id=new.artifact.plugin_id,
                    trust_revision=ticket.publisher_trust_revision,
                )
                if (
                    new.manifest.plugin_version!=stage["new_plugin_version"]
                    or new.manifest.publisher_id!=stage["publisher_id"]
                    or new.manifest.publisher_key_id!=stage["publisher_key_id"]
                    or new._bundle_hash!=ticket.new_package_sha256
                ):
                    raise SignedWasmPackageDenied("signed upgrade package identity changed")
                # Preserve a signed historical snapshot; rollback NEVER just
                # re-enables it. An explicit rollback creates a new generation
                # and rechecks the original signing root + existing grants.
                db.execute(
                    """INSERT INTO v10_signed_package_history
                       (tenant_id,installation_id,plugin_id,generation,
                        artifact_sha256,package_sha256,package_bytes,
                        publisher_id,publisher_key_id,publisher_trust_revision,
                        plugin_version,archived_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (old.tenant_id,old.installation_id,old.plugin_id,
                     old.generation,old.artifact_sha256,old.package_sha256,
                     live["package_bytes"],old.publisher_id,
                     old.publisher_key_id,old.publisher_trust_revision,
                     old.plugin_version,int(time.time())),
                )
                # Same transaction as BOTH Core authority activation and
                # signed inventory swap; previous grants can never survive
                # a successful signed generation change.
                _revoke_digest_grants(
                    db,old.plugin_id,old.artifact_sha256,actor=actor,
                )
                revoke_installation_scoped_grants(
                    db,tenant_id=old.tenant_id,
                    installation_id=old.installation_id,
                    plugin_id=old.plugin_id,
                    artifact_sha256=old.artifact_sha256,
                    actor=actor,
                )
                db.execute(
                    """UPDATE v10_plugin_installations
                       SET artifact_sha256=?,generation=?,revision=revision+1,enabled=1
                       WHERE tenant_id=? AND installation_id=?""",
                    (ticket.new_sha256,ticket.new_generation,
                     old.tenant_id,old.installation_id),
                )
                rev=db.execute(
                    """SELECT revision FROM v10_plugin_installations
                       WHERE tenant_id=? AND installation_id=?""",
                    (old.tenant_id,old.installation_id),
                ).fetchone()["revision"]
                db.execute(
                    """INSERT INTO v10_plugin_lifecycle_audit
                       (installation_id,tenant_id,plugin_id,artifact_sha256,
                        generation,revision,event,authorized_actor,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (ticket.installation_id,ticket.tenant_id,old.plugin_id,
                     ticket.new_sha256,ticket.new_generation,rev,ticket.event,
                     actor,int(time.time())),
                )
                db.execute(
                    """UPDATE v10_signed_packages
                       SET artifact_sha256=?,package_sha256=?,package_bytes=?,
                           publisher_id=?,publisher_key_id=?,publisher_trust_revision=?,
                           generation=?,plugin_version=?,status='active',
                           revision=revision+1
                       WHERE tenant_id=? AND installation_id=?""",
                    (ticket.new_sha256,ticket.new_package_sha256,
                     stage["package_bytes"],new.manifest.publisher_id,
                     ticket.publisher_key_id,ticket.publisher_trust_revision,
                     ticket.new_generation,new.manifest.plugin_version,
                     old.tenant_id,old.installation_id),
                )
                db.execute(
                    """UPDATE v10_signed_upgrade_stages SET state='committed'
                       WHERE ticket_id=?""",
                    (ticket.ticket_id,),
                )
                promoted=SignedPackageInventoryEntry(
                    old.tenant_id,old.installation_id,old.plugin_id,
                    ticket.new_sha256,ticket.new_package_sha256,
                    new.manifest.publisher_id,ticket.publisher_key_id,
                    ticket.publisher_trust_revision,ticket.new_generation,
                    new.manifest.plugin_version,"active",old.revision+1,
                )
                self.journal._audit(db,promoted,ticket.event,actor)
                db.commit()
                return promoted
            except Exception:
                db.rollback()
                raise

    def disable_committed_by_host(
        self, *, installation: SignedPackageInventoryEntry,
        actor: str,user_confirmed: bool,
    ) -> None:
        """Emergency fail-closed if catalog/publisher changes after SQL cutover."""
        self._approve(actor,user_confirmed)
        with self._broker._lock,self._broker._connect() as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                row=db.execute(
                    """SELECT * FROM v10_signed_packages
                       WHERE tenant_id=? AND installation_id=?""",
                    (installation.tenant_id,installation.installation_id),
                ).fetchone()
                if row is None or self.journal._entry(row)!=installation:
                    raise SignedWasmPackageDenied("refuse to disable unrelated newer incarnation")
                changed=db.execute(
                    """UPDATE v10_plugin_installations
                       SET enabled=0,revision=revision+1
                       WHERE tenant_id=? AND installation_id=? AND
                         artifact_sha256=? AND generation=? AND enabled=1""",
                    (installation.tenant_id,installation.installation_id,
                     installation.artifact_sha256,installation.generation),
                ).rowcount
                if changed!=1:
                    raise SignedWasmPackageDenied("new signed installation already disabled")
                revoke_installation_scoped_grants(
                    db,tenant_id=installation.tenant_id,
                    installation_id=installation.installation_id,
                    plugin_id=installation.plugin_id,
                    artifact_sha256=installation.artifact_sha256,
                    actor=actor,
                )
                db.execute(
                    """UPDATE v10_signed_packages SET status='disabled',revision=revision+1
                       WHERE tenant_id=? AND installation_id=?""",
                    (installation.tenant_id,installation.installation_id),
                )
                self.journal._audit(db,installation,"fail_closed",actor)
                db.commit()
            except Exception:
                db.rollback()
                raise

    def upgrade_by_host(
        self, *, current: CoreSignedInstallation,
        package: bytes, actor: str,user_confirmed: bool,
        allow_signer_rotation: bool=False,
        rollback: bool=False,
        connections: int=1,
    ) -> CoreSignedInstallation:
        """Two-phase signed upgrade with ONE atomic broker/authority cutover."""
        self._approve(actor,user_confirmed)
        with self._lock:
            old=self._check_old(current)
            stage,new=self.stage_by_host(
                current=current,package=package,
                actor=actor,user_confirmed=True,
                allow_signer_rotation=allow_signer_rotation,
                rollback=rollback,
            )
            candidate=None
            committed=None
            try:
                candidate=self.installer._launcher.launch_verified(
                    new,verifier=self.installer._verifier,
                    connections=connections,generation=stage.new_generation,
                )
                if candidate.generation!=stage.new_generation:
                    raise SignedWasmPackageDenied("new Rust runner generation mismatch")
                self.installer._verifier.assert_verified_current(new)
                committed=self.commit_by_host(
                    ticket=stage,old=old,new=new,
                    actor=actor,user_confirmed=True,
                )
                # Existing old host-owned WIT leases become invalid as the
                # Core authority generation has already changed in SQLite.
                self.installer._catalog.retire_by_host(
                    tenant_id=old.tenant_id,artifact=current.artifact,
                    generation=old.generation,
                )
                snapshot=self.installer._catalog.pin_by_host(
                    tenant_id=old.tenant_id,artifact=new.artifact,
                    generation=stage.new_generation,
                    manifest=new.wit_contract,verified_installer=True,
                )
                self.installer._catalog.bind_signed_package_by_host(
                    snapshot=snapshot,verifier=self.installer._verifier,
                    verified=new,
                )
                self.journal.load_active_verified_by_host(
                    tenant_id=old.tenant_id,installation_id=old.installation_id,
                )
                # Atomic SQL generation cutover is not sufficient to hand
                # a NEW child an old Rust process lease. A new exact signed
                # Core WIT catalog + Ed25519 provenance must be bound to
                # this candidate generation before any host IPC client.
                candidate.bind_original_core_authority_by_host(
                    catalog=self.installer._catalog,contract=snapshot,
                    verifier=self.installer._verifier,verified=new,
                )
                # There is no implicit grant carryover or auto-rollback.
                current.runner.stop()
                return CoreSignedInstallation(
                    new.artifact,old.tenant_id,stage.new_generation,
                    new.manifest.publisher_id,snapshot,candidate,
                )
            except BaseException:
                if committed is None:
                    # Pre-commit failure: old authority and old runner are
                    # still active, no Core grant or package was touched.
                    self.fail_stage_by_host(
                        stage,actor=actor,user_confirmed=True,
                    )
                else:
                    # Post-commit failure: never revert to old generation
                    # (or reissue its revoked grants) automatically.
                    try:
                        self.disable_committed_by_host(
                            installation=committed,actor=actor,
                            user_confirmed=True,
                        )
                    finally:
                        current.runner.stop()
                if candidate is not None:
                    candidate.stop()
                raise

    def historical_by_host(
        self, *, tenant_id: str,installation_id: str,
    ) -> tuple[dict, ...]:
        """Only metadata; signed package bytes remain host-private."""
        with self._broker._lock,self._broker._connect() as db:
            rows=db.execute(
                """SELECT generation,plugin_version,artifact_sha256,
                          package_sha256,publisher_id,publisher_key_id,
                          publisher_trust_revision
                   FROM v10_signed_package_history
                   WHERE tenant_id=? AND installation_id=?
                   ORDER BY generation DESC LIMIT 100""",
                (tenant_id,installation_id),
            ).fetchall()
        return tuple(dict(row) for row in rows)

    def rollback_by_host(
        self, *, current: CoreSignedInstallation,
        target_generation: int,actor: str,user_confirmed: bool,
        connections: int=1,
    ) -> CoreSignedInstallation:
        """Explicit re-signed-policy rollback; old grants NEVER return."""
        self._approve(actor,user_confirmed)
        if type(target_generation) is not int or target_generation<1:
            raise SignedWasmPackageDenied("explicit historical signed generation required")
        with self._broker._lock,self._broker._connect() as db:
            row=db.execute(
                """SELECT package_bytes,publisher_id,publisher_key_id,
                          publisher_trust_revision
                   FROM v10_signed_package_history
                   WHERE tenant_id=? AND installation_id=? AND generation=?""",
                (current.tenant_id,current.artifact.installation_id,target_generation),
            ).fetchone()
        if row is None:
            raise SignedWasmPackageDenied("signed rollback target unavailable")
        self.installer._verifier.trust.assert_original_revision(
            publisher_id=row["publisher_id"],
            key_id=row["publisher_key_id"],
            plugin_id=current.artifact.plugin_id,
            trust_revision=row["publisher_trust_revision"],
        )
        return self.upgrade_by_host(
            current=current,package=bytes(row["package_bytes"]),
            actor=actor,user_confirmed=True,
            rollback=True,connections=connections,
        )


__all__ = ["CoreSignedUpgradeCoordinator","SignedUpgradeStage"]
