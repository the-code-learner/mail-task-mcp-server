"""Actual native Core durable signed ZIP staging: no autoactivation or WIT.

Tests use only synthetic independently staged original Core data, genuine
fresh Ed25519 signatures, real private SQL broker and distinct durable
public publisher trust. No Rust Runner, live v9 account or network.
"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import NativeV10Core,NativeV10CoreSettings
from postmaster.v10_core_signed_package_staging import NativeV10SignedStagingDenied
from postmaster.v10_core_signed_plugin_recovery import NativeV10SignedPluginRecoveryDenied
from postmaster.plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier, SignedWasmPackageDenied,
)
from postmaster.plugin_durable_publisher_trust_v10 import DurablePublisherTrustStore
from postmaster.plugin_signed_package_journal_v10 import CoreSignedPackageJournal
from postmaster.plugin_tool_catalog_v10 import TrustedCaller
from test_v10_signed_external_wasm_installer import signed_bundle, PLUGIN,PUBLISHER,INSTALL
from v10_state_transition import prepare_fresh
from v10_native_core_private_recovery import (
    create_private_snapshot,restore_private_core_copy,verify_private_snapshot,
    NativeV10PrivateBackupDenied,
)


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original Core and private durable publisher trust require nonroot")
class NativeV10DurableSignedStagingTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="v10-signed-core-stage-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        stage=self.root/"fresh"
        prepare_fresh(stage)
        env=self.root/"original-core.env"
        env.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n",encoding="utf-8")
        env.chmod(0o600)
        security=self.root/"private-original-core"
        security.mkdir(mode=0o700)
        self.db=security/"authority.sqlite"
        self.caller=TrustedCaller("original-owner","original-project")
        self.settings=NativeV10CoreSettings(
            mode="fresh",staged=stage,candidate_environment=env,
            broker_db=self.db,runtime_uid=os.geteuid(),
            tenant_id=self.caller.tenant_id,
            principal_id=self.caller.principal_id,
        )
        self.core=NativeV10Core(settings=self.settings)
        # Original durable public signer approval must travel in the SAME
        # Core-private copy-first snapshot as original signed ZIP bytes.
        trusted=security
        self.trust_file=trusted/"publisher-trust.sqlite"
        self.trust=DurablePublisherTrustStore(self.trust_file)
        self.private=Ed25519PrivateKey.generate()
        self.pub=self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.key_id=self.trust.trust_by_host(
            publisher_id=PUBLISHER,public_key=self.pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        self.verifier=CoreSignedWasmPackageVerifier(trust=self.trust)
        self.component=b"\x00asm\x0d\x00\x01\x00"
        self.archive=signed_bundle(self.private,self.component)
        self.pin=hashlib.sha256(self.archive).hexdigest()

    def stage(self,**changes):
        request=dict(
            package=self.archive,installation_id=INSTALL,
            expected_package_sha256=self.pin,verifier=self.verifier,
            actor=self.caller,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )
        request.update(changes)
        return self.core.stage_signed_candidate_by_host(**request)

    def reinspect(self,**changes):
        request=dict(
            installation_id=INSTALL,expected_package_sha256=self.pin,
            verifier=self.verifier,actor=self.caller,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        request.update(changes)
        return self.core.reinspect_staged_signed_candidate_by_host(**request)

    def abandon(self,**changes):
        request=dict(
            installation_id=INSTALL,expected_package_sha256=self.pin,
            expected_journal_revision=1,verifier=self.verifier,
            actor=self.caller,host_authenticated=True,
            host_is_administrator=True,user_confirmed=True,
        )
        request.update(changes)
        return self.core.abandon_staged_signed_candidate_by_host(**request)

    def db_rows(self):
        with sqlite3.connect(self.db) as db:
            return (
                db.execute(
                    "SELECT installation_id,tenant_id,plugin_id,artifact_sha256,"
                    "generation,revision,enabled FROM v10_plugin_installations"
                ).fetchall(),
                db.execute(
                    "SELECT id,installation_id,tenant_id,event,revision FROM "
                    "v10_plugin_lifecycle_audit"
                ).fetchall(),
                db.execute("SELECT COUNT(*) FROM plugin_grants").fetchone()[0],
                db.execute(
                    "SELECT tenant_id,installation_id,plugin_id,"
                    "package_sha256,status,revision FROM v10_signed_packages "
                    "ORDER BY tenant_id,installation_id"
                ).fetchall(),
                db.execute(
                    "SELECT tenant_id,installation_id,event,package_sha256"
                    " FROM v10_signed_package_audit ORDER BY id"
                ).fetchall(),
            )

    def assert_no_guest_authority(self,core):
        status=core.status()
        self.assertFalse(status["untrusted_plugin_execution_enabled"])
        self.assertFalse(status["mail_send_enabled"])
        self.assertFalse(status["live_cutover_authorized"])
        self.assertEqual(status["signed_plugin_running_kernel_workers"],0)
        self.assertFalse(status["signed_candidate_boot_signature_revalidated"])
        self.assertTrue(status["signed_candidate_boot_never_runs_wasm"])
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_plugin_installations",
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_plugin_lifecycle_audit",
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM plugin_grants",
            ).fetchone()[0],0)

    def test_real_native_core_stages_exact_signed_zip_but_never_installs_or_spawns(self):
        with patch("subprocess.Popen",side_effect=AssertionError("signed worker spawned")):
            receipt=self.stage()
        self.assertEqual(receipt["candidate_status"],"staged")
        self.assertTrue(receipt["durable_signed_candidate_staged"])
        self.assertTrue(receipt["signed_archive_persisted_in_original_private_core"])
        self.assertTrue(receipt["future_activation_requires_new_operator_review"])
        self.assertEqual(receipt["signed_package_sha256"],self.pin)
        self.assertEqual(receipt["candidate_generation"],1)
        self.assertEqual(receipt["candidate_journal_revision"],1)
        self.assertFalse(receipt["rust_runner_started"])
        self.assertFalse(receipt["plugin_execution_admitted"])
        self.assertFalse(receipt["smtp_send_enabled"])
        state=self.db_rows()
        self.assertEqual(len(state[0]),0)
        self.assertEqual(len(state[1]),0)
        self.assertEqual(state[2],0)
        self.assertEqual(len(state[3]),1)
        self.assertEqual(len(state[4]),1)
        self.assertEqual(state[3][0][4:6],("staged",1))
        self.assertEqual(state[4][0][2],"stage")
        with sqlite3.connect(self.db) as db:
            raw=db.execute(
                "SELECT package_bytes FROM v10_signed_packages WHERE installation_id=?",
                (INSTALL,),
            ).fetchone()[0]
        self.assertEqual(raw,self.archive)
        self.assertEqual(self.db.stat().st_mode & 0o777,0o600)
        status=self.core.status()
        self.assertEqual(status["signed_candidate_staged_unactivated_count"],1)
        self.assertEqual(status["signed_candidate_failed_preserved_count"],0)
        self.assertTrue(status["host_only_durable_signed_package_staging_available"])
        self.assert_no_guest_authority(self.core)
        names={tool.name for tool in asyncio.run(self.core.build_mcp().list_tools())}
        self.assertFalse(any("signed_candidate" in name for name in names))
        self.assertFalse(any("signed_package" in name for name in names))
        self.assertFalse(any("plugin_install" in name for name in names))

    def test_restart_rechecks_persisted_hash_and_current_original_publisher(self):
        self.stage()
        before=self.db_rows()
        self.core=NativeV10Core(settings=self.settings)
        self.assertEqual(self.core.status()["signed_candidate_staged_unactivated_count"],1)
        with patch("subprocess.Popen",side_effect=AssertionError("Runner on explicit signed rereview")):
            approved=self.reinspect()
        self.assertTrue(approved["signed_package_reverified_after_restart"])
        self.assertTrue(approved["signed_package_original_publisher_revision_current"])
        self.assertTrue(approved["publisher_signature_verified"])
        self.assertFalse(approved["plugin_execution_admitted"])
        self.assertEqual(self.db_rows(),before)
        self.assert_no_guest_authority(self.core)

    def test_revoke_then_retrust_same_publisher_key_cannot_recover_staged_archive(self):
        self.stage()
        self.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.reinspect()
        self.trust.trust_by_host(
            publisher_id=PUBLISHER,public_key=self.pub,
            allowed_plugins=(PLUGIN,),authorized_actor=self.caller.principal_id,
            user_confirmed=True,
        )
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.reinspect()
        # A revoked root may remain as a preserved inert historical package:
        # it NEVER permits a guest and must not be deleted on boot.
        self.core=NativeV10Core(settings=self.settings)
        self.assertEqual(self.core.status()["signed_candidate_staged_unactivated_count"],1)
        self.assert_no_guest_authority(self.core)

    def test_cas_abandon_keeps_signed_bytes_original_audit_and_failed_history(self):
        self.stage()
        before=self.db_rows()
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.abandon(expected_journal_revision=2)
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.abandon(expected_package_sha256="b"*64)
        self.assertEqual(self.db_rows(),before)
        result=self.abandon()
        self.assertEqual(result["candidate_status"],"failed")
        self.assertEqual(result["candidate_journal_revision"],2)
        self.assertTrue(result["audit_and_package_preserved"])
        after=self.db_rows()
        self.assertEqual(len(after[3]),1)
        self.assertEqual(len(after[4]),2)
        self.assertEqual([x[2] for x in after[4]],["stage","failed"])
        self.assertEqual(after[3][0][4:6],("failed",2))
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.abandon()
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.reinspect()
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.stage()
        self.core=NativeV10Core(settings=self.settings)
        status=self.core.status()
        self.assertEqual(status["signed_candidate_staged_unactivated_count"],0)
        self.assertEqual(status["signed_candidate_failed_preserved_count"],1)
        self.assert_no_guest_authority(self.core)

    def test_corrupted_archive_fails_closed_before_next_core_mcp_boot_without_erasure(self):
        self.stage()
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_signed_packages SET package_bytes=? "
                "WHERE tenant_id=? AND installation_id=?",
                (b"tampered",self.caller.tenant_id,INSTALL),
            )
        before=self.db_rows()
        with self.assertRaises(NativeV10SignedPluginRecoveryDenied):
            self.core.status()
        with self.assertRaises(NativeV10SignedPluginRecoveryDenied):
            NativeV10Core(settings=self.settings)
        self.assertEqual(self.db_rows(),before)

    def test_corrupted_last_journal_event_fails_closed_on_restart(self):
        self.stage()
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_signed_package_audit SET event='promote' "
                "WHERE installation_id=?",(INSTALL,),
            )
        before=self.db_rows()
        with self.assertRaises(NativeV10SignedPluginRecoveryDenied):
            self.core.status()
        with self.assertRaises(NativeV10SignedPluginRecoveryDenied):
            NativeV10Core(settings=self.settings)
        self.assertEqual(self.db_rows(),before)

    def test_wrong_host_actor_approval_or_package_pin_cannot_stage(self):
        for field,bad in (
            ("actor",TrustedCaller("another-admin","original-project")),
            ("actor",TrustedCaller("original-owner","other-project")),
            ("host_authenticated",False),("host_authenticated",1),
            ("host_is_administrator",False),("host_is_administrator",1),
            ("user_confirmed",False),("user_confirmed",1),
            ("expected_package_sha256","b"*64),
            ("package",self.archive+b"changed"),
        ):
            with self.subTest(field=field,bad=type(bad).__name__):
                with self.assertRaises(NativeV10SignedStagingDenied):
                    self.stage(**{field:bad})
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='v10_signed_packages'",
            ).fetchone()[0],0)
        self.assert_no_guest_authority(self.core)

    def test_global_installation_id_collision_between_project_groups_denied(self):
        # Both signed package rows are originally scoped by tenant, but the
        # Core installation ledger uses one global ID. Reserve globally.
        journal=CoreSignedPackageJournal(
            authority=self.core.authority,verifier=self.verifier,
        )
        journal.stage_by_host(
            package=self.archive,tenant_id="another-project",
            installation_id=INSTALL,generation=1,
            actor="another-host",user_confirmed=True,
        )
        before=self.db_rows()
        self.assertEqual(self.core.status()["signed_candidate_staged_unactivated_count"],0)
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.stage()
        self.assertEqual(self.db_rows(),before)
        self.core=NativeV10Core(settings=self.settings)
        self.assertEqual(self.core.status()["signed_candidate_staged_unactivated_count"],0)
        self.assert_no_guest_authority(self.core)

    def test_original_core_refuses_nonrecoverable_external_public_publisher_root(self):
        external=self.root/"separate-external-key-store"
        external.mkdir(mode=0o700)
        key=DurablePublisherTrustStore(external/"publisher-trust.sqlite")
        key.trust_by_host(
            publisher_id=PUBLISHER,public_key=self.pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.stage(verifier=CoreSignedWasmPackageVerifier(trust=key))
        # Host-only PREVIEW may still use independent pinned public roots,
        # but durable ZIP stage may not create orphaned provenance.
        with sqlite3.connect(self.db) as db:
            count=db.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='v10_signed_packages'"
            ).fetchone()[0]
        self.assertEqual(count,0)

    def test_revoked_publisher_retains_original_public_signature_evidence_in_private_backup(self):
        self.stage()
        self.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        with self.assertRaises(NativeV10SignedStagingDenied):
            self.reinspect()
        # A revoked publisher is NEVER trusted for new runtime execution,
        # but the historic public key+original approval+signed bytes survive.
        backup=self.root/"revoked-original-publisher-private-backup"
        pin=create_private_snapshot(
            source_core=self.db.parent,destination=backup,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(verify_private_snapshot(
            backup,pinned_manifest_sha256=pin,
        )["ok"])
        self.assertTrue(
            restore_private_core_copy(
                snapshot=backup,pinned_manifest_sha256=pin,
                destination=self.root/"revoked-original-public-root-restored",
            )["ok"]
        )
        restored=self.root/"revoked-original-public-root-restored"
        with sqlite3.connect(restored/"publisher-trust.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_publisher_trust"
            ).fetchone()[0],0)
            history=db.execute(
                "SELECT public_key,revision FROM v10_publisher_historical_keys"
            ).fetchall()
            self.assertEqual(len(history),1)
            self.assertEqual(history[0][0],self.pub)
        copied=NativeV10Core(
            settings=replace(self.settings,broker_db=restored/"authority.sqlite"),
        )
        self.assertEqual(copied.status()["signed_candidate_staged_unactivated_count"],1)
        with self.assertRaises(NativeV10SignedStagingDenied):
            copied.reinspect_staged_signed_candidate_by_host(
                installation_id=INSTALL,expected_package_sha256=self.pin,
                verifier=CoreSignedWasmPackageVerifier(
                    trust=DurablePublisherTrustStore(
                        restored/"publisher-trust.sqlite",
                    ),
                ),
                actor=self.caller,host_authenticated=True,
                host_is_administrator=True,user_confirmed=True,
            )
        self.assert_no_guest_authority(self.core)

    def test_rehashing_tampered_zip_and_original_sql_audit_cannot_forge_ed25519(self):
        self.stage()
        altered=signed_bundle(
            self.private,self.component,
            other_signature=b"X"*64,
        )
        altered_sha=hashlib.sha256(altered).hexdigest()
        # Simulate compromised original Core private DB that rewrites
        # BOTH raw ZIP and its persisted SQL SHA and last audit SHA.
        # Old backup checked only these matching internal hashes;
        # new offline independent Ed25519 verification MUST reject.
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_signed_packages "
                "SET package_bytes=?,package_sha256=? WHERE installation_id=?",
                (altered,altered_sha,INSTALL),
            )
            db.execute(
                "UPDATE v10_signed_package_audit "
                "SET package_sha256=? WHERE installation_id=?",
                (altered_sha,INSTALL),
            )
        snapshot=self.root/"forged-matching-hashes-original-snapshot"
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.db.parent,destination=snapshot,
                stopped_confirmed=True,
            )
        self.assertFalse(snapshot.exists())

    def test_signed_valid_signature_but_changed_wit_declared_capabilities_denied_in_snapshot(self):
        self.stage()
        bad=signed_bundle(
            self.private,self.component,
            manifest_changes={"requested_capabilities":["contacts.list_full"]},
        )
        altered_sha=hashlib.sha256(bad).hexdigest()
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_signed_packages "
                "SET package_bytes=?,package_sha256=? WHERE installation_id=?",
                (bad,altered_sha,INSTALL),
            )
            db.execute(
                "UPDATE v10_signed_package_audit "
                "SET package_sha256=? WHERE installation_id=?",
                (altered_sha,INSTALL),
            )
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.db.parent,
                destination=self.root/"valid-signature-but-invalid-WIT",
                stopped_confirmed=True,
            )

    def test_previous_v10_snapshot_current_approved_pub_without_history_is_read_only_verified(self):
        # A previous *valid* v10 private state might contain a publisher
        # root and exact trust audit but no newer historical-key table.
        # The offline copy/restore must preserve those original bytes and
        # verify the original Ed25519 without creating any new table in
        # its source. Newly opened restored Core may backfill the old root.
        self.stage()
        with sqlite3.connect(self.trust_file) as db:
            db.execute("DROP TABLE v10_publisher_historical_keys")
        before=self.db_rows()
        backup=self.root/"prior-native-core-public-trust-snapshot"
        pin=create_private_snapshot(
            source_core=self.db.parent,destination=backup,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(verify_private_snapshot(
            backup,pinned_manifest_sha256=pin,
        )["ok"])
        self.assertEqual(self.db_rows(),before)
        with sqlite3.connect(self.trust_file) as db:
            self.assertIsNone(db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='v10_publisher_historical_keys'"
            ).fetchone())
        restored=self.root/"prior-native-core-public-trust-restored"
        self.assertTrue(restore_private_core_copy(
            snapshot=backup,pinned_manifest_sha256=pin,
            destination=restored,
        )["ok"])
        recovered=NativeV10Core(
            settings=replace(self.settings,broker_db=restored/"authority.sqlite"),
        )
        verifier=CoreSignedWasmPackageVerifier(
            trust=DurablePublisherTrustStore(restored/"publisher-trust.sqlite"),
        )
        self.assertTrue(recovered.reinspect_staged_signed_candidate_by_host(
            installation_id=INSTALL,expected_package_sha256=self.pin,
            verifier=verifier,actor=self.caller,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )["signed_package_reverified_after_restart"])
        with sqlite3.connect(restored/"publisher-trust.sqlite") as db:
            historical=db.execute(
                "SELECT public_key FROM v10_publisher_historical_keys",
            ).fetchone()
            self.assertEqual(historical[0],self.pub)
        self.assertEqual(self.db_rows(),before)

    def test_erased_original_publisher_history_denies_backup_without_losing_source(self):
        self.stage()
        with sqlite3.connect(self.trust_file) as db:
            db.execute("DELETE FROM v10_publisher_historical_keys")
        original=self.db_rows()
        target=self.root/"missing-original-signer-history"
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.db.parent,destination=target,
                stopped_confirmed=True,
            )
        self.assertFalse(target.exists())
        self.assertEqual(self.db_rows(),original)

    def test_signed_staging_survives_full_pinned_original_core_copy_restore(self):
        # The durable public publisher root must live inside the original
        # Core's private snapshot scope to avoid losing the trust revision
        # when moving from one nonroot v10 host volume to another.
        verifier=CoreSignedWasmPackageVerifier(
            trust=DurablePublisherTrustStore(self.trust_file),
        )
        self.stage(verifier=verifier)
        source_rows=self.db_rows()
        backup=self.root/"private-original-core-signed-backup"
        pin=create_private_snapshot(
            source_core=self.db.parent,destination=backup,
            stopped_confirmed=True,
        )["manifest_sha256"]
        self.assertTrue(verify_private_snapshot(
            backup,pinned_manifest_sha256=pin,
        )["ok"])
        recovered=self.root/"restored-separate-core-root"
        self.assertTrue(restore_private_core_copy(
            snapshot=backup,pinned_manifest_sha256=pin,destination=recovered,
        )["ok"])
        self.assertTrue((recovered/"publisher-trust.sqlite").is_file())
        self.assertEqual((recovered/"publisher-trust.sqlite").stat().st_mode & 0o777,0o600)
        # Reboot the actual Core against the restored COPY, never the
        # original current broker file or a live v9 account volume.
        settings=replace(self.settings,broker_db=recovered/"authority.sqlite")
        restored=NativeV10Core(settings=settings)
        self.assertEqual(
            restored.status()["signed_candidate_staged_unactivated_count"],1,
        )
        restored_verifier=CoreSignedWasmPackageVerifier(
            trust=DurablePublisherTrustStore(
                recovered/"publisher-trust.sqlite",
            ),
        )
        proof=restored.reinspect_staged_signed_candidate_by_host(
            installation_id=INSTALL,expected_package_sha256=self.pin,
            verifier=restored_verifier,actor=self.caller,
            host_authenticated=True,host_is_administrator=True,
            user_confirmed=True,
        )
        self.assertTrue(proof["signed_package_reverified_after_restart"])
        self.assertEqual(proof["signed_package_sha256"],self.pin)
        self.assertFalse(proof["plugin_execution_admitted"])
        self.assertFalse(restored.status()["untrusted_plugin_execution_enabled"])
        self.assertEqual(self.db_rows(),source_rows)
        with sqlite3.connect(recovered/"authority.sqlite") as db:
            self.assertEqual(db.execute(
                "SELECT package_bytes FROM v10_signed_packages WHERE installation_id=?",
                (INSTALL,),
            ).fetchone()[0],self.archive)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM plugin_grants",
            ).fetchone()[0],0)
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_plugin_installations",
            ).fetchone()[0],0)
        # A restore never rewrites an externally pinned immutable copy.
        self.assertTrue(verify_private_snapshot(
            backup,pinned_manifest_sha256=pin,
        )["ok"])
        self.assert_no_guest_authority(self.core)

    def test_corrupt_signed_zip_refused_before_any_offline_private_backup_is_accepted(self):
        self.stage()
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE v10_signed_packages SET package_bytes=? "
                "WHERE tenant_id=? AND installation_id=?",
                (b"tampered",self.caller.tenant_id,INSTALL),
            )
        snapshot=self.root/"rejected-corrupt-signed-private-snapshot"
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.db.parent,destination=snapshot,
                stopped_confirmed=True,
            )
        self.assertFalse(snapshot.exists())

    def test_signed_stage_missing_audit_cannot_enter_new_private_snapshot(self):
        self.stage()
        with sqlite3.connect(self.db) as db:
            db.execute(
                "DELETE FROM v10_signed_package_audit WHERE installation_id=?",
                (INSTALL,),
            )
        snapshot=self.root/"rejected-missing-signed-audit"
        with self.assertRaises(NativeV10PrivateBackupDenied):
            create_private_snapshot(
                source_core=self.db.parent,destination=snapshot,
                stopped_confirmed=True,
            )
        self.assertFalse(snapshot.exists())

    def test_staged_candidate_never_yields_active_signed_wasm_recovery(self):
        self.stage()
        journal=CoreSignedPackageJournal(
            authority=self.core.authority,verifier=self.verifier,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            journal.load_active_verified_by_host(
                tenant_id=self.caller.tenant_id,installation_id=INSTALL,
            )
        self.assert_no_guest_authority(self.core)


if __name__=="__main__":
    unittest.main()
