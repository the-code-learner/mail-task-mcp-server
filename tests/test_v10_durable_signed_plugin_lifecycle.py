"""Durable publisher roots, signed package inventory and explicit safe restart.

All Ed25519 publisher signing private keys are fresh per test and never
written to disk. The signed ZIP bytes are stored in the Core broker SQLite
database and verified from scratch on each host recovery.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_v10_signed_external_wasm_installer import (
    signed_bundle, RealSignedWasmInstallerTests, PublisherFixture, REAL_RUNNER,
    RUNNER_BIN, PLUGIN, PUBLISHER, INSTALL, A,
)
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_crm_wit_adapter_v10 import ContactStore
from postmaster.plugin_runner_multiservice_ipc_v10 import RunnerMultiServiceClient
from postmaster.plugin_extension_surfaces_v10 import SurfaceDenied
from postmaster.plugin_core_service_registry_v10 import CoreInvocationServiceRegistry
from postmaster.plugin_core_wit_import_catalog_v10 import CoreWitImportCatalog
from postmaster.plugin_durable_publisher_trust_v10 import DurablePublisherTrustStore
from postmaster.plugin_durable_signed_installer_v10 import CoreDurableSignedWasmInstaller
from postmaster.plugin_permissions_v10 import PermissionBroker, PermissionRequest
from postmaster.plugin_scoped_permissions_v10 import ScopedPermissionBroker, ScopedInstallation
from postmaster.plugin_signed_wasm_installer_v10 import CoreSignedWasmInstaller
from postmaster.plugin_signed_wasm_package_v10 import (
    CoreSignedWasmPackageVerifier,SignedWasmPackageDenied,
)
from postmaster.plugin_signed_package_journal_v10 import CoreSignedPackageJournal
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact


def setup_synthetic(folder: Path):
    broker=PermissionBroker(folder/"broker.sqlite")
    authority=CoreAuthorityLedger(broker)
    return broker,authority


class DurableTrustAndJournalTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder=Path(temp.name)
        self.private=Ed25519PrivateKey.generate()
        self.pub=self.private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.component=b"\x00asm\x0d\x00\x01\x00"
        self.package=signed_bundle(self.private,self.component)
        self.trust=DurablePublisherTrustStore(self.folder/"publisher.sqlite")
        self.key_id=self.trust.trust_by_host(
            publisher_id=PUBLISHER,public_key=self.pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor="alice",user_confirmed=True,
        )
        self.verifier=CoreSignedWasmPackageVerifier(trust=self.trust)
        self.broker,self.authority=setup_synthetic(self.folder)
        self.journal=CoreSignedPackageJournal(
            authority=self.authority,verifier=self.verifier,
        )
        self.artifact=VerifiedArtifact(
            PLUGIN,INSTALL,hashlib.sha256(self.component).hexdigest(),
        )

    def stage(self):
        return self.journal.stage_by_host(
            package=self.package,tenant_id="tenant-a",
            installation_id=INSTALL,generation=1,
            actor="alice",user_confirmed=True,
        )

    def activate(self):
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id="tenant-a",generation=1,
            authorized_actor="alice",user_confirmed=True,
        )

    def promote(self,receipt):
        return self.journal.promote_by_host(
            staged=receipt,actor="alice",user_confirmed=True,
        )

    def test_public_signer_key_and_audit_persist_across_restart(self):
        second=DurablePublisherTrustStore(self.folder/"publisher.sqlite")
        self.assertEqual(self.verifier.verify(
            self.package,installation_id=INSTALL,
        ).manifest.publisher_key_id,self.key_id)
        self.assertEqual(
            CoreSignedWasmPackageVerifier(trust=second).verify(
                self.package,installation_id=INSTALL,
            ).artifact,self.artifact,
        )
        self.assertEqual(second.audit_by_host()[0]["event"],"trust")
        self.assertEqual((self.folder/"publisher.sqlite").stat().st_mode & 0o777,0o600)
        self.assertEqual(
            self.trust._root(PUBLISHER,self.key_id,PLUGIN).revision,
            second._root(PUBLISHER,self.key_id,PLUGIN).revision,
        )

    def test_cross_process_revocation_reaches_original_verified_handle(self):
        original=self.verifier.verify(self.package,installation_id=INSTALL)
        second=DurablePublisherTrustStore(self.folder/"publisher.sqlite")
        self.assertTrue(second.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor="alice",user_confirmed=True,
        ))
        with self.assertRaises(SignedWasmPackageDenied):
            self.verifier.assert_verified_current(original)
        with self.assertRaises(SignedWasmPackageDenied):
            self.verifier.verify(self.package,installation_id=INSTALL)
        self.assertEqual(
            [x["event"] for x in second.audit_by_host()],
            ["revoke","trust"],
        )

    def test_cross_process_retrust_same_key_does_not_restore_old_trust(self):
        original=self.verifier.verify(self.package,installation_id=INSTALL)
        second=DurablePublisherTrustStore(self.folder/"publisher.sqlite")
        first_revision=original._root.revision
        second.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor="alice",user_confirmed=True,
        )
        second.trust_by_host(
            publisher_id=PUBLISHER,public_key=self.pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor="alice",user_confirmed=True,
        )
        fresh=self.verifier.verify(self.package,installation_id=INSTALL)
        self.assertGreater(fresh._root.revision,first_revision)
        with self.assertRaises(SignedWasmPackageDenied):
            self.verifier.assert_verified_current(original)
        with self.assertRaises(SignedWasmPackageDenied):
            second.assert_original_revision(
                publisher_id=PUBLISHER,key_id=self.key_id,
                plugin_id=PLUGIN,trust_revision=first_revision,
            )

    def test_trust_mutations_require_explicit_host_approval(self):
        with self.assertRaises(SignedWasmPackageDenied):
            self.trust.trust_by_host(
                publisher_id="org.example.another",public_key=self.pub,
                allowed_plugins=(PLUGIN,),
                authorized_actor="plugin:attacker",user_confirmed=True,
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.trust.revoke_by_host(
                publisher_id=PUBLISHER,key_id=self.key_id,
                authorized_actor="alice",user_confirmed=False,
            )
        self.assertEqual(len(self.trust.audit_by_host()),1)

    def test_stage_is_crash_safe_and_cannot_recover_without_activation(self):
        receipt=self.stage()
        self.assertEqual(receipt.status,"staged")
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).status,"staged")
        recovered=CoreSignedPackageJournal(
            authority=self.authority,
            verifier=CoreSignedWasmPackageVerifier(
                trust=DurablePublisherTrustStore(self.folder/"publisher.sqlite"),
            ),
        )
        with self.assertRaises(SignedWasmPackageDenied):
            recovered.load_active_verified_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.promote(receipt)
        self.assertEqual(len(self.journal.audit_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        )),1)
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))

    def test_promoted_package_reverifies_from_sqlite_after_restart(self):
        staged=self.stage()
        self.activate()
        active=self.promote(staged)
        self.assertEqual(active.status,"active")
        broker2,authority2=setup_synthetic(self.folder)
        trust2=DurablePublisherTrustStore(self.folder/"publisher.sqlite")
        journal2=CoreSignedPackageJournal(
            authority=authority2,
            verifier=CoreSignedWasmPackageVerifier(trust=trust2),
        )
        recorded,verified=journal2.load_active_verified_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        )
        self.assertEqual(recorded,active)
        self.assertEqual(verified.artifact,self.artifact)
        self.assertEqual(verified.component_bytes,self.component)
        self.assertEqual(
            [x["event"] for x in journal2.audit_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )],
            ["promote","stage"],
        )

    def test_signed_package_record_never_mints_grants(self):
        staged=self.stage()
        self.activate()
        self.promote(staged)
        scoped=ScopedPermissionBroker(self.broker)
        for operation in ("list_full","priority_view"):
            with self.assertRaises(PermissionError):
                scoped.authorize(
                    ScopedInstallation.from_host("tenant-a",self.artifact,1),
                    PermissionRequest("contacts",operation,"contact_1"),
                )

    def test_staged_crash_replay_and_second_package_refused(self):
        staged=self.stage()
        with self.assertRaises(SignedWasmPackageDenied):
            self.stage()
        self.assertTrue(self.journal.fail_stage_by_host(
            staged=staged,actor="alice",user_confirmed=True,
        ))
        self.assertFalse(self.journal.fail_stage_by_host(
            staged=staged,actor="alice",user_confirmed=True,
        ))
        with self.assertRaises(SignedWasmPackageDenied):
            self.journal.load_active_verified_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.promote(staged)

    def test_revoke_or_retrust_after_commit_refuses_original_bundle(self):
        staged=self.stage()
        self.activate()
        self.promote(staged)
        other=DurablePublisherTrustStore(self.folder/"publisher.sqlite")
        other.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.journal.load_active_verified_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )
        other.trust_by_host(
            publisher_id=PUBLISHER,public_key=self.pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.journal.load_active_verified_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )

    def test_disabled_old_installation_cannot_be_recovered_from_signed_blob(self):
        staged=self.stage()
        self.activate()
        self.promote(staged)
        self.authority.disable_installation_by_host(
            self.artifact,tenant_id="tenant-a",
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.journal.load_active_verified_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )

    def test_tampering_stored_zip_blob_or_metadata_detected_on_restart(self):
        staged=self.stage()
        self.activate()
        self.promote(staged)
        with self.broker._lock,self.broker._connect() as db:
            db.execute(
                """UPDATE v10_signed_packages SET package_bytes=?
                   WHERE tenant_id='tenant-a' AND installation_id=?""",
                (b"tampered-byte-stream",INSTALL),
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.journal.load_active_verified_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )

    def test_cross_tenant_replay_is_not_an_authority(self):
        staged=self.stage()
        self.activate()
        self.promote(staged)
        with self.assertRaises(SignedWasmPackageDenied):
            self.journal.load_active_verified_by_host(
                tenant_id="tenant-b",installation_id=INSTALL,
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.journal.stage_by_host(
                package=self.package,tenant_id="tenant-b",
                installation_id=INSTALL,generation=1,
                actor="alice",user_confirmed=True,
            )


@unittest.skipUnless(
    REAL_RUNNER, "nonroot Linux with real compiled Rust Runner required",
)
class RealDurableSignedInstallerTests(PublisherFixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Reuse the earlier genuine Wasmtime/SQLite fixture construction,
        # then replace only publisher trust and installer with persisted ones.
        await RealSignedWasmInstallerTests.asyncSetUp(self)
        self.trust=DurablePublisherTrustStore(self.folder/"trusted-publishers.sqlite")
        self.key_id=self.trust.trust_by_host(
            publisher_id=PUBLISHER,public_key=self.pub,
            allowed_plugins=(PLUGIN,),
            authorized_actor="alice",user_confirmed=True,
        )
        self.verifier=CoreSignedWasmPackageVerifier(trust=self.trust)
        self.journal=CoreSignedPackageJournal(
            authority=self.authority,verifier=self.verifier,
        )
        original=CoreSignedWasmInstaller(
            verifier=self.verifier,launcher=self.launcher,
            authority=self.authority,catalog=self.adapter.catalog,
        )
        self.installer=CoreDurableSignedWasmInstaller(
            installer=original,journal=self.journal,
        )

    async def asyncTearDown(self):
        await RealSignedWasmInstallerTests.asyncTearDown(self)

    def install(self,package=None,*,approved=True,connections=1):
        return RealSignedWasmInstallerTests.install(
            self,package,approved=approved,connections=connections,
        )

    def approve(self,operation):
        return RealSignedWasmInstallerTests.approve(self,operation)

    async def evaluate(self):
        return await RealSignedWasmInstallerTests.evaluate(self)

    async def test_real_durable_install_requires_both_grants_and_records_audit(self):
        installed=self.install()
        self.assertEqual(installed.generation,1)
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).status,"active")
        with self.assertRaises(PermissionError):
            await self.evaluate()
        self.approve("list_full")
        self.approve("priority_view")
        out=await self.evaluate()
        self.assertEqual(out.proposed_scalar,134)
        self.assertEqual(self.services._leases,{})

    async def test_real_restart_reloads_signed_bytes_after_fresh_core_context(self):
        self.install()
        self.approve("list_full")
        self.approve("priority_view")
        # Keep the original IPC handle while its real Rust worker is
        # alive. This fixture has a deliberately bounded 1-request
        # Runner, so the worker may exit right AFTER evaluate().
        stale=self.installed.runner.client()
        old_session=self.installed.runner
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        old_session.stop()
        self.assertTrue(self.installed.runner._revoked.is_set())
        with self.assertRaises(SurfaceDenied):
            stale.invoke_versioned(
                self.installed.artifact,
                runner_generation=self.installed.generation,
                invocation_id="c"*32,
                abi=self.installed.contract.manifest.abi,
                manifest_sha256=self.installed.contract.digest,
                read_slot=lambda slot:self.fail(
                    "pre-reboot signed Core IPC lease leaked scalar",
                ),
            )
        # Emulate fresh Core process objects: new SQLite-derived authority,
        # trust, service catalog and host-only WIT implementation. No grants
        # are renewed, reissued or implicitly invented on restart.
        broker2,authority2=setup_synthetic(self.folder)
        trust2=DurablePublisherTrustStore(self.folder/"trusted-publishers.sqlite")
        verifier2=CoreSignedWasmPackageVerifier(trust=trust2)
        journal2=CoreSignedPackageJournal(
            authority=authority2,verifier=verifier2,
        )
        services2=CoreInvocationServiceRegistry(
            authority=authority2,scoped=ScopedPermissionBroker(broker2),
        )
        old_adapter=self.adapter
        self.adapter=old_adapter.__class__(
            contacts=ContactStore(
                self.folder/"contacts.sqlite",
                broker=broker2,authority_required=True,
            ),
            authority=authority2,scoped=services2._scoped,
            registry=self.registry,
            runner=RunnerMultiServiceClient(
                self.runner_path,expected_runner_uid=os.getuid(),
            ),
            services=services2,runner_generation=1,
            host_session_for=lambda caller:self.session,
            actor_may_read=lambda caller,resource,slot:
                caller==A and resource=="contact_1" and slot in (0,1),
            actor_may_dispatch=lambda caller,entry,surface,resource:
                caller==A and resource=="contact_1",
        )
        fresh=CoreDurableSignedWasmInstaller(
            installer=CoreSignedWasmInstaller(
                verifier=verifier2,launcher=self.launcher,
                authority=authority2,catalog=self.adapter.catalog,
            ),
            journal=journal2,
        )
        restarted=fresh.recover_active_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
            actor="alice",user_confirmed=True,
        )
        self.installed=restarted
        self.assertIs(
            restarted.runner._authorization_catalog,self.adapter.catalog,
        )
        self.assertIs(
            restarted.runner._authorization_contract,restarted.contract,
        )
        self.assertIsNot(restarted.runner,old_session)
        self.assertTrue(old_session._revoked.is_set())
        self.assertFalse(restarted.runner._revoked.is_set())
        # PID numeric reuse is legal on Linux. Exact current Core
        # generation/catalog and a fresh per-process lease, not an
        # assumption of never-recycled PID values, is the security proof.
        self.adapter._runner=restarted.runner.client()
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        self.assertEqual(services2._leases,{})

    async def test_real_crash_during_unsigned_package_install_cannot_activate(self):
        invalid=signed_bundle(
            self.private,self.component,tamper=self.component+b"x",
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.install(invalid)
        self.assertFalse(self.authority.is_active_installation(
            self.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.adapter.catalog.pinned_count_by_host(),0)

    async def test_real_publisher_revocation_cancels_recovery_after_restart(self):
        self.install()
        self.installed.runner.stop()
        second=DurablePublisherTrustStore(self.folder/"trusted-publishers.sqlite")
        second.revoke_by_host(
            publisher_id=PUBLISHER,key_id=self.key_id,
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.installer.recover_active_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
                actor="alice",user_confirmed=True,
            )
        with self.assertRaises(SurfaceDenied):
            self.adapter.catalog.assert_current(self.installed.contract)


if __name__=="__main__":
    unittest.main()
