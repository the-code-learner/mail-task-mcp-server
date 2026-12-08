"""Real signed WASM upgrade, new generation, atomic grant revoke and rollback.

No long-lived fixture keys: Ed25519 keys are generated during every test.
This dev suite uses actual Rust/Wasmtime subprocesses, Linux SO_PEERCRED
and synthetic Core SQLite contacts. It never uses live mail/Core data.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import resource
import subprocess
import unittest
import asyncio

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_v10_signed_external_wasm_installer import (
    PublisherFixture, REAL_RUNNER, PLUGIN, PUBLISHER, INSTALL,
    signed_bundle, A,
)
from test_v10_durable_signed_plugin_lifecycle import (
    RealDurableSignedInstallerTests,
)
from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_wit_import_catalog_v10 import contact_fixture_manifest
from postmaster.plugin_extension_surfaces_v10 import (
    Contribution, SurfaceDenied,
)
from postmaster.plugin_runner_ipc_v10 import RunnerIPCRejected
from postmaster.plugin_scoped_permissions_v10 import ScopedInstallation
from postmaster.plugin_permissions_v10 import PermissionRequest
from postmaster.plugin_signed_upgrade_coordinator_v10 import (
    CoreSignedUpgradeCoordinator,
)
from postmaster.plugin_signed_wasm_package_v10 import SignedWasmPackageDenied
from postmaster.plugin_signed_runner_supervisor_v10 import (
    CoreSignedRunnerSupervisor,
)
from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact


def changed_component(component: bytes) -> bytes:
    # A *valid* Wasm Component Model custom section changes SHA but
    # preserves imports and exports. The new external Rust Runner must
    # actually compile and run these differently signed bytes.
    return component + b"\x00\x0c\x0bversion_two"


@unittest.skipUnless(
    REAL_RUNNER, "nonroot Linux and real compiled Rust Wasmtime Runner required",
)
class RealSignedUpgradeAndRollbackTests(PublisherFixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await RealDurableSignedInstallerTests.asyncSetUp(self)
        self.installed=RealDurableSignedInstallerTests.install(
            self,connections=8,
        )
        self.old=self.installed
        self.upgrader=CoreSignedUpgradeCoordinator(durable=self.installer)
        self.v2_component=changed_component(self.component)
        self.v2=signed_bundle(
            self.private,self.v2_component,
            manifest_changes={"plugin_version":"1.0.1"},
        )

    async def asyncTearDown(self):
        await RealDurableSignedInstallerTests.asyncTearDown(self)

    async def evaluate(self):
        return await RealDurableSignedInstallerTests.evaluate(self)

    def grant(self,operation: str, *,generation: int|None=None):
        gen=self.installed.generation if generation is None else generation
        return self.scoped.grant_by_host(
            ScopedInstallation.from_host("tenant-a",self.installed.artifact,gen),
            PermissionRequest("contacts",operation),
            scope="selected",visibility="full",
            allowed_resources=("contact_1",),
            authorized_actor="alice",approver=A,user_confirmed=True,
        )

    def bind_new_runtime(self,current):
        self.installed=current
        self.artifact=current.artifact
        self.registry._install_active=lambda entry: (
            self.authority.is_active_installation(
                entry.identity,tenant_id=entry.tenant_id,
                generation=current.generation,
            )
        )
        self.registry.install(
            current.artifact,
            [Contribution("on_service","contacts.service.lookup",1)],
            tenant_id="tenant-a",
        )
        self.adapter._generation=current.generation
        self.adapter._runner=current.runner.client()

    def upgrade(self,package=None,*,allow_signer_rotation=False):
        new=self.upgrader.upgrade_by_host(
            current=self.installed,
            package=self.v2 if package is None else package,
            actor="alice",user_confirmed=True,
            allow_signer_rotation=allow_signer_rotation,
            connections=8,
        )
        self.bind_new_runtime(new)
        return new

    async def test_real_signed_binary_sha_and_generation_change_without_old_grants(self):
        self.grant("list_full")
        self.grant("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        old=self.installed
        old_previously_approved_client=old.runner.client()
        upgraded=self.upgrade()
        self.assertTrue(old.runner._revoked.is_set())
        self.assertIs(
            upgraded.runner._authorization_contract,upgraded.contract,
        )
        self.assertEqual(
            upgraded.runner.original_core_pid,os.getpid(),
        )
        # Original generation-1 IPC handle must not disclose ANY Core
        # data after the atomic generation-2 transition, even if the
        # same signed WIT contract and owner ID remain valid.
        with self.assertRaises(SurfaceDenied):
            old_previously_approved_client.invoke_versioned(
                old.artifact,runner_generation=old.generation,
                invocation_id="e"*32,
                abi=old.contract.manifest.abi,
                manifest_sha256=old.contract.digest,
                read_slot=lambda slot: self.fail(
                    "old signed generation IPC leaked original Core data",
                ),
            )
        self.assertNotEqual(upgraded.artifact.artifact_sha256,
                            old.artifact.artifact_sha256)
        self.assertEqual(upgraded.generation,2)
        self.assertIsNotNone(upgraded.runner.process.pid)
        self.assertNotEqual(upgraded.runner.process.pid,old.runner.process.pid)
        self.assertTrue(self.authority.is_active_installation(
            upgraded.artifact,tenant_id="tenant-a",generation=2,
        ))
        self.assertFalse(self.authority.is_active_installation(
            old.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(old.runner.process.poll() is None,False)
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).generation,2)
        self.assertEqual(self.journal.load_active_verified_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        )[1].component_bytes,self.v2_component)
        # Old grant IDs are *not* inherited by the new signed generation.
        with self.assertRaises(PermissionError):
            await self.evaluate()
        self.grant("list_full")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.grant("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        self.assertEqual(self.contacts.outbox_for(A),[])
        self.assertEqual(self.services._leases,{})

    async def test_real_rollback_creates_generation_three_not_reused_grants(self):
        self.grant("list_full")
        self.grant("priority_view")
        first=self.installed
        self.upgrade()
        self.grant("list_full")
        self.grant("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        second=self.installed
        rolled=self.upgrader.rollback_by_host(
            current=second,target_generation=1,
            actor="alice",user_confirmed=True,connections=8,
        )
        self.bind_new_runtime(rolled)
        self.assertEqual(rolled.generation,3)
        self.assertEqual(rolled.artifact.artifact_sha256,
                         first.artifact.artifact_sha256)
        self.assertFalse(self.authority.is_active_installation(
            second.artifact,tenant_id="tenant-a",generation=2,
        ))
        self.assertEqual(
            [x["generation"] for x in self.upgrader.historical_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )],
            [2,1],
        )
        with self.assertRaises(PermissionError):
            await self.evaluate()
        self.grant("list_full")
        self.grant("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        self.assertEqual(self.services._leases,{})

    async def test_signed_downgrade_and_version_replay_denied_without_explicit_rollback(self):
        old=self.installed
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.upgrade_by_host(
                current=old,package=self.package,
                actor="alice",user_confirmed=True,
            )
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.upgrade_by_host(
                current=old,package=self.v2,
                actor="alice",user_confirmed=False,
            )
        self.assertTrue(self.authority.is_active_installation(
            old.artifact,tenant_id="tenant-a",generation=1,
        ))

    async def test_rollback_flag_cannot_install_unrecorded_lower_signed_version(self):
        self.upgrade()
        # A publisher can sign a different lower-version binary, but the
        # Core must not treat it as an approved historical rollback target.
        arbitrary=signed_bundle(
            self.private,self.v2_component,
            manifest_changes={"plugin_version":"0.9.9"},
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.upgrade_by_host(
                current=self.installed,package=arbitrary,
                actor="alice",user_confirmed=True,rollback=True,
            )
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).generation,2)
        self.assertTrue(self.authority.is_active_installation(
            self.installed.artifact,tenant_id="tenant-a",generation=2,
        ))

    async def test_validly_signed_but_wrong_wit_binary_fails_without_losing_old(self):
        bad=signed_bundle(
            self.private,b"\x00asm\x0d\x00\x01\x00",
            manifest_changes={"plugin_version":"1.0.1"},
        )
        old=self.installed
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.upgrade_by_host(
                current=old,package=bad,
                actor="alice",user_confirmed=True,
            )
        self.assertTrue(self.authority.is_active_installation(
            old.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).status,"active")
        self.assertEqual(len(self.upgrader.historical_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        )),0)
        self.assertIsNone(old.runner.process.poll())

    async def test_injected_mid_commit_sql_failure_rolls_back_authority_and_old_grants(self):
        # This is the core security invariant: even a DB failure AFTER
        # grant revocation and authority UPDATE must roll the entire commit
        # back, preserving the old signed installation and both grants.
        self.grant("list_full")
        self.grant("priority_view")
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        old=self.installed
        with self.broker._lock,self.broker._connect() as db:
            db.execute("""
                CREATE TRIGGER v10_test_fail_bundle_swap
                BEFORE UPDATE ON v10_signed_packages
                WHEN NEW.generation>OLD.generation
                BEGIN SELECT RAISE(FAIL, 'injected signed cutover failure'); END
            """)
        try:
            with self.assertRaises(Exception):
                self.upgrader.upgrade_by_host(
                    current=old,package=self.v2,
                    actor="alice",user_confirmed=True,connections=8,
                )
        finally:
            with self.broker._lock,self.broker._connect() as db:
                db.execute("DROP TRIGGER IF EXISTS v10_test_fail_bundle_swap")
        self.assertTrue(self.authority.is_active_installation(
            old.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).generation,1)
        self.assertEqual(len(self.upgrader.historical_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        )),0)
        self.assertIsNone(old.runner.process.poll())
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        self.assertEqual(self.services._leases,{})

    async def test_staged_crash_never_changes_old_plugin_or_its_grants(self):
        self.grant("list_full")
        self.grant("priority_view")
        old=self.installed
        ticket,new=self.upgrader.stage_by_host(
            current=old,package=self.v2,
            actor="alice",user_confirmed=True,
        )
        self.assertEqual(ticket.new_generation,2)
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).generation,1)
        self.assertTrue(self.authority.is_active_installation(
            old.artifact,tenant_id="tenant-a",generation=1,
        ))
        with self.assertRaises(Exception):
            self.upgrader.stage_by_host(
                current=old,package=self.v2,
                actor="alice",user_confirmed=True,
            )
        self.assertTrue(self.upgrader.fail_stage_by_host(
            ticket,actor="alice",user_confirmed=True,
        ))
        self.assertEqual((await self.evaluate()).proposed_scalar,134)
        self.assertEqual(len(self.upgrader.historical_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        )),0)

    async def test_reusing_stale_old_installation_cannot_activate_a_second_update(self):
        old=self.installed
        self.upgrade()
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.upgrade_by_host(
                current=old,package=self.v2,
                actor="alice",user_confirmed=True,
            )
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).generation,2)

    async def test_old_signing_key_and_cross_publisher_upgrades_denied(self):
        other=Ed25519PrivateKey.generate()
        foreign=signed_bundle(
            other,self.v2_component,
            manifest_changes={"plugin_version":"1.0.1"},
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.upgrade_by_host(
                current=self.installed,package=foreign,
                actor="alice",user_confirmed=True,
            )
        # Newly explicitly trusted second key still does not silently
        # rotate the publisher's key without separate host approval.
        new_key=other.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.trust.trust_by_host(
            publisher_id=PUBLISHER,public_key=new_key,
            allowed_plugins=(PLUGIN,),
            authorized_actor="alice",user_confirmed=True,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.upgrade_by_host(
                current=self.installed,package=foreign,
                actor="alice",user_confirmed=True,
            )

    async def test_new_signer_revoked_between_stage_and_commit_preserves_old(self):
        other=Ed25519PrivateKey.generate()
        new_key=other.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        new_key_id=self.trust.trust_by_host(
            publisher_id=PUBLISHER,public_key=new_key,
            allowed_plugins=(PLUGIN,),
            authorized_actor="alice",user_confirmed=True,
        )
        signed=signed_bundle(
            other,self.v2_component,
            manifest_changes={"plugin_version":"1.0.1"},
        )
        ticket,new=self.upgrader.stage_by_host(
            current=self.installed,package=signed,
            actor="alice",user_confirmed=True,
            allow_signer_rotation=True,
        )
        self.trust.revoke_by_host(
            publisher_id=PUBLISHER,key_id=new_key_id,
            authorized_actor="alice",user_confirmed=True,
        )
        old=self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        )
        with self.assertRaises(SignedWasmPackageDenied):
            self.upgrader.commit_by_host(
                ticket=ticket,old=old,new=new,
                actor="alice",user_confirmed=True,
            )
        self.assertTrue(self.authority.is_active_installation(
            self.installed.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ),old)
        self.upgrader.fail_stage_by_host(
            ticket,actor="alice",user_confirmed=True,
        )

    async def test_real_child_has_kernel_hard_limits_and_no_new_privileges(self):
        proc=self.installed.runner.process
        self.assertIsNone(proc.poll())
        max_as=resource.prlimit(proc.pid,resource.RLIMIT_AS)
        max_cpu=resource.prlimit(proc.pid,resource.RLIMIT_CPU)
        max_fds=resource.prlimit(proc.pid,resource.RLIMIT_NOFILE)
        self.assertLessEqual(max_as[0],4*1024*1024*1024)
        self.assertLessEqual(max_cpu[0],30)
        self.assertLessEqual(max_fds[0],64)
        status=Path(f"/proc/{proc.pid}/status").read_text()
        self.assertIn("NoNewPrivs:\t1",status)
        self.assertIn("Seccomp:\t2",status)
        self.assertRegex(status,r"(?m)^Seccomp_filters:\s*[1-9][0-9]*$")

    async def test_real_crashed_worker_disables_exact_core_install_and_audits(self):
        supervisor=CoreSignedRunnerSupervisor(
            authority=self.authority,catalog=self.adapter.catalog,
            journal=self.journal,
        )
        supervisor.attach_by_host(self.installed)
        self.assertTrue(supervisor.poll_by_host(self.installed))
        proc=self.installed.runner.process
        proc.kill()
        proc.wait(timeout=5)
        self.assertFalse(supervisor.poll_by_host(self.installed))
        self.assertFalse(self.authority.is_active_installation(
            self.installed.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).status,"disabled")
        self.assertEqual(
            self.journal.audit_by_host(
                tenant_id="tenant-a",installation_id=INSTALL,
            )[0]["event"],"worker_failed",
        )
        with self.assertRaises(SurfaceDenied):
            self.adapter.catalog.assert_current(self.installed.contract)

    async def test_retired_old_worker_cannot_disable_newer_signed_generation(self):
        supervisor=CoreSignedRunnerSupervisor(
            authority=self.authority,catalog=self.adapter.catalog,
            journal=self.journal,
        )
        supervisor.attach_by_host(self.installed)
        old=self.installed
        upgraded=self.upgrade()
        self.assertFalse(supervisor.poll_by_host(old))
        self.assertTrue(self.authority.is_active_installation(
            upgraded.artifact,tenant_id="tenant-a",generation=2,
        ))
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).status,"active")

    async def test_supervisor_does_not_treat_normal_missing_grant_as_worker_crash(self):
        supervisor=CoreSignedRunnerSupervisor(
            authority=self.authority,catalog=self.adapter.catalog,
            journal=self.journal,
        )
        supervisor.attach_by_host(self.installed)
        self.adapter._runner=supervisor.client_for_host(self.installed)
        self.grant("list_full")
        with self.assertRaises(SurfaceDenied):
            await self.evaluate()
        self.assertTrue(supervisor.poll_by_host(self.installed))
        self.assertTrue(self.authority.is_active_installation(
            self.installed.artifact,tenant_id="tenant-a",generation=1,
        ))
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).status,"active")

    async def test_supervisor_fails_closed_on_corrupt_or_unexpected_transport(self):
        supervisor=CoreSignedRunnerSupervisor(
            authority=self.authority,catalog=self.adapter.catalog,
            journal=self.journal,
        )
        supervisor.attach_by_host(self.installed)
        client=supervisor.client_for_host(self.installed)
        self.assertIsNotNone(client)
        self.installed.runner.process.kill()
        self.installed.runner.process.wait(timeout=5)
        with self.assertRaises(RunnerIPCRejected):
            client.invoke_versioned(
                self.installed.artifact,
                runner_generation=1,
                invocation_id="a"*32,
                abi="postmaster:core-services/scalar-services@0.1.0",
                manifest_sha256=contact_fixture_manifest().digest,
                read_slot=lambda slot:0,
            )
        self.assertFalse(self.authority.is_active_installation(
            self.installed.artifact,tenant_id="tenant-a",generation=1,
        ))



    async def test_exact_generation_sql_disable_fence_survives_same_digest_rollback(self):
        # A previous generation can have exactly the SAME WASM SHA after a
        # signed rollback. Checking only the SHA can disable the new worker.
        self.upgrade()
        rolled=self.upgrader.rollback_by_host(
            current=self.installed,target_generation=1,
            actor="alice",user_confirmed=True,connections=8,
        )
        self.bind_new_runtime(rolled)
        self.assertEqual(rolled.generation,3)
        with self.assertRaises(Exception):
            self.authority.disable_installation_by_host(
                rolled.artifact,tenant_id="tenant-a",
                authorized_actor="host-runner-supervisor",
                user_confirmed=True,expected_generation=1,
            )
        self.assertTrue(self.authority.is_active_installation(
            rolled.artifact,tenant_id="tenant-a",generation=3,
        ))
        self.assertEqual(self.journal.current_by_host(
            tenant_id="tenant-a",installation_id=INSTALL,
        ).status,"active")
        # A correctly fenced disable of the current gen still works.
        self.authority.disable_installation_by_host(
            rolled.artifact,tenant_id="tenant-a",
            authorized_actor="host-runner-supervisor",
            user_confirmed=True,expected_generation=3,
        )
        self.assertFalse(self.authority.is_active_installation(
            rolled.artifact,tenant_id="tenant-a",generation=3,
        ))

    async def test_opt_in_watchdog_detects_crash_without_restarting_or_granting(self):
        from postmaster.plugin_signed_runner_watchdog_v10 import (
            CoreSignedRunnerWatchdog,
        )
        watcher=CoreSignedRunnerWatchdog(supervisor=CoreSignedRunnerSupervisor(
            authority=self.authority,catalog=self.adapter.catalog,
            journal=self.journal,
        ),interval_seconds=0.1)
        with self.assertRaises(SignedWasmPackageDenied):
            watcher.enroll_by_host(self.installed,
                authorized_actor="alice",user_confirmed=False)
        watcher.enroll_by_host(self.installed,
            authorized_actor="alice",user_confirmed=True)
        self.assertEqual(watcher.status_by_host()[0].state,"watching")
        self.assertEqual(watcher.status_by_host()[0].checks,0)
        watcher.poll_once_by_host()
        self.assertEqual(watcher.status_by_host()[0].checks,1)
        watcher.start_by_host(authorized_actor="alice",user_confirmed=True)
        try:
            self.installed.runner.process.kill()
            self.installed.runner.process.wait(timeout=5)
            import time
            deadline=time.monotonic()+3
            while time.monotonic()<deadline and watcher.status_by_host()[0].state=="watching":
                await asyncio.sleep(0.05)
            self.assertEqual(watcher.status_by_host()[0].state,"quarantined")
            self.assertFalse(self.authority.is_active_installation(
                self.installed.artifact,tenant_id="tenant-a",generation=1))
            self.assertEqual(self.journal.current_by_host(
                tenant_id="tenant-a",installation_id=INSTALL).status,"disabled")
            self.assertFalse(watcher.unenroll_by_host(self.installed))
        finally:
            watcher.stop_by_host()
        self.assertEqual(self.services._leases,{})

    async def test_watchdog_stop_does_not_stop_healthy_worker(self):
        from postmaster.plugin_signed_runner_watchdog_v10 import (
            CoreSignedRunnerWatchdog,
        )
        watcher=CoreSignedRunnerWatchdog(supervisor=CoreSignedRunnerSupervisor(
            authority=self.authority,catalog=self.adapter.catalog,
            journal=self.journal,
        ),interval_seconds=0.1)
        watcher.enroll_by_host(self.installed,
            authorized_actor="alice",user_confirmed=True)
        watcher.start_by_host(authorized_actor="alice",user_confirmed=True)
        watcher.stop_by_host()
        self.assertIsNone(self.installed.runner.process.poll())
        self.assertTrue(self.authority.is_active_installation(
            self.installed.artifact,tenant_id="tenant-a",generation=1))
        self.assertEqual(watcher.status_by_host()[0].state,"watching")


if __name__=="__main__":
    unittest.main()
