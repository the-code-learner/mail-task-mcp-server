"""Real migrated Stored Files through Core session, actor ACL and scoped grant.

Original v9 FileStore DB, Blob and SHA are real; the signed-plugin caller
identity is ONLY a host-built dev fixture and no Runner is launched.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.plugin_authority_ledger_v10 import CoreAuthorityLedger
from postmaster.plugin_core_origin_gate_v10 import (
    CoreV10OriginGate,CoreV10OriginDenied,CoreV10CandidateEvidence,
)
from postmaster.plugin_core_migrated_files_v10 import (
    CoreMigratedFileReadService,CoreMigratedFileDenied,
)
from postmaster.plugin_permissions_v10 import (
    PermissionBroker,PermissionRequest,PluginPermissionDenied,
)
from postmaster.plugin_scoped_permissions_v10 import (
    ScopedPermissionBroker,ScopedInstallation,
)
from postmaster.plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)


@unittest.skipIf(not hasattr(os,"getuid") or os.getuid()==0,
                 "real original v9 migration requires unprivileged CI UID")
class MigratedRealFilesCoreBrokeredRead(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.prepare_all()
        self.fixture=fixture
        self.gate=CoreV10OriginGate()
        self.admitted=self.gate.assess_upgrade_by_host(
            staged=fixture.stage,original_backup=fixture.original.backup,
            pinned_manifest_sha256=fixture.original.pin,
            original_environment=fixture.old_env,
            candidate_environment=fixture.new_env,
            rollback_rehearsal=fixture.rollback,
            runtime_uid=os.getuid(),
        )
        # New Core authority DB is NOT the old v9 file/account/scheduler DB.
        self.broker=PermissionBroker(fixture.original.root/"fresh-v10-core-broker.sqlite")
        self.authority=CoreAuthorityLedger(self.broker)
        self.scoped=ScopedPermissionBroker(self.broker)
        self.caller=TrustedCaller("original-owner","original-project")
        self.artifact=VerifiedArtifact(
            "com.postmaster.files","inst_realFiles123","a"*64
        )
        self.install=ScopedInstallation.from_host(
            self.caller.tenant_id,self.artifact,1,
        )
        self.authority.activate_installation_by_host(
            self.artifact,tenant_id=self.caller.tenant_id,generation=1,
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        self.session=self.authority.start_session_by_host(
            self.caller,ttl_seconds=3600,
            authenticated_actor=self.caller.principal_id,verified_login=True,
        )
        self.file_id="original-file-id-preserved"
        self.alias=CoreMigratedFileReadService.resource_alias_for_host(
            self.file_id
        )
        self.service=CoreMigratedFileReadService(
            gate=self.gate,evidence=self.admitted,broker=self.broker,
            authority=self.authority,scoped=self.scoped,
        )

    def _approve(self):
        self.authority.set_actor_access_by_host(
            self.caller,resource_id=self.alias,capability="files.shared.read",
            allowed=True,authorized_actor=self.caller.principal_id,
            user_confirmed=True,
        )
        return self.scoped.grant_by_host(
            self.install,PermissionRequest("files.shared","read"),
            scope="selected",allowed_resources=(self.alias,),
            visibility="none",
            authorized_actor=self.caller.principal_id,
            user_confirmed=True,approver=self.caller,
        )

    def _read(self,**changes):
        kwargs={
            "caller":self.caller,
            "host_session_id":self.session,
            "artifact":self.artifact,"installation":self.install,
            "file_id":self.file_id,
        }
        kwargs.update(changes)
        return self.service.read_by_host(**kwargs)

    def test_exact_original_file_after_independent_core_session_and_explicit_grant(self):
        with self.assertRaises(PermissionError):
            self._read()
        grant=self._approve()
        self.assertGreater(grant,0)
        metadata,contents=self._read()
        self.assertEqual(contents,b"customer original file\x00\xff")
        self.assertEqual(metadata.file_id,self.file_id)
        self.assertEqual(metadata.project_group,"original-project")
        self.assertEqual(metadata.filename,"proof.bin")
        self.assertEqual(metadata.sha256,self.fixture.original.digest)
        self.assertEqual(metadata.size_bytes,len(contents))
        self.assertNotIn(str(self.fixture.original.data),repr(metadata))
        self.assertFalse(self.admitted.arbitrary_plugin_execution_authorized)

    def test_grant_without_actor_acl_cannot_read_original_file(self):
        self.scoped.grant_by_host(
            self.install,PermissionRequest("files.shared","read"),
            scope="selected",allowed_resources=(self.alias,),
            visibility="none",authorized_actor=self.caller.principal_id,
            user_confirmed=True,approver=self.caller,
        )
        with self.assertRaises(PermissionError):
            self._read()

    def test_actor_acl_without_plugin_specific_grant_denies_data(self):
        self.authority.set_actor_access_by_host(
            self.caller,resource_id=self.alias,capability="files.shared.read",
            allowed=True,authorized_actor=self.caller.principal_id,
            user_confirmed=True,
        )
        with self.assertRaises(PermissionError):
            self._read()

    def test_original_project_groups_and_unknown_files_are_never_visible(self):
        self._approve()
        with self.assertRaises(PermissionError):
            self._read(file_id="file-other-project")
        other=TrustedCaller(self.caller.principal_id,"another-project")
        with self.assertRaises(PermissionError):
            self._read(caller=other)
        # Same original byte-level file can exist in only its original
        # project group: changing the Core subject cannot transfer it.
        with self.broker._connect() as db:
            db.execute("SELECT COUNT(*) FROM v10_core_sessions")
        self.assertTrue(self._read()[0].project_group=="original-project")

    def test_original_blob_byte_tamper_detected_after_acl_and_grant(self):
        self._approve()
        digest=self.fixture.original.digest
        blob=self.fixture.stage/"data"/"files"/"blobs"/digest[:2]/digest[2:]
        blob.write_bytes(b"malicious changed content")
        with self.assertRaises(CoreMigratedFileDenied):
            self._read()

    def test_revocation_and_session_logout_fence_real_file_access(self):
        grant=self._approve()
        self.assertEqual(self._read()[0].file_id,self.file_id)
        self.scoped.revoke_by_host(
            self.install,grant,authorized_actor=self.caller.principal_id,
            user_confirmed=True,approver=self.caller,
        )
        with self.assertRaises(PermissionError):
            self._read()
        self._approve()
        self.assertEqual(self._read()[0].file_id,self.file_id)
        self.authority.revoke_session_by_host(
            self.session,authorized_actor=self.caller.principal_id,
            user_confirmed=True,
        )
        with self.assertRaises(PermissionError):
            self._read()

    def test_current_gate_identity_not_forgeable_by_equivalent_dataclass(self):
        self._approve()
        forged=CoreV10CandidateEvidence(
            **{
                name:getattr(self.admitted,name)
                for name in (
                    "installation_origin","staged_root","runtime_uid",
                    "original_manifest_sha256","original_v9_restore_verified",
                    "preserved_email_jobs",
                )
            }
        )
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assert_current_candidate_by_host(forged)
        with self.assertRaises(CoreV10OriginDenied):
            CoreMigratedFileReadService(
                gate=self.gate,evidence=forged,
                broker=self.broker,authority=self.authority,scoped=self.scoped,
            )

    def test_arbitrary_file_id_does_not_become_a_filesystem_path(self):
        self._approve()
        self.assertTrue(self.alias.startswith("file_"))
        for raw in ("../../etc/passwd","/data/mail_accounts.key","0"*256,""):
            with self.subTest(raw=raw):
                with self.assertRaises(PermissionError):
                    self._read(file_id=raw)
        # Legacy FileStore permits UUID-style identifiers starting with
        # digits: alias is letter-leading, exact and deterministic.
        self.assertTrue(
            CoreMigratedFileReadService.resource_alias_for_host(
                "4a2dc3eb-8e89-4bb9-9999-000000000001"
            ).startswith("file_")
        )

    def test_reassessment_denial_retires_prior_evidence(self):
        self._approve()
        self.assertEqual(self._read()[0].file_id,self.file_id)
        with self.assertRaises(CoreV10OriginDenied):
            self.gate.assess_upgrade_by_host(
                staged=self.fixture.stage,
                original_backup=self.fixture.original.backup,
                pinned_manifest_sha256="b"*64,
                original_environment=self.fixture.old_env,
                candidate_environment=self.fixture.new_env,
                rollback_rehearsal=self.fixture.rollback,
                runtime_uid=os.getuid(),
            )
        with self.assertRaises(CoreV10OriginDenied):
            self._read()


if __name__=="__main__":
    unittest.main()
