"""Actual immutable source-built image: owner-pinned fresh install without CI identity."""
import hashlib
import json
import os
import subprocess
import sys
import unittest

from postmaster.core_v10_signed_release_feed import (
    OriginalV10SignedFeedOwnerPolicy,
    make_original_v10_canonical_manifest_for_offline_fixtures,
)
from test_v10_actual_exported_oci_original_operator import (
    RealExportedSourceImageOriginalV9OperatorTests,
)
from test_v10_actual_operator_intent_cli import RealOwnerPrivateOriginalInstallCLITests

_ENTRY="/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"
_REPO="ghcr.io/the-code-learner/postmaster-v10"


class RealOwnerOfflineFreshLabTests(unittest.TestCase):
    def setUp(self):
        for k in ("GITHUB_ACTIONS","GITHUB_RUN_ID","RUNNER_OS","POSTMASTER_V10_OPERATOR_CI_ONLY"):
            self.assertNotIn(k,os.environ)
        f=self.exported=RealExportedSourceImageOriginalV9OperatorTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        c=self.cli=RealOwnerPrivateOriginalInstallCLITests()
        self.addCleanup(c.doCleanups)
        c.setUp()

    def material(self,mode):
        f,c=self.exported,self.cli
        args=f._args(mode)
        preview=args["preview_parameters"]
        policy=OriginalV10SignedFeedOwnerPolicy(
            public_ed25519_key=f.fixture.tar.policy.public_ed25519_key,
            source_repository="the-code-learner/mail-task-mcp-server",
            image_repository=_REPO,channel="beta",sequence_floor=0)
        raw=make_original_v10_canonical_manifest_for_offline_fixtures(
            version="v10.0.0-beta.1",channel="beta",source_commit=f.source,
            sequence=1,image_repository=_REPO,oci_sha256=f.leaf,archive_sha256=f.sha)
        preview.update(owner_release_policy=policy,signed_release_manifest=raw,
                       detached_release_signature=f.signer.sign(raw))
        intent=c.construct_from_material(mode=mode,preview=preview,
            stage=args["offline_install_parameters"],planned=args["planned_new_volume_names"],
            compose=args["output_compose"],receipt=args["output_receipt"])
        c.write_intent(intent)
        self.args=args
        self.flags=["--intent-file",str(c.intent),"--trusted-release-public-key-file",str(c.trusted_key),
                    "--expected-intent-sha256",hashlib.sha256(c.intent.read_bytes()).hexdigest(),
                    "--expected-release-key-sha256",hashlib.sha256(c.trusted_key.read_bytes()).hexdigest(),
                    "--explicit-isolated-operator-lab"]

    def call(self,action,flags=None,env=None):
        return subprocess.run([sys.executable,_ENTRY,"--operator-offline-fresh-lab",
            "--action",action,*(self.flags if flags is None else flags)],
            env=env,capture_output=True,timeout=300,check=False)

    def deny(self,*args,**kwargs):
        r=self.call(*args,**kwargs)
        self.assertEqual(r.returncode,71)
        self.assertEqual(r.stdout,b"")
        self.assertFalse(self.args["output_compose"].exists())
        self.assertFalse(self.args["output_receipt"].exists())
        self.exported.fixture.base.assert_original_untouched()

    def test_REAL_fresh_owner_pins_assemble_and_readonly_verify_without_CI_flag(self):
        self.material("fresh")
        for action in ("assemble","verify"):
            r=self.call(action)
            self.assertEqual(r.returncode,0,r.stderr[:160])
            row=json.loads(r.stdout)
            self.assertEqual(row["kind"],"postmaster.v10.preproduction.explicit-owner-offline-fresh-lab.v1")
            self.assertEqual(row["action"],action)
            self.assertTrue(row["packaged_owner_runtime_image_bytes_verified"])
            self.assertTrue(row["operator_intent_and_release_key_pins_verified"])
            self.assertTrue(row["one_use_compose_receipt_verified"])
            for k in ("ci_identity_required_or_spoofed","original_v9_data_loaded","runtime_started",
                      "mail_replayed","production_ready","live_cutover_authorized"):
                self.assertFalse(row[k])
        before=self.args["output_receipt"].read_bytes()
        self.assertEqual(self.call("assemble").returncode,71)
        self.assertEqual(self.args["output_receipt"].read_bytes(),before)
        self.exported.fixture.base.assert_original_untouched()

    def test_REAL_fresh_wrong_independent_pins_or_ambient_CI_refused_before_stage(self):
        self.material("fresh")
        for option in ("--expected-intent-sha256","--expected-release-key-sha256"):
            flags=self.flags.copy()
            flags[flags.index(option)+1]="0"*64
            self.deny("assemble",flags=flags)
        self.deny("assemble",flags=self.flags[:-1])
        self.deny("assemble",env={**os.environ,"POSTMASTER_V10_OPERATOR_CI_ONLY":"1"})

    def test_REAL_upgrade_refused_before_any_original_stage(self):
        self.material("upgrade")
        self.deny("assemble")
