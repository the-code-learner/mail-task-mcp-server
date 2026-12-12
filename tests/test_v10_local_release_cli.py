"""Actual offline operator CLI: synthetic Ed25519 PEM, independent raw public key.

No v9 account/Portainer/registry access. CLI subprocess used only against
disposable owner-private tempfiles, never real signing material.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from test_v10_local_signed_release_publisher import (
    ActualIndependentV10LocalPublisherTests,
)
from v10_local_release_cli import (
    V10OfflineReleaseCLIDenied,run_offline_release_cli,
)


class ActualPrivateOperatorV10ReleaseCLITests(unittest.TestCase):
    def setUp(self):
        fixture=ActualIndependentV10LocalPublisherTests(
            "test_real_private_release_manifest_detached_signature_published_locally"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fx=fixture
        self.vault=fixture.root/"offline-signer-vault"
        self.vault.mkdir(mode=0o700)
        self.vault.chmod(0o700)
        self.key=self.vault/"signer.pem"
        self.key.write_bytes(fixture.signer.private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        self.key.chmod(0o600)
        self.pub=self.vault/"trusted-ed25519-public.raw"
        self.pub.write_bytes(fixture.pub)
        self.pub.chmod(0o600)

    def cli(self,action,*,signer=None,public=None,extra=()):
        args=[
            "--action",action,
            "--release-root",str(self.fx.feed),
            "--trusted-public-file",str(self.pub if public is None else public),
            "--archive",str(self.fx.archive),
            "--archive-sha256",self.fx.archive_sha,
            "--image-repository",self.fx.repo,
            "--source-commit",self.fx.source_commit,
            "--channel","stable",
            *extra,
        ]
        if action=="publish":
            args.extend([
                "--signer-private-pem",str(self.key if signer is None else signer),
                "--oci-manifest-sha256",self.fx.oci_digest,
                "--version","v10.0.0","--sequence","1",
            ])
        return args

    def publish(self,*,signer=None,public=None,extra=("--explicit-offline-sign",)):
        return run_offline_release_cli(
            self.cli("publish",signer=signer,public=public,extra=extra)
        )

    def verify(self,*,extra=()):
        return run_offline_release_cli(self.cli("verify",extra=extra))

    def deny(self,args):
        with self.assertRaises(V10OfflineReleaseCLIDenied) as ctx:
            run_offline_release_cli(args)
        self.assertNotIn(str(self.fx.root),str(ctx.exception))
        self.assertNotIn("PRIVATE KEY",str(ctx.exception))

    def test_operator_cli_real_publish_and_public_only_verify(self):
        first=self.publish()
        self.assertTrue(first["local_signed_manifest_committed"])
        second=self.verify()
        self.assertTrue(second["trusted_public_ed25519_verified"])
        self.assertEqual(second["immutable_image_ref"],first["immutable_image_ref"])
        self.assertFalse(second["live_cutover_authorized"])
        self.assertFalse(second["production_ready"])

    def test_cli_true_subprocess_stdout_only_redacted_receipt(self):
        cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/
                               "scripts"/"v10_local_release_cli.py"),
             *self.cli("publish",extra=("--explicit-offline-sign",))]
        env={**os.environ,"PYTHONPATH":"scripts:src:tests",
             "PYTHONDONTWRITEBYTECODE":"1"}
        done=subprocess.run(cmd,cwd=Path(__file__).resolve().parents[1],
                            env=env,capture_output=True,text=True,timeout=30)
        self.assertEqual(done.returncode,0,done.stderr[:300])
        parsed=json.loads(done.stdout)
        self.assertTrue(parsed["local_signed_manifest_committed"])
        self.assertNotIn(str(self.key),done.stdout+done.stderr)
        self.assertNotIn("BEGIN PRIVATE KEY",done.stdout+done.stderr)
        self.assertTrue(self.verify()["trusted_public_ed25519_verified"])

    def test_refuse_missing_explicit_local_operator_sign_approval(self):
        self.deny(self.cli("publish",extra=()))
        self.assertEqual(list(self.fx.feed.iterdir()),[])

    def test_wrong_untrusted_signer_refused_even_when_public_key_valid(self):
        rogue=self.vault/"other.pem"
        rogue.write_bytes(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        rogue.chmod(0o600)
        self.deny(self.cli("publish",signer=rogue,
                           extra=("--explicit-offline-sign",)))
        self.assertFalse((self.fx.feed/"stable"/"current.json").exists())

    def test_world_readable_signer_pem_refused_without_any_key_output(self):
        self.key.chmod(0o644)
        self.deny(self.cli("publish",extra=("--explicit-offline-sign",)))

    def test_hardlinked_signer_pem_refused(self):
        os.link(self.key,self.vault/"alias.pem")
        self.deny(self.cli("publish",extra=("--explicit-offline-sign",)))

    def test_symlink_signer_pem_refused(self):
        other=self.vault/"safe.pem"
        self.key.rename(other)
        self.key.symlink_to(other)
        self.deny(self.cli("publish",extra=("--explicit-offline-sign",)))

    def test_private_signing_key_cannot_be_placed_inside_release_root(self):
        inside=self.fx.feed/"private-signer.pem"
        inside.write_bytes(self.key.read_bytes())
        inside.chmod(0o600)
        self.deny(self.cli("publish",signer=inside,
                           extra=("--explicit-offline-sign",)))

    def test_verify_mode_refuses_private_signing_key_or_publish_optin(self):
        self.publish()
        self.deny(self.cli("verify",extra=(
            "--signer-private-pem",str(self.key),
        )))
        self.deny(self.cli("verify",extra=("--explicit-offline-sign",)))

    def test_verifier_refuses_wrong_public_trust_anchor(self):
        self.publish()
        self.pub.write_bytes(Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw,serialization.PublicFormat.Raw,
        ))
        self.deny(self.cli("verify"))

    def test_signing_invalid_or_foreign_pem_refused(self):
        self.key.write_bytes(b"not-a-valid-private-key")
        self.deny(self.cli("publish",extra=("--explicit-offline-sign",)))


if __name__=="__main__":
    unittest.main()
