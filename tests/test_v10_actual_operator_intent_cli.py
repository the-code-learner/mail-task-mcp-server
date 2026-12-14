"""ACTUAL first-party one-use original v9 DATA+CODE through file-backed CLI.

These cases execute a separate operator process, not mocks of nine original
stores, rollback, SMTP held Core WAL, Ed25519 OCI TAR or Compose receipt.
They run only in source-built UID65532 no-network Core/Rust OCI, with the
operator source bind-mounted readonly; never access user v9/Portainer.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

from test_v10_actual_original_operator_single_handoff_bundle import (
    RealOriginalSingleSignedOperatorHandoffTests,
)

_SCRIPT = Path("/opt/postmaster/operator/v10_offline_handoff_cli.py")
_PREFIX = "postmaster.v10.preproduction.owner-file-backed-offline-handoff.v1"
_DENIAL = "v10 owner-file-backed offline handoff refused; no deployment"


class RealOwnerPrivateOriginalInstallCLITests(unittest.TestCase):
    def setUp(self):
        if (
            os.name != "posix" or os.geteuid() != 65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY") != "1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY") != "1"
            or not _SCRIPT.is_file()
            or {n for _, n in socket.if_nameindex()} != {"lo"}
        ):
            self.fail("real source-built UID65532 networkless offline OCI required")
        fixture = RealOriginalSingleSignedOperatorHandoffTests(
            "test_real_v9_nine_service_complete_upgrade_and_signed_OCI_to_one_YAML"
        )
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        d = tempfile.TemporaryDirectory(
            prefix="v10-one-owner-cli-intent-", dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.root.chmod(0o700)
        self.intent = self.root / "private-original-cli-intent.json"
        trust = tempfile.TemporaryDirectory(
            prefix="v10-pinned-external-owner-release-root-",dir="/tmp",
        )
        self.addCleanup(trust.cleanup)
        self.trust_root = Path(trust.name)
        self.trust_root.chmod(0o700)
        self.trusted_key = self.trust_root / "independent-ed25519-owner-pubkey"

    def file(self, name: str, data: bytes) -> str:
        path = self.root / name
        self.assertFalse(path.exists())
        path.write_bytes(data)
        path.chmod(0o600)
        return str(path)

    def jsonfile(self, name: str, obj: object) -> str:
        return self.file(
            name, json.dumps(obj, sort_keys=True, separators=(",",":")).encode(),
        )

    def construct(self, mode: str) -> dict:
        return self.construct_from_material(
            mode=mode,preview=self.fixture.preview(mode),
            stage=self.fixture.stage(mode),planned=self.fixture.new,
            compose=self.fixture.compose,receipt=self.fixture.receipt,
        )

    def construct_from_material(self,*,mode,preview,stage,planned,compose,receipt)->dict:
        """Serialize already completed original install for runtime CI."""
        policy = preview["owner_release_policy"]
        self.trusted_key.write_bytes(policy.public_ed25519_key)
        self.trusted_key.chmod(0o600)
        source = {
            "commit":preview["expected_source_commit"],
            "archive":str(preview["archive_path"]),
            "archive_sha256":preview["expected_archive_sha256"],
            "release_manifest_file":self.file(
                "release-manifest.json",preview["signed_release_manifest"],
            ),
            "release_signature_file":self.file(
                "release-manifest.ed25519",preview["detached_release_signature"],
            ),
            "release_public_key_file":self.file(
                "original-release-root.key.pub",policy.public_ed25519_key,
            ),
            "release_source_repository":policy.source_repository,
            "release_image_repository":policy.image_repository,
            "release_channel":policy.channel,
            "release_sequence_floor":policy.sequence_floor,
            "release_previous_version":policy.previous_version,
            "normalized_compose_file":self.file(
                "normalized-comp.json",preview["normalized_compose_json"],
            ),
            "operator_hmac_key_file":self.file(
                "operator-evidence.key",preview["host_evidence_key"],
            ),
            "planned_new_volume_names":planned,
        }
        installation = {
            "workspace":str(stage["workspace"]),
            "job_id":stage["job_id"],
            "candidate_environment_file":str(stage["candidate_environment"]),
            "admission_host_key_file":self.file(
                "staging-admission.key",stage["admission_host_key"],
            ),
        }
        for optional in ("scheduler_relative","reliability_relative"):
            if optional in stage:
                installation[optional] = stage[optional]
        if mode == "upgrade":
            source.update({
                "legacy_compose_project":preview["legacy_compose_project"],
                "original_volume_names":preview["original_volume_names"],
                "original_volume_inspection_file":self.jsonfile(
                    "docker-original-volumes.json",
                    preview["original_volume_inspection"],
                ),
            })
            installation.update({
                "original_backup":str(stage["original_backup"]),
                "old_environment_file":str(stage["old_environment"]),
                "pinned_manifest_sha256":stage["pinned_manifest_sha256"],
                "runtime_generation_sha256":stage["runtime_generation_sha256"],
                "no_send_host_key_file":self.file(
                    "held-original-mail.key",stage["no_send_host_key"],
                ),
                "adoption_host_key_file":self.file(
                    "explicit-ownership.key",stage["adoption_host_key"],
                ),
            })
        return {
            "schema":_PREFIX,
            "mode":mode,
            "source":source,
            "installation":installation,
            "outputs":{
                "compose":str(compose),
                "receipt":str(receipt),
            },
        }

    def write_intent(self, obj: dict) -> None:
        self.intent.write_bytes(
            json.dumps(obj,sort_keys=True,separators=(",",":")).encode(),
        )
        self.intent.chmod(0o600)

    def call(self, action: str, *, optin: bool = True, ci_env: bool = True) -> subprocess.CompletedProcess:
        argv = [
            sys.executable, str(_SCRIPT), "--intent-file", str(self.intent),
            "--trusted-release-public-key-file", str(self.trusted_key),
            "--action", action,
        ]
        if optin:
            argv.append("--explicit-preproduction-only")
        env = os.environ.copy()
        if ci_env:
            env["POSTMASTER_V10_OPERATOR_CI_ONLY"] = "1"
        else:
            env.pop("POSTMASTER_V10_OPERATOR_CI_ONLY",None)
        return subprocess.run(
            argv,capture_output=True,text=True,env=env,
            timeout=300,check=False,
        )

    def assert_ok(self, action: str, mode: str) -> dict:
        result = self.call(action)
        self.assertEqual(result.returncode,0,result.stderr[:150])
        self.assertEqual(result.stderr,"")
        self.assertEqual(len(result.stdout.splitlines()),1)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["kind"],_PREFIX)
        self.assertEqual(payload["action"],action)
        self.assertEqual(payload["mode"],mode)
        self.assertTrue(payload["one_use_compose_receipt_verified"])
        self.assertTrue(payload["original_first_party_transaction_verified"])
        self.assertTrue(payload["signed_source_and_real_oci_verified"])
        self.assertFalse(payload["runtime_started"])
        self.assertFalse(payload["mail_replayed"])
        self.assertFalse(payload["production_ready"])
        self.assertFalse(payload["live_cutover_authorized"])
        self.assertNotIn("hmac_sha256",result.stdout)
        self.assertNotIn(str(self.fixture.root),result.stdout)
        return payload

    def assert_denied(self, action: str = "assemble", *, optin:bool=True,
                      ci_env:bool=True) -> None:
        result = self.call(action,optin=optin,ci_env=ci_env)
        self.assertEqual(result.returncode,71)
        self.assertEqual(result.stdout,"")
        self.assertEqual(result.stderr.strip(),_DENIAL)
        self.assertNotIn(str(self.fixture.root),result.stderr)

    def test_complete_real_original_nine_service_upgrade_via_external_cli(self):
        self.write_intent(self.construct("upgrade"))
        self.assert_ok("assemble","upgrade")
        self.assert_ok("verify","upgrade")
        receipt = json.loads(self.fixture.receipt.read_bytes())
        self.assertTrue(receipt["original_v9_rollback_verified"])
        self.assertEqual(receipt["original_pending_mail_in_core_full_WAL_held"],1)
        self.fixture.base.assert_original_untouched()

    def test_complete_real_source_free_first_install_via_external_cli(self):
        self.write_intent(self.construct("fresh"))
        self.assert_ok("assemble","fresh")
        self.assert_ok("verify","fresh")
        receipt = json.loads(self.fixture.receipt.read_bytes())
        self.assertFalse(receipt["original_v9_rollback_verified"])
        self.assertEqual(receipt["original_pending_mail_in_core_full_WAL_held"],0)
        self.fixture.base.assert_original_untouched()

    def test_cli_replay_refused_without_destroying_one_use_receipt(self):
        self.write_intent(self.construct("upgrade"))
        self.assert_ok("assemble","upgrade")
        before = self.fixture.receipt.read_bytes()
        self.assert_denied()
        self.assertEqual(self.fixture.receipt.read_bytes(),before)
        self.assert_ok("verify","upgrade")
        self.fixture.base.assert_original_untouched()

    def test_validly_loaded_but_wrong_release_signature_denied_before_staging(self):
        intent = self.construct("upgrade")
        self.write_intent(intent)
        path = Path(intent["source"]["release_signature_file"])
        path.write_bytes(b"0"*64)
        self.assert_denied()
        self.assertFalse(self.fixture.compose.exists())
        self.assertFalse(self.fixture.receipt.exists())
        self.assertFalse((self.fixture.base.workspace/"one-handoff-upgrade").exists())
        self.fixture.base.assert_original_untouched()

    def test_external_release_trust_root_replacement_refused_before_stage(self):
        self.write_intent(self.construct("upgrade"))
        self.trusted_key.write_bytes(b"R"*32)
        self.assert_denied()
        self.assertFalse(self.fixture.compose.exists())
        self.assertFalse(self.fixture.receipt.exists())
        self.assertFalse(
            (self.fixture.base.workspace/"one-handoff-upgrade").exists()
        )
        self.fixture.base.assert_original_untouched()

    def test_missing_operator_optin_or_ci_context_never_stages_original(self):
        self.write_intent(self.construct("upgrade"))
        self.assert_denied(optin=False)
        self.assert_denied(ci_env=False)
        self.assertFalse(self.fixture.compose.exists())
        self.assertFalse(self.fixture.receipt.exists())
        self.fixture.base.assert_original_untouched()

    def test_nonprivate_operator_key_or_invalid_intent_schema_refused(self):
        intent = self.construct("upgrade")
        self.write_intent(intent)
        path = Path(intent["source"]["operator_hmac_key_file"])
        path.chmod(0o644)
        self.assert_denied()
        path.chmod(0o600)
        intent["unauthorized_activation"] = True
        self.write_intent(intent)
        self.assert_denied()
        self.assertFalse(self.fixture.compose.exists())
        self.assertFalse(self.fixture.receipt.exists())
        self.fixture.base.assert_original_untouched()

    def test_fresh_mixed_with_original_source_is_denied_before_stage(self):
        intent = self.construct("fresh")
        intent["installation"]["original_backup"] = str(self.fixture.base.backup)
        self.write_intent(intent)
        self.assert_denied()
        self.assertFalse(self.fixture.compose.exists())
        self.assertFalse(self.fixture.receipt.exists())
        self.assertFalse((self.fixture.base.workspace/"one-handoff-fresh").exists())
        self.fixture.base.assert_original_untouched()


if __name__ == "__main__":
    unittest.main()
