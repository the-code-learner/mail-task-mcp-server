"""Actual image ENTRYPOINT role routing, original offline controller fencing.

Run with real UID65532 and only localhost, no Docker socket, SMTP, IMAP,
v9 source mount, Portainer, internet or public release. The full original
source-backed staged DATA+CODE reverify remains separately mandatory in OCI.
"""
from __future__ import annotations

import argparse
from contextlib import redirect_stderr,redirect_stdout
from io import StringIO
import os
from pathlib import Path
import tempfile
import types
import sys
import re
import unittest
from unittest.mock import patch,Mock

import v10_candidate_runtime_entrypoint as role


class RuntimeRoleEntrypointTests(unittest.TestCase):
    def setUp(self):
        if os.name!="posix" or os.geteuid()!=65532:
            self.fail("source-built nonroot Linux UID65532 role checks required")
        d=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-offline-ci-role-",dir="/tmp",
        )
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.workspace=self.root
        self.keys=self.workspace/"operator-secrets"
        self.keys.mkdir(mode=0o700)
        env=tempfile.TemporaryDirectory(
            prefix="postmaster-v10-role-private-env-ci-",dir="/tmp",
        )
        self.addCleanup(env.cleanup)
        self.env_root=Path(env.name)
        os.chmod(self.env_root,0o700)
        self.candidate=self.env_root/"candidate-operator-env"
        self.candidate.write_bytes(b"candidate-not-production")
        os.chmod(self.candidate,0o600)
        self.secret=self._key("admission",b"A"*32)
        self.addCleanup(lambda:None)
        self.patcher=patch.object(role,"_ROOT",Path("/tmp"))
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        # In a source-only Linux UID65532 CI stage, the exact reviewed
        # original probe is copied alongside this test. Inside the
        # source-built OCI its pinned absolute /opt path remains in force.
        if not role._CI_PROBE.is_file():
            source=Path(__file__).resolve().parents[1]/"ci"/"v10_container_boot_probe.py"
            self.assertTrue(source.is_file())
            patcher=patch.object(role,"_CI_PROBE",source)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _key(self,name,value):
        f=self.keys/name
        f.write_bytes(value)
        f.chmod(0o600)
        return f

    def params(self,*,mode="fresh",action="stage",**extra):
        value={
            "operator_offline_role":action,
            "mode":mode,
            "workspace":self.workspace,
            "job_id":"signedone",
            "candidate_env":self.candidate,
            "admission_key_file":self.secret,
            "original_backup":None,
            "old_environment":None,
            "pinned_manifest_sha256":None,
            "no_send_key_file":None,
            "adoption_key_file":None,
            "runtime_generation_sha256":None,
        }
        value.update(extra)
        return argparse.Namespace(**value)

    def _full_args(self,*,mode="fresh",action="stage"):
        return [
            "--operator-offline-role",action,
            "--mode",mode,
            "--workspace",str(self.workspace),
            "--job-id","signedone",
            "--candidate-env",str(self.candidate),
            "--admission-key-file",str(self.secret),
            "--explicit-development-only",
        ]

    def test_exact_fresh_operator_secret_files_validate_without_v9_input(self):
        v=role._private_stage_parameters(self.params())
        self.assertEqual(v["workspace"],self.workspace)
        self.assertEqual(v["candidate_environment"],self.candidate)
        self.assertEqual(v["mode"],"fresh")
        self.assertEqual(v["admission_host_key"],b"A"*32)
        self.assertNotIn("original_backup",v)
        self.assertNotIn("no_send_host_key",v)

    def test_upgrade_explicit_original_snapshot_keys_and_new_workspace_only(self):
        backup=self.env_root/"immutable-backup"
        backup.mkdir(mode=0o700)
        old=self.env_root/"old-operator-env"
        old.write_bytes(b"old")
        old.chmod(0o600)
        no_send=self._key("no-send",b"B"*32)
        adoption=self._key("adoption",b"C"*32)
        v=role._private_stage_parameters(self.params(
            mode="upgrade",
            original_backup=backup,old_environment=old,
            pinned_manifest_sha256="b"*64,
            runtime_generation_sha256="a"*64,
            no_send_key_file=no_send,adoption_key_file=adoption,
        ))
        self.assertEqual(v["original_backup"],backup)
        self.assertEqual(v["pinned_manifest_sha256"],"b"*64)
        self.assertEqual(v["runtime_generation_sha256"],"a"*64)
        self.assertEqual(v["no_send_host_key"],b"B"*32)
        self.assertEqual(v["adoption_host_key"],b"C"*32)
        self.assertNotIn("native_ninth_staging_only",v)
        ninth=role._private_stage_parameters(self.params(
            mode="upgrade",original_backup=backup,old_environment=old,
            pinned_manifest_sha256="b"*64,runtime_generation_sha256="a"*64,
            no_send_key_file=no_send,adoption_key_file=adoption,native_ninth_staging_only=True,
        ))
        self.assertEqual(ninth,{**v,"native_ninth_staging_only":True})

    def test_fresh_mixed_v9_input_always_rejected(self):
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params(native_ninth_staging_only=True))
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params(
                original_backup=self.workspace/"immutable-backup"
            ))

    def test_upgrade_without_full_original_backup_and_no_send_keys_denied(self):
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params(mode="upgrade"))

    def test_unprivileged_key_file_permissions_and_aliases_denied(self):
        self.secret.chmod(0o644)
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params())
        self.secret.chmod(0o600)
        alias=self.keys/"other"
        os.link(self.secret,alias)
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params())
        alias.unlink()
        symlink=self.keys/"symlink"
        symlink.symlink_to(self.secret)
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params(
                admission_key_file=symlink,
            ))
        symlink.unlink()

    def test_operator_key_cannot_be_under_mutable_candidate_job_or_foreign_root(self):
        job=self.workspace/"signedone"
        job.mkdir(mode=0o700)
        jobkey=job/"secret"
        jobkey.write_bytes(b"Y"*32)
        jobkey.chmod(0o600)
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params(
                admission_key_file=jobkey,
            ))
        other=self.root/"unrelated-workspace"
        other.mkdir(mode=0o700)
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._private_stage_parameters(self.params(
                workspace=other,
            ))

    def _stubbed_original(self,stage=None,verify=None):
        """Fast wrapper contract only. Real DATA+CODE SQL and rollback
        stay mandatory in independent source-built full-OCI acceptance.
        """
        mod=types.ModuleType("v10_original_complete_offline_install_workflow")
        mod.complete_original_v10_offline_install=Mock(return_value=stage)
        mod.verify_original_v10_complete_offline_install=Mock(return_value=verify)
        return mod

    def _clean_fresh_receipt(self):
        return {
            "install_mode":"fresh",
            "production_ready":False,
            "live_cutover_authorized":False,
            "all_original_data_immutable_and_v9_operational":True,
            "automatic_delivery_allowed":False,
            "fresh_has_zero_phantom_v9_mail":True,
        }

    def test_full_nonroot_offline_stage_routes_original_handler_symbol_once(self):
        stub=self._stubbed_original(stage=self._clean_fresh_receipt())
        with patch.object(role,"_require_context"),patch.dict(
            sys.modules,{stub.__name__:stub}
        ):
            result=role.run_offline_role(self._full_args())
        self.assertTrue(result["real_original_one_use_offline_transaction_verified"])
        self.assertFalse(result["runtime_Core_Rust_started"])
        self.assertFalse(result["original_smtp_effects_replayed"])
        self.assertEqual(stub.complete_original_v10_offline_install.call_count,1)
        self.assertEqual(
            stub.complete_original_v10_offline_install.call_args.kwargs[
                "admission_host_key"
            ],b"A"*32,
        )

    def test_offline_verify_does_not_reenter_mutating_one_use_stage(self):
        stub=self._stubbed_original(verify=self._clean_fresh_receipt())
        with patch.object(role,"_require_context"),patch.dict(
            sys.modules,{stub.__name__:stub}
        ):
            row=role.run_offline_role(self._full_args(action="verify"))
        self.assertEqual(row["role"],"offline-verify")
        stub.verify_original_v10_complete_offline_install.assert_called_once()
        stub.complete_original_v10_offline_install.assert_not_called()

    def test_offline_mutable_mail_replay_or_false_rollback_receipt_denied(self):
        wrong={**self._clean_fresh_receipt(),"automatic_delivery_allowed":True}
        stub=self._stubbed_original(stage=wrong)
        with patch.object(role,"_require_context"),patch.dict(
            sys.modules,{stub.__name__:stub}
        ):
            with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
                role.run_offline_role(self._full_args())

    def test_missing_explicit_development_opt_in_is_denied(self):
        with patch.object(role,"_require_context"):
            with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
                role.run_offline_role(
                    self._full_args()[:-1]
                )

    def test_core_and_migration_service_without_controller_unconditionally_denied(self):
        for command in (["--core"],["--offline-migration"],[],["--help"]):
            with self.subTest(command=command),redirect_stderr(StringIO()) as errors:
                self.assertEqual(role.main(command),71)
                self.assertEqual(errors.getvalue().strip(),
                                 "v10 isolated runtime entrypoint denied")

    def test_packaged_core_as_PID1_denied_before_private_context_or_approval(self):
        with patch.object(role.os,"getpid",return_value=1),patch.object(role,"_require_context") as context:
            with redirect_stderr(StringIO()) as errors:
                self.assertEqual(role.main(["--core","fresh","serve"]),71)
                self.assertEqual(role.main(["--core","upgrade","recover"]),71)
            context.assert_not_called()
            self.assertEqual(errors.getvalue().splitlines(),["v10 isolated runtime entrypoint denied"]*2)

    def test_ci_mode_execs_original_locked_probe_in_same_Pid_and_arg(self):
        with patch.object(role.os,"execv",side_effect=RuntimeError("captured")) as execv:
            with redirect_stderr(StringIO()):
                self.assertEqual(role.main(["--ci-synthetic-smoke"]),71)
            execv.assert_called_once_with(
                "/opt/venv/bin/python",
                ["/opt/venv/bin/python",
                 str(role._CI_PROBE),
                 "--ci-synthetic-smoke"],
            )

    def test_all_42_ci_routes_match_original_existing_probe_exactly(self):
        text=role._CI_PROBE.read_text()
        start=text.index('sys.argv[1:] in (')
        end=text.index(',"unsupported start arguments"',start)
        modes=set(re.findall(r"--ci-[a-z0-9-]+",text[start:end]))
        self.assertEqual(modes,role._CI_ALLOWED)
        self.assertEqual(len(modes),42)

    def test_unknown_ci_mode_cannot_skip_original_original_probe(self):
        with patch.object(role.os,"execv") as execv,redirect_stderr(StringIO()):
            self.assertEqual(role.main(["--ci-enable-production"]),71)
            execv.assert_not_called()

    def test_nested_or_alias_workspace_is_denied_without_source_reads(self):
        sibling=self.root/"other"
        sibling.mkdir(mode=0o700)
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._pinned_private_root(sibling/"not-present")
        fake=Path("/tmp")/"definitely-not-current-v10-role-foreign"
        with self.assertRaises(role.V10CandidateRuntimeEntrypointDenied):
            role._pinned_private_root(fake)


if __name__=="__main__":
    unittest.main()
