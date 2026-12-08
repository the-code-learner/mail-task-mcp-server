"""Original nonroot signed Runner kernel readiness, never fake Compose authority.

Tests split policy-adversarial cases from actual Linux kernel OCI Docker
prebyte probe. No native v9 runtime imports, no guest bytes, no external
network, no host cgroup mutation or deployment.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from postmaster.plugin_kernel_host_preflight_v10 import (
    _secure_core_status,_verify_runner_file,_verify_rust_namespace_probe,
    _cgroup_delegated_by_real_kernel,_probe_exact_real_rust_binary,
    inspect_original_core_kernel_by_host,verify_development_kernel_evidence,
    OriginalV10KernelPreflightDenied,
)


GOOD_STATUS="""Name:\tpostmaster
PPid:\t2
Uid:\t10001\t10001\t10001\t10001
Gid:\t10001\t10001\t10001\t10001
CapEff:\t0000000000000000
NoNewPrivs:\t1
Seccomp:\t2
"""
RUST_PROOF={
    "requested":True,"user_namespace_isolated":True,
    "network_isolated":True,"ipc_namespace_isolated":True,
    "uts_namespace_isolated":True,"uid_gid_mapping_checked":True,
    "seccomp_mode":2,
}


class OriginalV10SignedKernelHostPreflightTests(unittest.TestCase):
    def test_exact_secure_kernel_original_core_status(self):
        self.assertTrue(_secure_core_status(
            GOOD_STATUS,uid=10001,gid=10001,
        ))
        self.assertFalse(_secure_core_status(
            GOOD_STATUS,uid=0,gid=10001,
        ))
        self.assertFalse(_secure_core_status(
            GOOD_STATUS,uid=10002,gid=10001,
        ))
        self.assertFalse(_secure_core_status(
            GOOD_STATUS,uid=10001,gid=10002,
        ))

    def test_status_duplicate_and_truncated_missing_partial_fields_denied(self):
        for changed in (
            "",
            GOOD_STATUS+"NoNewPrivs:\t1\n",
            GOOD_STATUS.replace("Seccomp:\t2\n",""),
            GOOD_STATUS.replace("NoNewPrivs:\t1\n",""),
            GOOD_STATUS.replace("CapEff:\t0000000000000000\n",""),
            GOOD_STATUS+"Uid:\t10001\t10001\t10001\t10001\n",
            GOOD_STATUS.replace(
                "Uid:\t10001\t10001\t10001\t10001",
                "Uid:\t10001\t10001\t10001",
            ),
            GOOD_STATUS+"X"*65536,
        ):
            with self.subTest(changed=changed[-64:]):
                self.assertFalse(_secure_core_status(
                    changed,uid=10001,gid=10001,
                ))

    def test_ambient_caps_privilege_network_or_seccomp_downgrade_denied(self):
        for a,b in (
            ("CapEff:\t0000000000000000","CapEff:\t0000000000001000"),
            ("CapEff:\t0000000000000000","CapEff:\t0000000000000001"),
            ("NoNewPrivs:\t1","NoNewPrivs:\t0"),
            ("Seccomp:\t2","Seccomp:\t0"),
            ("Seccomp:\t2","Seccomp:\t1"),
            ("Uid:\t10001\t10001\t10001\t10001",
             "Uid:\t10001\t10001\t0\t10001"),
            ("Gid:\t10001\t10001\t10001\t10001",
             "Gid:\t10001\t0\t10001\t10001"),
        ):
            with self.subTest(downgrade=b):
                self.assertFalse(_secure_core_status(
                    GOOD_STATUS.replace(a,b),uid=10001,gid=10001,
                ))

    def test_exact_rust_kernel_namespace_proof_all_four_required(self):
        raw=json.dumps(RUST_PROOF,sort_keys=True)
        self.assertTrue(_verify_rust_namespace_probe(
            returncode=0,stdout=raw,
        ))
        self.assertFalse(_verify_rust_namespace_probe(
            returncode=2,stdout=raw,
        ))
        self.assertFalse(_verify_rust_namespace_probe(
            returncode=True,stdout=raw,
        ))
        for field in RUST_PROOF:
            data=dict(RUST_PROOF)
            data.pop(field)
            with self.subTest(missing=field):
                self.assertFalse(_verify_rust_namespace_probe(
                    returncode=0,stdout=json.dumps(data),
                ))

    def test_namespace_success_is_not_only_network_success(self):
        for name in (
            "user_namespace_isolated","network_isolated",
            "ipc_namespace_isolated","uts_namespace_isolated",
            "uid_gid_mapping_checked","requested",
        ):
            for forged in (False,0,1,"true",None):
                case=dict(RUST_PROOF)
                case[name]=forged
                with self.subTest(field=name,value=forged):
                    self.assertFalse(_verify_rust_namespace_probe(
                        returncode=0,stdout=json.dumps(case),
                    ))

    def test_rust_status_must_have_exact_schema_seccomp_2_and_unique_keys(self):
        for bad in (
            {},
            {**RUST_PROOF,"extra":True},
            {**RUST_PROOF,"seccomp_mode":True},
            {**RUST_PROOF,"seccomp_mode":1},
            {**RUST_PROOF,"seccomp_mode":"2"},
            {**RUST_PROOF,"seccomp_mode":3},
        ):
            with self.subTest(keys=tuple(bad)):
                self.assertFalse(_verify_rust_namespace_probe(
                    returncode=0,stdout=json.dumps(bad),
                ))
        raw=json.dumps(RUST_PROOF)
        self.assertFalse(_verify_rust_namespace_probe(
            returncode=0,stdout=raw[:-1]+',"requested":true}',
        ))
        self.assertFalse(_verify_rust_namespace_probe(
            returncode=0,stdout=raw+"X"*4096,
        ))

    def test_failed_real_rust_child_cannot_be_substituted_by_stdout(self):
        success=subprocess.CompletedProcess(
            args=["runner"],returncode=0,stdout=json.dumps(RUST_PROOF),
            stderr="",
        )
        with patch(
            "postmaster.plugin_kernel_host_preflight_v10.subprocess.run",
            return_value=success,
        ) as actual:
            self.assertTrue(_probe_exact_real_rust_binary(Path("/binary/runner")))
            args,options=actual.call_args
            self.assertEqual(args[0],["/binary/runner","--namespace-isolation-probe"])
            self.assertEqual(options["env"],{
                "POSTMASTER_V10_DEV_ONLY":"1",
                "POSTMASTER_V10_REQUIRE_NETWORK_NAMESPACE":"1",
                "LANG":"C","PATH":"/usr/bin:/bin",
            })
            self.assertTrue(options["close_fds"])
            self.assertEqual(options["cwd"],"/")
            self.assertFalse(options["check"])
            self.assertLessEqual(options["timeout"],7)
        for error in (
            subprocess.TimeoutExpired(cmd=["runner"],timeout=7),
            OSError("no exec"),
        ):
            with patch(
                "postmaster.plugin_kernel_host_preflight_v10.subprocess.run",
                side_effect=error,
            ):
                self.assertFalse(_probe_exact_real_rust_binary(Path("/binary/runner")))
        with patch(
            "postmaster.plugin_kernel_host_preflight_v10.subprocess.run",
            return_value=subprocess.CompletedProcess(
                args=["runner"],returncode=1,
                stdout=json.dumps(RUST_PROOF),stderr="unshare denied",
            ),
        ):
            self.assertFalse(_probe_exact_real_rust_binary(Path("/binary/runner")))

    def test_unpinned_or_tampered_original_binary_never_executes(self):
        if os.getuid()==0:
            self.skipTest("nonroot ownership enforced by real Runner policy")
        with tempfile.TemporaryDirectory() as root:
            binary=Path(root)/"signed-runner"
            binary.write_bytes(b"synthetic immutable signed-runner placeholder")
            binary.chmod(0o700)
            digest=hashlib.sha256(binary.read_bytes()).hexdigest()
            _verify_runner_file(binary,digest)
            for pin in ("f"*64,"F"*64,"not-sha"):
                with self.assertRaises(OriginalV10KernelPreflightDenied):
                    _verify_runner_file(binary,pin)
            binary.chmod(0o777)
            with self.assertRaises(OriginalV10KernelPreflightDenied):
                _verify_runner_file(binary,digest)
            binary.chmod(0o700)
            link=Path(root)/"symlink-runner"
            link.symlink_to(binary)
            with self.assertRaises(OriginalV10KernelPreflightDenied):
                _verify_runner_file(link,digest)
            with patch(
                "postmaster.plugin_kernel_host_preflight_v10._probe_exact_real_rust_binary"
            ) as child, patch(
                "postmaster.plugin_kernel_host_preflight_v10._cgroup_delegated_by_real_kernel",
                return_value=False,
            ):
                report=inspect_original_core_kernel_by_host(
                    runner=binary,expected_runner_sha256="f"*64,
                    delegated_root=Path("/sys/fs/cgroup"),
                )
                self.assertFalse(report["original_rust_runner_exact_binary_sha_pinned"]
                                 if "original_rust_runner_exact_binary_sha_pinned" in report
                                 else report["checks"]["original_rust_runner_exact_binary_sha_pinned"])
                child.assert_not_called()
            self.assertEqual(binary.read_bytes(),b"synthetic immutable signed-runner placeholder")

    def test_fake_tmpfs_is_never_an_actual_owned_cgroup2(self):
        with tempfile.TemporaryDirectory() as root:
            directory=Path(root)
            self.assertFalse(_cgroup_delegated_by_real_kernel(directory))
            (directory/"cgroup.controllers").write_text("memory cpu pids")
            (directory/"cgroup.subtree_control").write_text("memory cpu pids")
            self.assertFalse(_cgroup_delegated_by_real_kernel(directory))

    def test_all_development_prerequisites_are_independent(self):
        for missing in (
            "actual_original_nonroot_core_seccomp_nnp_zero_caps",
            "original_rust_runner_exact_binary_sha_pinned",
            "actual_original_core_cgroup2_memory_cpu_pids_delegated",
            "actual_rust_worker_unshare_user_net_ipc_uts_and_idmap",
        ):
            data=dict(
                original_core_status=GOOD_STATUS,original_uid=10001,
                original_gid=10001,
                runner_binary_pinned=True,
                cgroup_delegated=True,rust_namespace_probe_ok=True,
            )
            if missing=="actual_original_nonroot_core_seccomp_nnp_zero_caps":
                data["original_core_status"]=GOOD_STATUS.replace(
                    "NoNewPrivs:\t1","NoNewPrivs:\t0",
                )
            elif missing=="original_rust_runner_exact_binary_sha_pinned":
                data["runner_binary_pinned"]=False
            elif missing=="actual_original_core_cgroup2_memory_cpu_pids_delegated":
                data["cgroup_delegated"]=False
            else:
                data["rust_namespace_probe_ok"]=False
            report=verify_development_kernel_evidence(**data)
            with self.subTest(missing=missing):
                self.assertFalse(report["ok"])
                self.assertFalse(report["all_strict_prebyte_prerequisites"])
                self.assertEqual(report["missing_prerequisites"],[missing])
                self.assertFalse(report["native_untrusted_plugin_execution_admitted"])
                self.assertFalse(report["portainer_deployment_ready"])
                self.assertFalse(report["wasm_guest_executed"])

    def test_even_all_four_true_never_claims_full_runner_or_portainer(self):
        report=verify_development_kernel_evidence(
            original_core_status=GOOD_STATUS,original_uid=10001,
            original_gid=10001,runner_binary_pinned=True,
            cgroup_delegated=True,rust_namespace_probe_ok=True,
        )
        self.assertTrue(report["ok"])
        self.assertTrue(report["all_strict_prebyte_prerequisites"])
        self.assertEqual(report["missing_prerequisites"],[])
        for k in (
            "actual_independent_plugin_cgroup_and_landlock_worker_attested",
            "native_untrusted_plugin_execution_admitted",
            "portainer_deployment_ready","production_release_authorized",
            "wasm_guest_executed","signed_zip_bytes_sent_to_rust",
            "original_core_state_mutated",
        ):
            self.assertFalse(report[k])

    def test_default_no_privileged_docker_host_capture(self):
        from postmaster.plugin_kernel_host_preflight_v10 import main
        with patch(
            "postmaster.plugin_kernel_host_preflight_v10.inspect_original_core_kernel_by_host",
            return_value=verify_development_kernel_evidence(
                original_core_status=GOOD_STATUS,original_uid=10001,
                original_gid=10001,runner_binary_pinned=True,
                cgroup_delegated=False,rust_namespace_probe_ok=False,
            ),
        ),patch("builtins.print") as out:
            code=main([
                "--development-only-strict-preflight",
                "--runner-binary","/usr/local/bin/postmaster-plugin-runner",
                "--expected-runner-sha256","a"*64,
                "--delegated-cgroup-root","/sys/fs/cgroup",
            ])
            self.assertEqual(code,2)
            doc=json.loads(out.call_args.args[0])
            self.assertFalse(doc["ok"])
            self.assertFalse(doc["portainer_deployment_ready"])
            self.assertEqual(len(doc["missing_prerequisites"]),2)
        with self.assertRaises(SystemExit):
            main([
                "--runner-binary","/usr/local/bin/postmaster-plugin-runner",
                "--expected-runner-sha256","a"*64,
                "--delegated-cgroup-root","/sys/fs/cgroup",
            ])


if __name__=="__main__":
    unittest.main()
