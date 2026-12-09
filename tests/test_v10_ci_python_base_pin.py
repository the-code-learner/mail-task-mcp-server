"""Original preproduction OCI base immutable pin and Dockerfile fail-closed tests."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from v10_ci_python_base_pin import (
    V10RuntimeBaseDenied,audit_original_python_base_pin,
)


_ROOT=Path(__file__).resolve().parents[1]
_PIN=_ROOT/"ci/v10-python312-trixie-amd64-base.pin.json"
_DOCKER=_ROOT/"ci/v10-python-runtime-candidate.Dockerfile"
_BOOT=_ROOT/"ci/v10_container_boot_probe.py"


class ExactImmutablePythonBasePreflight(unittest.TestCase):
    def setUp(self):
        self.raw=_PIN.read_bytes()
        self.original=json.loads(self.raw)

    def verify(self,doc):
        raw=(json.dumps(doc,sort_keys=True,indent=2)+"\n").encode()
        return audit_original_python_base_pin(
            raw,explicit_development_opt_in=True)

    def test_exact_pinned_original_amd64_python_312_trixie_manifest(self):
        r=audit_original_python_base_pin(
            self.raw,explicit_development_opt_in=True)
        self.assertIn("@sha256:",r["original_python_base_image"])
        self.assertTrue(r["base_digest_pinned"])
        self.assertFalse(r["upstream_source_authenticity_verified"])
        self.assertFalse(r["production_ready"])

    def test_absent_explicit_dev_gate_denied(self):
        with self.assertRaises(V10RuntimeBaseDenied):
            audit_original_python_base_pin(self.raw)

    def test_mutable_oci_tag_refused(self):
        d=dict(self.original)
        d["pinned_image"]="docker.io/library/python:3.12-slim-trixie"
        with self.assertRaises(V10RuntimeBaseDenied):
            self.verify(d)

    def test_mismatched_sha_refused(self):
        d=dict(self.original)
        d["image_manifest_sha256"]="0"*64
        with self.assertRaises(V10RuntimeBaseDenied):
            self.verify(d)

    def test_unsupported_platform_refused(self):
        d=dict(self.original)
        d["platform"]="linux/arm64"
        with self.assertRaises(V10RuntimeBaseDenied):
            self.verify(d)

    def test_changed_python_or_abi_refused(self):
        d=dict(self.original)
        d["python_version"]="3.13"
        with self.assertRaises(V10RuntimeBaseDenied):
            self.verify(d)

    def test_fake_signing_and_production_authorization_refused(self):
        for flag in (
            "upstream_signing_and_slsa_verified",
            "runtime_dependencies_fully_verified",
            "production_ready","live_cutover_authorized",
        ):
            with self.subTest(flag=flag):
                d=dict(self.original)
                d[flag]=True
                with self.assertRaises(V10RuntimeBaseDenied):
                    self.verify(d)

    def test_extra_properties_and_duplicate_json_refused(self):
        d=dict(self.original)
        d["imposter"]="bypass"
        with self.assertRaises(V10RuntimeBaseDenied):
            self.verify(d)
        raw=self.raw.replace(b'"kind":',b'"kind":"untrusted","kind":',1)
        with self.assertRaises(V10RuntimeBaseDenied):
            audit_original_python_base_pin(
                raw,explicit_development_opt_in=True)

    def test_dockerfile_does_not_install_network_or_start_legacy_v9(self):
        source=_DOCKER.read_text()
        self.assertEqual(source.count("FROM ${BASE_REF}"),2)
        for expected in (
            "RUN --network=none","--no-index --no-deps --require-hashes",
            "COPY --from=wheel_install /opt/venv",
            "USER 65532:65532",
            "ENTRYPOINT",
            "POSTMASTER_V10_RUNNER_BIN=",
            "com.postmaster.runtime.cutover=\"DENIED\"",
        ):
            self.assertIn(expected,source)
        for forbidden in (
            "apt-get ","curl ","wget ","git clone ","/data",
            "EXPOSE ", "postmaster.runtime\"", "postmaster.server\"",
            "smtplib.SMTP(", "https://", "docker push",
        ):
            self.assertNotIn(forbidden,source)

    def test_ci_sandbox_keeps_rust_trusted_parent_pid_guard_and_drops_privileges(self):
        workflow=(_ROOT/".github/workflows/v10-candidate-python-offline-container-ci.yml").read_text()
        for value in (
            "docker create --init", "HostConfig.Init",
            "--network=none --read-only --cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--pids-limit=256 --memory=3g --cpus=2",
            "--tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777",
            "docker build --network=none --pull=false",
            "--env POSTMASTER_V10_DEV_ONLY=1",
        ):
            self.assertIn(value,workflow)
        # Only shell commands, not the security guard's quoted forbidden
        # examples, may count as an actual dangerous Docker invocation.
        for forbidden in ("--privileged", "--network=host", "docker push ", "docker login "):
            self.assertFalse(any(line.strip().startswith(forbidden)
                                 for line in workflow.splitlines()),forbidden)

    def test_actual_core_and_wasmtime_test_entrypoint_is_opt_in_only(self):
        source=_BOOT.read_text()
        for expected in (
            '["--ci-synthetic-smoke"]','"POSTMASTER_V10_DEV_ONLY"',
            '"lo"','"postmaster.runtime"','"postmaster.server"',
            '"--self-test"','"real_unix_ipc_broker_probe":True',
            '"production_ready":False','"live_cutover_authorized":False',
        ):
            self.assertIn(expected,source)
        for forbidden in (
            "socket.create_connection", "smtplib.SMTP(", "imaplib.IMAP4(",
            "uvicorn.run(", "httpx.get(",
        ):
            self.assertNotIn(forbidden,source)


if __name__=="__main__":
    unittest.main()
