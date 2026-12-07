"""Static negative safety check of disposable Rust Runner container smoke."""
from __future__ import annotations
from pathlib import Path
import unittest


class V10RunnerOciTests(unittest.TestCase):
    def test_minimal_signed_runner_oci_never_embeds_prod_or_plugin_data(self):
        root=Path(__file__).parents[1]
        spec=(root/"docker/Dockerfile.v10.runner-probe").read_text()
        for content in (
            "FROM ubuntu:24.04","USER 10001:10001",
            "COPY --chmod=0555 runner /usr/local/bin/postmaster-plugin-runner",
        ):
            self.assertIn(content,spec)
        for forbidden in ("ENV POSTMASTER_V10_DEV_ONLY=1", "COPY src/", "COPY .",
                          "ghcr.io/", "MAIL_PASSWORD", "RUN apt-get", "ADD https:"):
            self.assertNotIn(forbidden,spec)

    def test_real_docker_oci_seccomp_probe_is_deny_by_default(self):
        root=Path(__file__).parents[1]
        script=(root/"scripts/v10_runner_oci_smoke.py").read_text()
        for condition in ("--network", '"none"',"--read-only","--cap-drop",
                          "--security-opt","no-new-privileges",
                          "10001:10001","--seccomp-policy-probe","--self-test"):
            self.assertIn(condition,script)
        for expected in ("process_clone_denied","ipv4_socket_denied",
                         "execve_denied","implicit_runner_startup_refused"):
            self.assertIn(expected,script)
        for forbidden in ("--privileged","--cap-add","/var/run/docker.sock",
                          "KAGGLE_API_TOKEN","MODAL_TOKEN_SECRET"):
            self.assertNotIn(forbidden,script)


if __name__=="__main__":
    unittest.main()
