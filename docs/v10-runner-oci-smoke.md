# Postmaster v10 — signed Rust Runner inside disposable OCI

CI-only smoke on an ephemeral public GitHub-hosted `ubuntu-latest` runner.
The exact Rust/Wasmtime executable from `cargo build` is copied into an
ephemeral Docker build context with no Python app sources or secrets. The
image is never pushed to a registry or saved as an artifact.

`scripts/v10_runner_oci_smoke.py` builds `docker/Dockerfile.v10.runner-probe`
with Ubuntu 24.04 (same glibc family as hosted runner) and executes real
seccomp-BPF IPv4/exec/process-clone denial from a nonroot Docker container
with all capabilities dropped, no networking, read-only filesystem,
no-new-privileges and a bounded PID/memory budget. It runs the actual
typed Wasmtime WIT self-test and denies default Runner startup.

This is a CONTAINER PORTABILITY/DEFENSE-IN-DEPTH test. It is not the final
Postmaster v10 core-and-signed-plugin OCI image and does not attest Linux
cgroup delegation or full hostile plugin filesystem/network isolation on
Portainer. The stricter hostile cgroup/userns/Landlock acceptance remains
separately gated by #136.
