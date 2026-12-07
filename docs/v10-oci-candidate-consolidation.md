# Postmaster v10 — consolidated disposable OCI candidate

Preliminary clean-break OCI candidate for RFC #130. This is **NOT** a production v10 release or a replacement for the existing v9 Portainer YAML.

Development-only local commands (never publish/merge to main without review):

    docker build -f docker/Dockerfile.v10.candidate -t postmaster-v10-candidate-local:dev .
    docker compose -f docker/v10-candidate.compose.yaml --profile v10-candidate-only up -d
    python scripts/v10_container_mcp_smoke.py --url http://127.0.0.1:18887
    docker compose -f docker/v10-candidate.compose.yaml --profile v10-candidate-only down

The Compose file uses an explicit profile so ordinary compose up without the flag starts no services. Local image only, never ghcr.io or GitHub Releases. Nonroot UID 10001, read-only rootfs, synthetic .invalid email endpoints, ENABLE_SEND=false, loopback-only MCP port, all capabilities dropped, no Docker socket or legacy volume mounts, tmpfs for every data path. These controls are limited staging safeguards, NOT evidence that arbitrary untrusted plugin ZIP code is isolated.

The Dockerfile still carries the v9-compatible Core entrypoint. This is intentional for the source-packaging/protocol milestone, NOT the final v10 manager/runner deployment. The Rust signed sandbox/Plugin API must be integrated and tested against this container separately. Prior to release: pinned OCI base digest, hash-locked dependencies, SBOM, signed provenance, host-managed deployment controller, data migrations on copies, final v10 runtime, host-verified isolation, and separate v10 distribution feed (issue #133).

Original packaging smoke developed in PR #134 is reused directly; no GitHub Actions workflow is copied or started. Tests: tests/test_v10_oci_candidate_hardening.py (static) and scripts/v10_container_mcp_smoke.py (real protocol, requires manually started disposable Docker). The v9 postmaster-mcp.yml is unchanged.
