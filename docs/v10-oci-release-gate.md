# Postmaster v10 OCI — explicit nonpublication gate

The static security inspection `scripts/v10_release_safety_check.py` returns a JSON result with separate candidate safeguards and production release blockers. It cannot publish anything or read secrets.

    python scripts/v10_release_safety_check.py
    python scripts/v10_release_safety_check.py --require-release

The normal invocation passes only when the v9 YAML is byte-for-byte unchanged and the development-only OCI candidate has explicit opt-in, read-only nonroot synthetic data and a Rust hostile-kernel probe. Passing these STATIC checks is NOT evidence that the container builds or the host denies malicious plugins.

`--require-release` returns code 2 until full production gates have independent, signed evidence. In this branch the base image is unpinned, dependencies are not hash-locked, the runtime remains the legacy Core compatibility entrypoint, and plugin isolation on the final Portainer Compose host has not been verified. Version 10 must never publish through the v9 GitHub Releases feed. Issue #133 remains open. This guard deliberately refuses release today.

Test: `python -m unittest discover -s tests -p test_v10_release_gate.py -v`. No GitHub Actions or Portainer workload is triggered.
