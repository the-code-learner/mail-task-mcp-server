# v10 external Docker worker lifecycle proof (not production runtime)

**Scope:** trusted external/CI Docker controller running *outside* Postmaster. Parent PRs: #139 (multi-plugin identity registry), #138 (real broker IPC), #135 (permission ledger). Tracking issue #136.

## Concrete behavior

`plugin_docker_lifecycle_v10.py` accepts a host-verified `WorkerLaunch` containing a strictly validated Docker container name, dedicated nonroot UID, immutable local `sha256:<64 hex>` image ID and `PluginIdentity` (plugin ID + artifact digest). It refuses tags such as `latest` and verifies the local image's reported ID exactly matches the requested value.

The controller can start Docker containers with read-only rootfs, no network, dropped capabilities, no-new-privileges, CPU/RAM/PID limits, no Docker socket or core /data mount; it registers the live identity with the prior supervisor registry. Before stopping a worker, it disables authorization for that plugin, then requests Docker stop and checks the daemon's reported state `Running:false, Pid:0`. It removes **only that named container**, and releases UID/artifact only after the state check. On launch or shutdown failures, it retains/blocks the registration, instead of restoring permissions or reassigning the UID.

GitHub Actions exercises this with a signal-handling synthetic worker, starting alpha and beta with distinct UIDs, stopping beta while alpha stays active, then stopping alpha and replacing its artifact identity only after verified exit. Unit tests include failure injection for refused/failed stop and unconfirmed process exit. CI uses ephemeral runner Docker, no production data or Modal tokens.

## GitHub Actions evidence

Workflow `v10-docker-lifecycle-ci.yml` has passed on real Docker runner (run **47559662745**). Five lifecycle unit tests passed; the integration launched three real worker containers, verified three process exits, kept distinct Linux UIDs and confirmed the UID could be used for a changed artifact only after verified retirement. The test additionally reads each *running container's* Docker `inspect` configuration to confirm network mode `none`, read-only rootfs, dropped capabilities, no-new-privileges, nonroot UID, RAM/PID quotas, and absence of privileged host mounts.

## Security / architecture limitations — do NOT ship

This controller has **Docker daemon administrator powers**. It is not part of Postmaster's unprivileged OCI image, nor exposed through MCP. **Never mount /var/run/docker.sock into Postmaster core or any plugin**, and never let untrusted extensions submit their own Docker arguments, image IDs, shell commands or registration requests.

The test is NOT a complete v10 Portainer design. A single-YAML, least-privilege deployment must establish a separate trusted lifecycle service with narrowly authenticated control; in the absence of that safe design, third-party plugin installation must remain disabled and only reviewed first-party components considered.

Remaining blockers include concurrent in-flight RPC cancellation, a real per-worker socket permission boundary, worker PID/namespace checks, daemon restart reconciliation, timeouts, resource and log quotas, artifact signature/provenance validation, secure update rollback, authenticated multi-tenant consent, environment secrets brokerage, selective egress and WebSocket support, and actual production-data ACL service adapters.

Docker image SHA-256 ID pinning is not independently a signature or publisher provenance proof. The controller does not inspect ZIPs or execute user-submitted install scripts. No persistent user data or secrets were read or modified. Work stays on **stacked draft PRs**, not merged/released.
