# First **real Portainer CE and Docker Engine** conformance — disposable GitHub runner only

This is the first non-simulated test of the actual Portainer CE HTTP API
and its stack life cycle in the v10 repository. It tests a real Portainer
server running on a **fresh GitHub-hosted CI Docker Engine**, using the
EXACT original restricted X509/TLS Portainer client from draft #516/#518.
It does **not** operate the maintainer's Portainer, existing v9 stack,
volume, data, encryption keys, mail accounts, Core/Runner, real signed OCI
image, external release feed, WebUI/MCP approval or deployment.

**Separate proof, not a bypass of #518:** #518 has proven the original
source-built Core+Rust first-install/9-service migration, signed OCI,
owner-HMAC and independent Ed25519 operator authorization end-to-end
against a local TLS *REST protocol simulator*. This new CI probes a
different missing dimension: whether that same strict transport really
matches a current Portainer CE and Docker's resulting state. Neither
alone proves a production cutover.

## CI test

`.github/workflows/v10-real-portainer-ce-docker-engine-ci.yml` sets
GITHUB_ACTIONS/runner-only authorization, runs on an ordinary disposable
GitHub Ubuntu Docker host, installs pinned cryptography, and starts
**Portainer CE 2.39.0** with a fresh private X509 server certificate
whose only IP SAN is 127.0.0.1. Portainer HTTPS is bound **only on host
127.0.0.1**, not a remotely accessible address. This is the **only**
test-specific Portainer container granted the ephemeral runner's Docker
socket; the candidate application, plugin runners and ordinary Postmaster
containers have no socket or original customer volumes.

The test provisions a new randomly generated admin login, a new API key,
and a Docker Standalone endpoint through Portainer's real API using
TLS certificate validation, never `verify=False` or `curl -k`.
It creates a **synthetic existing v9 stack** running BusyBox 1.36.1 with
a fake random environment secret. Its Docker container is inspected
without exposing that secret; exact Portainer metadata/Compose digests
are preserved.

The original restricted `_LocalPortainer` X-API-Key client then:
1. GETs v9 metadata and exact file and lists stacks, refusing an
   unexpectedly different v9/endpoint.
2. POSTs **one** uniquely named second synthetic v10 CI BusyBox stack.
3. Reads the new ID, metadata and exact new Compose through real
   Portainer HTTPS. Inspects the **real Docker container** to require
   Running, `network_mode=none`, read-only rootfs, no privileged mode,
   binds, volumes or exposed ports.
4. Reads the unchanged v9 Portainer metadata/Compose and confirms its
   actual Docker container continues running.
5. DELETEs **only** the new ID with `removeVolumes=false` and verifies
   its real Docker container and Portainer stack are absent.
6. Re-verifies original v9 metadata and its real container, then deletes
   **only the unrelated synthetic v9 fixture** in CI cleanup, confirming
   no test container remains. Portainer CE container is removed at end.

All generated credentials/certificates live inside a 0700 private
temporary test directory and never get logged. The signed OCI release
publisher and Portainer operator signer are not exercised here, so no
real human or production approval is claimed. Any failed API/TLS or
Docker health check is a **hard failure**, not a test skip or a
simulator substitution. Cleanup in this disposable GitHub runner is not
a crash-recovery algorithm for a real deployment; #517 continues to
deny retries of ambiguous operator POST/DELETE effects.

## Remaining deployment blockers

Even a green real Portainer API conformance test still does not verify
the actual original Postmaster v10 OCI stack can boot as a service on
the target version of Portainer, preserves installed user data under a
real cutover, uses genuine independently provisioned signer/custody,
enforces a globally frozen v9 source, validates failover after real
container crashes, or reconciles ambiguous SMTP/plugin delivery.
Issues #130, #133, #381, #394, #405 remain OPEN.
All v10 preproduction artifacts retain production_ready=false and
live_cutover_authorized=false; no GitHub v9 feed, live v9 machine,
Portainer API credentials or original DATA+CODE are accessed.
