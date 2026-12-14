# v10 original HMAC Portainer journal → real Docker Engine GET-only witness (CI-only)

**DRAFT, preproduction; no user Portainer, no customer DATA/CODE, no v9 changes, no outbound mail, no release, no production approval.** Stacked on draft #522; the original production Core `--core` entrypoint is deliberately denied.

## What this closes

The previous manual HMAC-journal observer compared only current Portainer stack
metadata and exact signed Compose bytes. A Portainer stack can exist even if its
Docker container was never created, has exited, was replaced with a foreign
image, or remains orphaned after Portainer DELETE. Conversely, a stack list
missing a candidate cannot prove the Docker Engine contains no old container.

A new **strictly read-only** step uses Portainer CE's documented
`GET /api/endpoints/{id}/docker` Docker API proxy, *after* HMAC/private
journal, independently pinned original v9 stack metadata/Compose SHA, candidate
Compose SHA, operator-approval SHA and X509/CA/API-key checks. The original
restricted TLS client permits exactly these extra GET requests:
`/containers/json?all=1` and `/containers/{64-lowerhex-id}/json`.
No Docker socket or mutating Engine endpoint is accessible to this observer.

The candidate **image ID** is separately pinned as a full
`sha256:<64 lowercase hex>` host-preflight value. Docker Engine's
`ImageID` listing and inspected container `Image` must match that exact
value when the candidate is present. We reject missing candidate containers
behind a listed stack, lingering orphan containers after the stack vanishes,
duplicate project-labeled containers, stopped original synthetic-v9 containers,
unexpected restarts, disabled read-only rootfs, privileged processes, networking,
added candidate mounts or published ports. The previous old-v9 single-container
test fixture must be running; the candidate may be running **or exited** and
neither state is proof of Core application health. Portainer stack and Engine
container states are read twice and their identities/states must agree.

## Enforcement and practical CI

The independent fast 25-case negative/positive suite covers the original
17 physically HMAC-authenticated Portainer observations plus new Docker
proxy image mismatch, absent candidate, orphaned candidate, stopped old
container, changed Engine inventory, privileged candidate, unpinned
image hash and correct two-pass GET-only state.

The disposable Portainer CE 2.39.0 + actual Docker Engine CI must exercise
the same HMAC stages against two real synthetic Compose stacks through the
pinned TLS CE proxy: before/after ambiguous POST, before/after DELETE
and after completed journal. The original Core+Rust compiled OCI path
remains independently gated and continues to test success/refusal via real CE.
Only a source-built image that passes the upstream Ed25519 OCI/source checks
may supply an independently pinned candidate Docker image ID.

**Trust and scope limitations:** two Engine GET passes do **not** make a
transactionally consistent Docker snapshot. An image-ID match does not prove
a healthy Core, database integrity, volume provenance, authorized cutover,
OS-level absence after the review or v9 all-writer freeze. The synthetic CI
fixture has exactly one old and at most one candidate Compose container;
it must **never** be described as a completed inspection of a customer's
multi-service v9 stack. Portainer is read through the real loopback CI
Portainer only, with no arbitrary endpoints, credentials or URLs. The
operator still needs human manual review. There is no automatic replay,
retry, cleanup or production switch: `production_ready=false`,
`live_cutover_authorized=false` and
`resume_create_or_delete_automatically_authorized=false`.

Upstream blockers #130, #133, #381, #394 and #405 remain.
