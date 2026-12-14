# V10 original nine-service HMAC/OCI handoff to isolated Portainer REST

**External operator CI-only rehearsal. It DOES NOT deploy to any real
Portainer or change installed v9.** Separate from Core and plugins.

## One original trust-to-controller chain

1. Source-built immutable original Core+Rust OCI runs with UID65532,
   exactly loopback network, network=none, no Docker socket, no /data,
   no SMTP/IMAP/GHCR/Portainer environment secrets, dev-only flags.
2. Before network it invokes the EXISTING
   verify_v10_one_use_signed_offline_handoff_bundle on the ORIGINAL
   independently signed first-party nine-service DATA+CODE upgrade OR
   source-free fresh install. This reopens the original owner-HMAC
   receipt, Ed25519 signature, physical OCI TAR/leaf, held SMTP WAL,
   private source/code/rollback and single immutable Compose SHA. No
   forged JSON "verified:true" can replace first-party verification.
3. Read the owner-0600 original Compose by pinned inode. Require
   production_ready=false, live_cutover_authorized=false, original
   v9 writers NOT declared fenced, network_mode=none, no ports, no
   service restart, pull_policy=never, UID65532, read_only, no
   extra privileges, one explicit signed image ref. This Compose
   is intentionally nondeployable.
4. Use only a separate 0600 operator API key and 0600 private CA with
   real hostname-verified TLS to ephemeral 127.0.0.1. The key is
   NEVER stored in the Compose, HTTP response evidence, journal or logs.
5. Preflight GET /api/stacks/{v9_id}, /api/stacks/{v9_id}/file
   and GET /api/stacks. Hash all metadata, including original
   Portainer Env, and original Compose bytes. Preserve exact v9 ID,
   name, endpoint, standalone type/status and the entire old file.
6. Write a private, exclusive-created, fsynced, HMAC chained
   intent.v1.json journal BEFORE any Portainer mutation. Send only
   ONE POST /api/stacks/create/standalone/string?endpointId=N
   for a new noncolliding postmaster-v10-ci-* stack with inert
   Compose and empty new Env. Store fresh response ID in a physically
   fsynced created.v1.json record. A timeout with no known ID
   quarantines; no blind POST replay or guessing a stack to delete.
7. GET the created candidate and its file; verify original exact
   candidate YAML SHA and that old v9 metadata and Compose did
   not change. Before cleanup persist rollback-intent.v1.json.
   Delete ONLY the authenticated new ID using
   DELETE /api/stacks/{new_id}?endpointId=N&removeVolumes=false;
   never PUT/DELETE v9 and never remove original Docker volumes.
   Portainer transport itself refuses unknown/old IDs and repeat
   POST/DELETE, not only the outer controller.
8. Verify v9 metadata/Compose still identical and the created
   candidate is absent. Write fsynced completed.v1.json and return
   fixed non-sensitive evidence with production_ready=false and
   live_cutover_authorized=false. If any stage is interrupted,
   the one-use journal cannot be resumed or auto-replayed.

## Evidence

13 mandatory fast real TLS Portainer REST protocol cases: v9 raw hash
preservation, candidate isolated create/read/delete, protected v9 ID,
unknown/duplicate deletes, repeat POST, no removeVolumes, forbidding PUT,
bad CA, wrong key, v9 drift, invalid paths and insecure CA. A second
mandatory suite runs **8 true original signed Core+Rust OCI nine-service
upgrade/fresh** cases inside the original source-built networkless image,
using real independently signed original v9 DATA+CODE and its rollback.
Tests cover complete lifecycle, wrong owner HMAC, wrong CA/API key,
ambiguous create without replay, altered candidate with only-new-stack
rollback, and wrong existing stack ID; old v9 files are physically checked.

## Limits

This is a REAL short-lived TLS / REST protocol with a **synthetic Portainer
server**, NOT a real Portainer product or an external provider deployment.
It never uses installed Portainer tokens, original user volumes, actual
SMTP accounts, external GHCR, v9 main, a physical Docker engine at the
operator endpoint or any automatic source migration. Success in CI is
NOT proof of production rollback or a deployed functioning Core.

Open release blockers: actual approved OCI publisher, independent signer
custody and anti-rollback witness, v9 global writers/restart quiescence,
actual host operator approval and Portainer-version-specific deployment
health, crash-safe original mail #381, generic plugins #394, and SQLite
source raw byte preservation #405. Release controller and live cutover
remain disabled. This new stack is ephemeral and always deleted in CI.

Upstream Portainer endpoint reference checked December 14 2026:
https://github.com/portainer/portainer-skills/blob/main/portainer-api/references/stacks.md
