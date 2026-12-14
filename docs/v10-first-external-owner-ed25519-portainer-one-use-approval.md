# v10 operator approval: a THIRD, independent Ed25519 authorization before Portainer POST

**Development-only, nondeployable. No user v9 stack, installed data,
actual Portainer, external GHCR, SMTP, release or production cutover.**

The real nine-service original DATA+CODE upgrade / fresh install, owner-signed
OCI artifact, original HMAC receipt and exact nondeployable one-file Compose
from #516 are cryptographic integrity proofs. They are NOT authorization
to change Portainer. The isolated controller in #516/#517 previously used
these proofs alone to create and delete a disposable v10 CI candidate.
This PR adds an **independent, explicitly signed operator approval** barrier
before the first Portainer POST, so approval cannot be silently inferred from
release signatures, success flags, an MCP call or possession of a v9 volume.

## One-use source and Portainer context

An independently provisioned operator Ed25519 key is **NOT** embedded in
Core, Runner, the candidate OCI image, the signed release signer, plugin
SDK, journal, Compose, MCP, Portainer request or environment. The trusted
host separately pins the 32-byte public key SHA256. A distinct private
0600 operator approval file contains canonical JSON with a detached raw
Ed25519 signature. The operator approval claim binds all of:

- Exact complete original signed nine-service v9 upgrade or fresh
  first-install mode, and the original source HMAC receipt digest.
- Existing Portainer v9 stack ID, complete v9 metadata digest
  (including its environment), and untouched original v9 Compose digest.
- Immutable candidate Compose SHA256, immutable signed OCI image-ref SHA256,
  exact unique NEW v10 candidate name (never the original v9 stack).
- Portainer endpoint ID, ephemeral real TLS CA SHA256 and local port,
  and exclusive private one-use job directory name.
- Exactly the restricted decision
  APPROVE_ONE_INERT_CI_CREATE_VERIFY_DELETE_ONLY. Never production
  readiness or live cutover, never arbitrary stack deletion.

The controller recomputes all challenge fields **AFTER independently
reopening the original signed DATA+CODE/OCI/HMAC bundle and reading actual
authenticated v9 Portainer metadata/Compose**, BEFORE creating its journal
and before any Portainer POST. It verifies independently pinned Ed25519
public-key identity and detached signature over canonical source/Portainer
claim (domain-separated from other signing flows). Any stale v9 metadata,
different original owner HMAC, source image, candidate Compose, TLS CA,
endpoint, job, operator signature or key pin refuses the new stack.

The controller also explicitly rejects reuse of the original signed OCI release publisher Ed25519 public key as the operator consent key: authentic release signatures must not self-approve an operator Portainer action. The verified operator approval record SHA256 is stored in the exclusive-
created fsynced HMAC-chained Portainer intent. The separate crash journal
readback from #517 additionally requires an externally pinned matching
operator approval SHA. Neither this readback nor a valid signature grants
automatic replay of ambiguous POST/DELETE or can mutate any original v9
stack. A real Portainer token is NEVER used: the endpoint is a disposable
private TLS CI protocol simulator, not the external operator's production
server. The signer is actually generated IN THE CI FIXTURE (not a human),
so operator_real_world_identity_verified=false and
operator_key_independent_real_host_provisioning_verified=false.

## Acceptance

- 13 real HTTPS Portainer protocol cases, 17 real owner-HMAC crash journal
  physical safety cases, and 15 independent real Ed25519 operator approval
  cases = **45 dedicated tests** in one focused workflow, zero skip.
- 18 actual source-built Core+Rust Docker OCI first-party nine-service
  original upgrade/fresh + signed source TAR + owner-HMAC Compose +
  independent Ed25519 operator signature + actual ephemeral Portainer TLS
  tests; includes eight new fail-closed unsigned/foreign signer/foreign
  TLS CA/wrong source Compose/wrong job/changed signer pin/original v9
  Portainer env drift cases before any unauthorized POST.
- All original DATA+CODE and its rollback must stay byte-for-byte unchanged.
  Every positive result remains production_ready=false and
  live_cutover_authorized=false.

## Still blocked

This is **NOT real-world human identity verification or a deployment
controller**: a CI actor signs a synthetic disposable approval. A real
operator must provision a separate protected signing key, fixed out-of-band
trust anchor, freshness/anti-replay witness, explicit preview in WebUI/MCP,
real-user confirmation and approved, independently supervised Portainer
deployment. Real released GHCR signer custody/provenance, global original
v9 writer freeze, activation/health rollback, scheduled email #381,
plugin outbox #394 and original SQLite physical drift #405 remain
mandatory release blockers. Never use these CI-only approval functions
to bypass required live cutover consent or change a user's v9 environment.
