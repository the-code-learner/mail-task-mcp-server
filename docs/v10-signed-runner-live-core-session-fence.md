# v10 original Core-bound signed Runner session leases and mid-read revoke

**Development-only signed Rust/Wasmtime proof, NOT native-v10 production
activation, not a Portainer image, no live v9 stack or user data.** The
user requires the complete v10 to be finished and all integrated CI
green before ANY testing/deployment on their machine.

## Critical difference: a valid running signed process is NOT authorization

The earlier Core signed Wasmtime installation verified Ed25519 publisher
origin, exact manifest, Rust process SO_PEERCRED PID/UID and Linux
seccomp/Landlock at load. A **previously obtained** `runner.client()`
object could otherwise keep the socket path and exact PID after Core
installed another signed guest, revoked a publisher, stopped the Runner,
or retired a WIT contract. A successful old install/IPC handshake is
not an evergreen Core permission grant.

This PR makes each exact live Rust process instance carry a
**one-time original-Core-owned authorization lease**:

1. After the genuine original host activation, publisher verification,
   exact WIT catalog pin and original signed package binding, the
   installer calls
   `SignedExternalRunnerSession.bind_original_core_authority_by_host`.
   It checks the original exact `CoreWitImportCatalog`, identical
   installed signed artifact SHA-256, installation generation, original
   signed `VerifiedSignedWasm` object and `CoreSignedWasmPackageVerifier`
   bound to the catalog. A merely valid Ed25519 manifest without the
   original active Core/tenant catalog does NOT create this lease.
   A second bind or a bind after stop is denied.
2. The originally trusted Core PID is permanently pinned even when
   the developer signed Rust worker runs without strict delegated-cgroup
   mode. Both `client()` and `flex_client()` now attach the SAME live
   original Core preflight callback. That callback checks original PID,
   child liveness, revocation event, the original persisted tenant
   installation/generation, publisher current trust revision and the
   exact Core-approved signed WIT contract; when strict kernel
   isolation is enabled it independently re-attests cgroup,
   seccomp, private namespaces and resource limits as before.
3. `stop()` sets a thread-safe irreversible revocation flag
   **immediately before process termination or cgroup cleanup**.
   A previously created client calls the current original Core lease
   before its IPC socket `connect()`, before EACH original resource
   callback and again after the host callback has read a scalar.
   Both existing 2-slot/v1 and signed bounded 3–8-slot/v2 protocols
   recheck the same lease **after** the host service returns but
   **before** sending any successful `host_result.value`. On denial
   the guest receives only a boolean failure frame, no scalar.
   Successful guest return is fenced again before the host accepts
   the proposal. This narrows the ordinary concurrency race; it does
   not claim perfect atomicity between an arbitrary later revocation
   and bytes already sent on the Unix socket.
4. Explicit durable reboot of a formerly active signed plugin requires
   a FRESH signed Rust process, full Ed25519 signature/old trust revision
   and original Core authority/journal verification, newly pinned
   WIT contract and a completely NEW per-process original Core
   authorization lease. It never inherits a pre-reboot Python client
   or renews a revoked user grant.

Existing service callbacks still perform their own original persistent
Core actor ACLs, selected-resource grant checks, service contracts,
idempotency and audit. This lease is an **additional** safety condition;
it cannot issue grants, access raw SQLite/credentials, bypass owner
permissions or invoke an untrusted guest when actual delegated cgroup
is unavailable.

## Genuine tests

- Original `tests/test_v10_signed_external_wasm_installer.py` now
  runs real Ed25519-signed Rust Wasmtime guest integration that captures
  a live IPC client and verifies: exact one-time original catalog
  binding, cached client after host `stop()` denied BEFORE socket
  access, cached client after original publisher revocation denied,
  exact original WIT contract retirement denied; process PID remains
  original supervised child and `stop()` cleanup remains idempotent.
- New `tests/test_v10_signed_runner_live_lease.py` exercises both
  two-slot and three-slot serialized original Core/Runner WIT
  protocols with exact Linux SO_PEERCRED PID/UID impersonation checks
  using a controlled fake Unix socket. The host service read returns
  a valid secret scalar but marks its original Core session revoked
  before returning. IPC must transmit ONLY the `host_result` failure
  envelope and never a `value`, even when the untrusted guest supplies
  a different well-formed invocation ID; the request must also be
  denied before `connect()` if already revoked.
- Real existing signed external WASM, durable signed package
  recovery/reboot, transactional signed upgrade and physical Docker
  Compose CI run those tests and all prior Rust/WIT/permission
  regressions. None connects to live Postmaster, Portainer or mail.

## Remaining production blocks

This remains **development-only**: `NativeV10Core.ToolCatalog._can_invoke`
remains false; no arbitrary community ZIPs, production SMTP, Portainer
deployment or feature-complete original v9 parity is being enabled.
Original permission owner approval, fully independently delegated
per-plugin cgroup v2 with strict Rust user/net/ipc/uts namespaces,
secure online Core services and complete lossless fresh/upgrade
installation remain mandatory release blockers under
[issue #136](https://github.com/the-code-learner/mail-task-mcp-server/issues/136).
No merging, release, YAML activation or testing on the user's actual
machine is authorized.
