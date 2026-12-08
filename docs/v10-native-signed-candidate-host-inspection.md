# Native OSS v10 Core — host-only signed plugin candidate inspection

**Development-only and explicitly not a plugin-installation, WIT dispatch or
MCP/HTTP tool.**

The real independent native Core now binds a
`NativeV10SignedCandidateReview` object to its exact authenticated
`TrustedCaller` and the same original private `CoreAuthorityLedger`
after fresh or prior-v9 migration verification and before local MCP
startup. A trusted host administrator may call its Python-only
`NativeV10Core.inspect_signed_candidate_by_host(...)` API.

This is the first actual native Core integration with the existing
`CoreSignedWasmPackageVerifier` and **durable**
`DurablePublisherTrustStore`. The latter contains only public Ed25519
publisher roots/allowlists and explicit host trust/revocation audit.
No package can bring its own publisher approval. A volatile trust store
is deliberately rejected for this native lifecycle.

## Exact, strictly read-only admission

The method requires *all* of the following original host inputs:

- Exact current native Core identity/tenant and a separately asserted
  authenticated Core administrator + affirmative host review. No caller
  identity or approval can be taken from the signed ZIP or a WIT import.
- Raw bounded signed ZIP bytes (maximum 8 MiB), exact installation ID
  and a **host-pinned** lowercase SHA256 digest, matched before ZIP decode.
- An existing genuine Core verifier bound to an owner-private durable
  Ed25519 publisher trust store; the full signed canonical manifest,
  separate `wit.json`, component digest/size, publisher allowlist and
  current trust revision must verify, including on the final read.
- The installation ID must not already be present in the Core
  installation ledger. A signature check must not silently bypass
  explicit signed upgrade/revocation rules.

The response is **only trusted host metadata**: publisher/plugin IDs,
signed package + component hashes, requested capabilities, WIT contract
version/digest/slot count, and explicit false statements for
`rust_runner_started`, `owner_resource_permissions_granted`,
`reviewed_core_service_bindings_approved`, kernel isolation and
`plugin_execution_admitted`. It never exposes private publisher
signing keys or original user messages. It does not compile Wasmtime
or even check whether the component's WIT exports match its manifest:
this requires the actual separately confined Rust Runner.

No new MCP tool, guest WIT capability, WebGUI route, network listener,
SMTP send or filesystem import path is introduced. There is no
persistent signed ZIP source or permission renewal in this review:
revoked publisher roots must fail on the next attempt.

## CI, isolation and future integration

The dedicated tests start the **actual native v10 Core** from fresh
nonroot staged state, generate new one-time Ed25519 signing keys,
persist just the public publisher trust and sign a canonical Component
Model fixture in memory. They verify an untampered pinned package, reject
an incorrect host pin, tampered signed bytes, spoofed actor/project,
missing administrator approval, revoked publisher or volatile trust,
and attempts to use preview for a previously installed package. The
original Core plugin-installation/audit/grants rows remain unchanged,
no Rust Runner is ever spawned and the local MCP catalog has **no**
new signed plugin install/inspect tool.

The real native v10 Docker image packages only the reviewed Python
verifier and WIT contract parser dependencies, **not** the Rust Runner
binary, original v9 mail runtime or a container controller. The
existing Core first-install/prior-v9-restore and no-execution regressions
also run on this branch.

This positive package provenance proof is ONE prerequisite and does
**not** authorize a community ZIP. Issue #136 remains blocked by actual
per-plugin delegated cgroup+private namespaces under Portainer, fresh
kernel/parent identity, host service/WIT review and every independent
resource-owner permission before any Wasmtime guest execution.
