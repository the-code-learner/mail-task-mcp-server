# v10 OSS — Real signed WASM WIT imports into typed Core provider GET

**Stacked development-only draft after PR #180. No deployment, no merge, no live MCP or WebGUI integration.**

## Why a second signed manifest

The existing Core has two independent, useful security boundaries:

- **Signed Wasmtime Component Model:** a Publisher-trusted Ed25519 bundle with a canonical SHA256-pinned, reviewed WIT import manifest. The Runner is isolated from network, filesystem, Core databases and credentials; it makes typed callback requests over a nonroot Linux SO_PEERCRED-authenticated Unix socket.
- **Host-only outbound HTTP and typed provider read:** Core-controlled exact destination, actor session/ACL/grants, provider secret revocation, per-generation rate quota, public-IP DNS/SSRF blocking and TLS deadline. Raw external HTTP responses must not be sent to a guest.

Previously those were separate development proofs. This slice joins them using the **existing** `postmaster:core-services/scalar-services@0.1.0` WIT ABI and its two bounded numeric slots. It does **not** make a generic HTTP API or dynamically add an arbitrary WIT interface.

There are now exactly **two allowed signed fixture contracts**, selected by full canonical equality during Core installation (not by a guest or the text name of a capability):

| Slot | Original contact-only contract | New mixed contract |
|---|---|---|
| 0 | `contacts.read_engagement`, requires selected `contacts.list_full`, 0–5 | Exactly the same contact service and grant |
| 1 | `contacts.read_priority`, requires selected `contacts.priority_view`, 0–3 | `provider.read_scalar`, requires selected full `provider.read_scalar`, boolean 0–1 |

The trusted publisher must sign the exact new `wit.json` digest plus the sorted declared capabilities. A signed but unreviewed alternate contract is rejected before the Runner is started/activated. The existing Rust guest WAT continues to request scalar slots 0 and 1 and proposes `100 + 8×contact + provider`. For the mixed manifest the host independently bounds the provider scalar to 0/1 even though the unchanged Rust fixture allows 0..3 at slot 1.

## Core control path

1. The installer verifies the Ed25519 signature, component SHA, signed WIT contract digest and explicitly allowed manifest; Rust recompiles the actual signed bytes and verifies the exact two-slot import/export ABI before Core activates the installation.
2. The Core WIT catalog pins that **signed artifact + tenant + installation + generation + manifest hash**, independently of permission grants.
3. For each invocation, the Core preflights original selected `contacts.list_full` and `provider.read_scalar` WIT service grants and actor ACLs, both under the same verified caller session and signed installation. It also checks the separately approved service contribution.
4. The actual Rust guest imports scalar slot 0: a bounded Core contact value is read from the Core-owned SQLite domain with original grant+snapshot/revision validation.
5. The same guest imports slot 1: the Core-only provider service independently preflights the **third** selected `network.http.request` grant for an exact, preapproved destination with `visibility=none`; the HTTPS transport enforces its existing signed-generation quota, isolated DNS, public IP pinning, verified TLS, deadline and optional Core-managed credentials. The Core projects the untrusted JSON to one boolean. No provider JSON, URL, authorization header, token or full session crosses IPC/WIT.
6. Only a fixed numeric Core callback response is sent back to Rust. The Runner checks IPC invocation ID, exact manifest SHA, component generation, single use of each declared slot and approved bounds.
7. The Core checks the guest's complete proposal, rechecks **both original WIT grants**, the contact revision, the **original HTTP grant**, signed publisher trust, session, installation and the WIT manifest again before accepting a proposal. A revoke/regrant or retired signed contract cannot legitimize a stale result.
8. The Core closes both per-invocation leases in `finally`, including timeouts and guest traps. No production contact/message mutation or external POST is authorized by this read.

## Test evidence

The new suite `test_v10_signed_mixed_provider_wit.py` tests missing grants without DNS/Runner, a real domain-backed contact with synthetic HTTPS JSON, output redaction, network and WIT revocation **after remote fetch but before Core finalization**, signed manifest retirement, POST endpoint rejection, request replay and strict typed output.

On CI with a compiled Runner binary, the same test path also:

- Generates an ephemeral Ed25519 publisher key in memory and signs a real WASM Component Model artifact plus the alternate canonical WIT manifest.
- Loads the signed bytes into a fresh OS Rust Runner through its bounded stdin pipe; checks kernel Unix SO_PEERCRED and signed generation.
- Executes the actual Wasmtime guest, receives distinct slot 0/slot 1 callbacks over the authenticated Unix socket, performs a Core-owned provider GET through a deterministic synthetic TLS peer, and receives only the bounded scalar proposal.
- Revokes the signed generation's network grant and proves a second invocation cannot reuse authority or emit another remote request.

Existing signed package and contacts-only WIT tests are rerun to detect regressions.

## What remains intentionally unimplemented

- The Runner WIT ABI still has exactly two fixture slots and one fixed guest export. This is **real signed WIT integration for one reviewed mixed contract**, not general runtime dynamic imports or a future capability-discovery UI. Those will need a separate versioned WIT evolution and policy review.
- HTTP in this new cross-process test uses a mock peer rather than a real external provider. Real TLS/SNI and an interrupted slow HTTP response have been tested independently in PRs #175 and #179, but no LinkedIn/WhatsApp account or live credentials are used.
- Only a provider **read** and a bounded boolean scalar are allowed here. Sending messages, OAuth refresh, provider-specific side effects, WIT schema expansion, distributed control plane and publisher approval UX remain separate.
- Host-side actor identity is a trusted test assertion, not a production authentication handler. The API is not linked into the active Portainer runtime.

No closed-source or SaaS-specific code is included.
