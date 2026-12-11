# Postmaster MCP v10: Core/Plugin Repository Ownership (OSS)

**Normative source boundary. Preproduction only.** This does not grant installation, release, migration cutover or plugin code execution authority.

## Owner decision

WhatsApp is **not part of Postmaster MCP Core**. It lives in the independently versioned repository
[the-code-learner/postmaster-plugin-whatsapp](https://github.com/the-code-learner/postmaster-plugin-whatsapp),
with its own package, manifest, CI, security updates, WebGUI contribution,
MCP tool descriptors, protocol code, media handling, pairing, credentials and
releases. The historical v9.9 RC in Core PR #48 and follow-up PR #385 are
archival migration inputs only; both were closed unmerged. PRs #388 and #389,
which accidentally built WhatsApp media logic inside v10 Core, were likewise
closed unmerged. Do not recover any of those provider-specific files by
re-basing their heads onto the v10 Core chain. The retained original branch
commits are not production assets.

The current **Core-only v10 feature branch resumes from PR #387**, before
#388/#389, with its source-backed migration, signed original SMTP owner
consent and isolated runner tests intact. The correct v10 Core surface
consists of **generic capabilities**:

1. Signed, independently installed and verified plugin artifacts, with
   installation/generation/artifact identities pinned by the Core host.
2. Isolated Wasmtime plugin execution through authenticated WIT/Unix IPC,
   without sharing the Core interpreter, privileged Docker socket, host
   environment or direct tenant SQLite filesystem.
3. Per-tenant, per-installation, per-artifact, per-generation permissions,
   selected-resource ACLs, owner revocation and Core-owned audit.
4. Type-safe, provider-neutral service APIs for email, file, event, filter,
   system settings, scheduler, HTTPS egress and WebGUI contribution. The
   Core enforces scopes rather than embedding provider operations.
5. Progressive MCP tool discovery: the Core exposes stable generic catalog
   mechanisms and only lists a plugin's tool schemas when its installation
   is active, authorized and discoverable. No uninstalled or disabled plugin
   contributes tools.
6. Source-pinned v9 DATA+CODE backup/migration, clean install, independent
   rollback and signed/atomic v10 deployment. Never install on the
   operator's machine until full acceptance and explicit authorization.

The *external plugin* owns URL/host semantics, media key parsing,
protocol-specific schemas, QR pairing, transport, third-party SDKs, provider
authentication and provider-specific error translations. A standalone plugin
may propose a **generic** broker capability under a reviewed WIT version
contract; it must not cause the Core to import or ship plugin-specific
business logic. An opaque plugin-supplied media reference or descriptor hash
is not a Core grant: the trusted host must independently verify provider
claims, scoped ACLs and egress policy before issuing one-use authority.

## CI enforcement

The stdlib-only source check at
scripts/v10_core_plugin_repository_boundary.py scans all Core Python
modules and rejects:
- WhatsApp/v9.9 source trees and vendor-named Core files;
- imports of arbitrary external plugin packages from the trusted Core
  interpreter, as opposed to sandboxed WIT calls;
- provider-named function, class, variable and attribute symbols;
- hardcoded WhatsApp/Meta media CDN URL or provider-specific WIT ABI
  constants inside any Core module;
- WhatsApp-specific v10 Python tests, CI probes or feature workflows
  accidentally added in the Core checkout;
- source symlinks, missing source roots and unparseable Python.

The guard explicitly **permits** generic network/file/media policy brokers
without provider names, and ordinary explanatory documentation referring to
the separate external plugin repository. The test suite contains both
positive generic-core cases and negative adversarial examples.

Workflow .github/workflows/v10-core-plugin-repository-boundary-ci.yml
compiles the source gate, runs 11 offline tests and verifies the actual
v10 checkout. All checks use an isolated runner; no plugin install,
network connection, WhatsApp pairing, user data or v9 deployment is required.

## Residual blockers

This is **repository ownership policy**, not proof that arbitrary ZIP plugins
are safely sandboxed. The actual signed installer, capability broker,
dynamic WIT catalog, UI, authenticated provider-independent network
egress, migrations and rollback still require their own end-to-end gates.
Issue #136 remains an independent release blocker. This public OSS
repository contains **no SaaS or closed-source functionality**.
