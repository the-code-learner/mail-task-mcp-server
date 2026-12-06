# Postmaster MCP v10 — typed guest-selectable Core service imports

**Isolated draft stack on #159.** Development-only; not imported by the installed Postmaster MCP server, mail runtime, MCP tools or WebGUI. No production data, installation, release, Portainer YAML or live account credentials changed.

## What changes compared to the Core service registry in #159

The earlier Component Model guest can request only one fixed, zero-argument `read-engagement` service. This branch adds a **new actual Wasmtime Component Model world** `postmaster:core-services@0.1.0` with the imported typed function `scalar-services.read-scalar(slot: u32) -> u32`. The untrusted guest chooses the selector at runtime. The Core resolves that choice to a fixed registered service and checks an independently approved grant on every call. Unlike a generic unrestricted remote procedure call, the guest can choose **only** slots explicitly supported by this WIT fixture and Core invocation context:

| Guest slot | Trusted Core service | Exact permission + actor ACL | Return |
|---|---|---|---|
| `0` | `contacts.read_engagement` | `contacts.list_full`, `scope=selected`, `visibility=full` | `u32` 0..5 |
| `1` | `contacts.read_priority` | `contacts.priority_view`, `scope=selected`, `visibility=full` | `u32` 0..3 |

`contacts.priority_view` is a synthetic development-only resource-read capability. It does NOT grant contacts.edit, outbox delivery, writing, email sending or access to the actual Postmaster contacts store. The Core requires the actor/resource ACL **and** plugin's exact tenant+installation+digest+generation scoped grant for each slot, independently. Both have to be approved before opening the Runner IPC socket: a grant for slot 0 alone never implies slot 1. User approvals remain host-only, never callable from Wasmtime.

## Real Wasmtime execution and authenticated per-service IPC

1. The authenticated Core selects the active `contacts.service.lookup` service contribution for the exact installed plugin, identifies the resource/contact and issues two *independent* `CoreInvocationContext` leases via the existing `CoreInvocationServiceRegistry`. Each context holds the original trusted Core session, actor ACL revision, grant ID, selected resource and plugin generation. The guest receives **none** of those objects.
2. Core mints one fresh unpredictable 128-bit `invocation_id` for the *outer* Wasmtime run and sends it with verified plugin identity/digest/generation over the Linux kernel `SO_PEERCRED`-authenticated private Unix socket.
3. The compiled development WAT guest calls the real typed WIT import `read-scalar(0)`, then `read-scalar(1)`. The Rust linker accepts exactly 0 and 1, each at most once per invocation; missing/duplicate/invalid requests trap. Each callback is sent over the **same authenticated IPC connection** with only `{v,type:host_import,invocation_id,slot}`.
4. Core maps each slot to an independently registered and preapproved trusted host service, verifies the original grant and session in its broker ledger and reads that one bounded scalar only under a paired Core-domain + broker SQLite `BEGIN IMMEDIATE` transaction. No data are read at preflight. Responses include the same correlated ID and slot; Rust rejects swapped or malformed replies and invalid numeric bounds.
5. The fixture guest returns the untrusted calculation `100 + 8*engagement + priority`, bounded by 100..143. Core checks that this equals its own actual accepted read values, then revalidates the *original* grants/session/ACL/plugin installation and each source contact revision before returning a host-only proposal. Denials/traps/timeouts close all live Core contexts.
6. No Core writes, message sends, outbox events, external connections or direct plugin DB access. Existing development WIT fixtures and prior protocol operations are preserved.

## Tests and regressions

`tests/test_v10_wit_typed_multiservice.py` tests separate grant/ACL checks (one cannot substitute for another), selected vs broad scope and no visibility, cross-tenant/contact denial, forged surface or artifact, unsupported/duplicate/omitted slots, forged guest proposals, grant revoked/reapproved between callbacks or after both reads, ACL/session revocation, source record revision changes, service retirement, timeout-closed contexts and independent repeated calls. Real compiled Rust/Wasmtime on nonroot Linux verifies the actual two guest WIT calls, end-to-end typed IPC with same invocation ID, original source SQLite reads, revocation mid-WIT and unmodified Core data/outbox.

The dedicated `.github/workflows/v10-wit-typed-multiservice-ci.yml` workflow compiles and tests the actual Rust Component Model and runs the new real IPC and previous Core registry/CRM/WIT/tenant/grant/authority suites. Existing Runner workflows are also triggered by Rust changes.

## Non-production scope and known limitations

- The WIT ABI supports exactly two fixed `u32` selector values in a trusted **development fixture**. Host registration of other services remains possible, but they are NOT automatically exposed to third-party WASM; production needs a versioned per-plugin WIT import catalog, declared installer capabilities and signature verification.
- Core service registrations are trusted in-process code only; plugins cannot register new services, grant themselves permissions, select another tenant/resource/account, or call other plugins yet.
- The CRM domain is synthetic SQLite, not production Postmaster contacts. A separate audited field-level integration is required before exposing real contacts.
- The two Core field reads and final validations are separately fenced, not one global snapshot across guest execution. A mid-flight record change will reject inconsistent revisions, but there is no remote/distributed or WAL transaction guarantee and no rollback of values already disclosed to a guest. Read results may become stale after final validation, and no host-side effects are allowed.
- Memory/fuel and IPC bounded timeouts are enforced; Python cancellation does not kill a stuck OS thread. Production requires process supervision, quotas, sandbox hard kill and concurrent-session attestation before live use.
- No dynamic plugin installer, arbitrary HTTP/filesystem imports, WhatsApp/LinkedIn connectivity, actual email Core access, deployed WebGUI plugin interface, or production runner startup are introduced.

**Keep stacked PR draft; do not merge/deploy or alter Portainer's single-YAML deployment without separately approved release gates.**
