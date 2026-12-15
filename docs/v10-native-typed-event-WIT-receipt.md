# Native typed event WIT envelope (#394)

The real source-attested Knowledge and Scheduler event flow no longer
delivers just a numeric smoke discriminator. The new reviewed fixed WIT
contract postmaster:native-events/opaque-event@1.0.0 sends an enum event
kind, the full 128-bit generic event ID, a 128-bit scoped opaque resource
handle and the full 256-bit existing authenticated source-context digest.
The digest binds the original source event ID, domain, event name,
resource, source time, tenant and principal under the existing HMAC
source/link audit; raw private body, source ID, owner, project or
recipient are not forwarded. No new payload journal is introduced.

An exact schema digest pins the ABI across the surface registry, signed
selected resource consent and generic HMAC event/attempt WAL. The Core
re-audits source and consent before durable prepare and immediately
after the irreversible in_doubt arm, before typed IPC. Unknown schema
refuses before prepare; no downgrade to numeric native delivery.
The exact kernel-parent-authenticated Runner checks schema, field count,
u64 bounds, artifact identity and generation before the real import-free
Wasmtime call. Guest fixture consumes all nine typed fields; its
deterministic u64 checksum is checked by Core, then exact typed payload
hash, schema, result, artifact and claim are sealed in terminal receipt.
Checksum is not a cryptographic proof or provider acceptance. No source
plaintext, no guest resource selector RPC or guest effects, no replay.
The old non-native smoke WIT export/receipt remains for regression.

Actual source-migrated Knowledge and Scheduler tests require the typed
receipt and a new wrong-schema denial despite a selected owner grant
(7 -> 8 mandatory zero-skip actual cases). Rust validates malformed ABI
and generation plus deterministic full-field fixture result.

This advances typed event metadata delivery, not arbitrary package
execution, brokered content retrieval, effectful external dispatch or
production readiness. All remain explicit blockers; no real providers,
production data, plugin ZIP activation or deployment.
