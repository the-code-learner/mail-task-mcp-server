# Standalone signed fresh Core process (preproduction)

This connects the existing first-install HMAC/OCI receipt, independent
operator Ed25519 approval and signed first-party identity profile to one
independently executable Core+Rust process. No caller-supplied Python
objects or factories are needed in this explicit fresh-native mode.

**This is NOT the production `--core` entrypoint or a deployable service.**
It retains UID65532, networkless Linux, no /data, no Docker socket and the
original three explicit CI environment gates. Upgrade and recovery are
not accepted by this CLI.

## Required private inputs

Use the original owner-private installation intent and publisher root,
an independently pinned operator public key and its SHA256, a separate
consumption ledger, the first-party profile/key/state paths from #528,
and two additional disjoint private 0700 directories:

- Native bootstrap root with exactly `runner.sha256` (64 lowercase ASCII
  hex bytes, no newline, independently obtained from the signed source
  runtime), `tls.pem`, `tls.key`, four independent 32-byte files
  `fresh-witness.key`, `knowledge-event.key`, `scheduler-event.key`,
  `outside-head.key`, and empty `v10-outside-fresh-head-native/`.
  All files are owner-only 0600, single link, non-symlink.
- A separate empty 0700 IPC directory directly under /tmp, satisfying
  the original Runner's pre-existing kernel IPC directory admission.

The independently signed activation claim binds a canonical digest of
the native file hashes and exact directory device/inode identities,
in addition to the prior profile and original install evidence. Keys
must be distinct from each other, profile keys and original install HMAC
keys. Native Runner binary is fixed at /opt/postmaster/bin; the actual
compiled bytes must match its independent pin. The only startup
component identity is the existing import-free smoke probe, not any
user-selected plugin.

## Process interface

Invoke `python -m v10_owner_file_fresh_service_cli preview` with
`--explicit-preproduction-only` and the required path/pin options
(use `--help` for the exact names). The preview prints the canonical
claim, creates no SQLite or consumption marker, and grants no authority.
The independent owner signs the existing domain-separated Ed25519 claim
outside the service, then invokes `serve` with the same arguments plus
`--signed-operator-approval-file`.

The CLI refuses native startup unless the signed intent is fresh, the
profile and native files are exact, the candidate root is absent and the
IPC/outside HEAD directories are empty. The existing original HMAC
consumption and profile bootstrap markers must be durable before native
Core construction. All inputs are verified again before TLS and after
clean shutdown.

On successful readiness the process prints a bounded JSON event containing
only the local TLS port and negative production flags. Readiness is not
a health certificate. An independent caller must authenticate actual HTTPS
and MCP. SIGTERM/SIGINT enters the existing ordered native shutdown;
a clean_stop JSON event and exit 0 require the verified original install,
signed Core generation and independent outside HEAD. Failure returns 71;
SIGKILL produces no clean stop receipt. No automatic retry, rearm or restart.

## Validation and remaining work

The actual compiled-image acceptance now requires twelve cases: the
previous nine owner-file/profile cases and three new independent-exec
fresh service cases (real TLS and SIGTERM clean HEAD, missing approval
and changed native key/pin refused before SQL, SIGKILL with no clean
receipt and no restart). These use private disposable inputs only.

Still blocked: equivalent upgrade file-only source/generation/derivative
assembly; persistent auth/settings recovery and external monotonic
authority; live host writer fence; actual persistent Portainer stack;
effectful mail and extension reconciliation. No main/v9, real DATA/CODE,
production authority, real provider or release changes.
