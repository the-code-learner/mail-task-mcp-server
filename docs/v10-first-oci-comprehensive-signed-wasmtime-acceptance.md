# v10 — unmodified signed plugin and Wasmtime full-chain inside original offline OCI

**OSS-only candidate, stacked after #333 → #332 → #331 → #330.**
The files and tests in this PR describe a **CI-only runtime acceptance gate**;
a green result is deliberately not an operator authorization for deployment.

## Goal

The previous genuine first-party original Linux OCI tests prove Core/Runner
startup, live eight-service ASGI/JWT/MCP/knowledge/broker/mail read-only
readiness, inherited Linux seccomp+Landlock for the original Core, and
70 synthetic migration/rollback cases. They **do not** by themselves
verify the numerous original separately implemented plugin subsystems
together under the actual Python 3.12.16/66-locked-wheel/Wasmtime image.

The next acceptance step runs **125 genuine original source tests** across
**17 exact first-party unittest classes in 16 original modules**, each class
in a **fresh separate Python interpreter**, inside the
**same source-authenticated, immutable digest-pinned image**, with its original
compiled 128-crate Rust Wasmtime Runner. The reviewed test selection is
pinned by both source class identity and exact per-class test count.

## Original source integration matrix

| Functionality | Source suites and cases |
| --- | --- |
| Real original Ed25519 publisher and actual signed Wasmtime installation | `test_v10_signed_external_wasm_installer`, 15 package negative cases + 10 real guest load cases |
| Durable signed owner approval and revocation | `test_v10_signed_owner_wasmtime_e2e`, 4; `test_v10_signed_wit_durable_e2e`, 4 (including two separate Core processes) |
| Full Access JWT and resource-owner WIT/browser grant integration | `test_v10_signed_access_owner_wasmtime_full_chain`, 11 |
| True test-only TLS, pinned CA and SNI, redirect refusal, in-flight revoke | `test_v10_signed_wit_real_tls`, 5 |
| Actual two / three / four imported Wasmtime Core service callbacks | `test_v10_signed_mixed_provider_wit`, 2; `test_v10_signed_bounded_wit`, 2; `test_v10_core_reviewed_wit_dispatch`, 2 |
| Real guest-initiated Core contact import with zero unauthorized access | `test_v10_guest_wit_core_import`, 6 |
| Owner browser consent and durable WIT owner resource assignment | `test_v10_signed_wit_owner_consent_web`, 9; `test_v10_signed_wit_owner_assignment`, 11; `test_v10_signed_wit_owner_grant_flow`, 12 |
| Signed permission reviewer, admin review and admin console | `test_v10_signed_wit_permission_review`, 10; `test_v10_signed_wit_admin_flow`, 10; `test_v10_signed_wit_admin_console`, 9 |
| The real original Rust guest seccomp kernel probe | `test_v10_signed_worker_seccomp`, 3 |
| **Total** | **125 original cases, zero skips or expected failures allowed** |

**Cross-class isolation is a mandatory security property:** original
fixture classes replace the Core HTTPS transport temporarily for controlled
unit tests. Running them serially within one process can retain an earlier
`FakeConnection` patch, causing a later TLS redirect test to falsely
accept a response without reaching genuine SSL/HTTP. A regression in the
first combined CI run exposed precisely that risk. Every reviewed class
now executes under its own new Python subprocess and receives an independent
source/Runner hash check and exact-case, zero-skip result receipt. The
supervisor never logs raw assertion tracebacks containing JWTs, signing
keys, emails, provider responses or system paths. Every process group is
terminated before the next class starts. This preserves the strict 125
integration tests instead of weakening TLS policies to make a run green.

The plugin suite does not use a mock Runner to claim signed WIT support:
actual Ed25519-signed components are transferred to the original Rust ELF,
then execute through original Unix peer credential WIT callback channels.
Real grant revocation and dangerous cross-tenant cross-owner access must be
refused before or after actual execution as appropriate. Cloudflare Access
credentials and test HTTPS CA/private signing keys are **ephemeral synthetic
CI fixtures**; the actual outbound network is disabled. Local TLS runs
against an ephemeral loopback test server only.

## Fail-closed execution and isolation

`ci/v10_container_signed_plugin_full_chain.py` imports original source tests
but strictly rejects any class defined in a different module, any change
in reviewed test counts, skipped cases, expected failures, failed tests,
unsigned Runner source, unexpected v9 runtime imports, or the absence of
a nonroot (UID 65532) networkless source read-only filesystem. No user
`/data`, v9 runtime, Portainer, SMTP/IMAP secret, delegated host cgroup,
Docker socket, host bind or external network is available.

A **fifth separate OCI container** runs `--ci-signed-plugin-full-chain`
with `--init --network=none --read-only --cap-drop=ALL
--security-opt=no-new-privileges:true`, limited CPU, 3 GiB memory, PIDs
and a private `/tmp` tmpfs. Docker inspect must confirm no bind mounts,
no privileges and nonroot identity before the 125 original cases run.
A bounded `timeout` aborts the whole acceptance if execution stalls,
and the parent always force-removes the disposable container. The original
Rust Runner seccomp probes execute *inside subprocesses* — never attach a
filter to the parent CI process.

All previously passing acceptance gates — actual Core/Runner, 70 source
original v9 upgrade and rollback cases, 3 non-kernel and 3 kernel-fenced
eight-service Core child lifecycles, and source pin/sandbox tests —
remain separately REQUIRED and are rerun before the signed plugin gate.

## Scope of this work, remaining release blockers

This is **real isolated integration of existing original implementation**,
not a new production v10 plugin installation runtime. The signed guest and
Core business methods are exercised with synthetic, read-only data, not
real contact/provider or SMTP credentials. This acceptance does not prove
a full production daemon can serve a persistent network ingress, safely run
the scheduler workers or route all possible plugin service APIs.

The signed guest uses the original Rust guest seccomp probe; it does not
claim a production-grade combined cgroup-v2 + network namespace + Landlock
sandbox on the deployed user's machine. A full delegated host and release
attestation remain separate operator acceptance requirements.

Release admission remains explicitly **FALSE** for
`upstream_oci_publisher_signature_verified`,
`real_production_plugin_installations`,
`full_v10_daemon_operational`,
`real_user_data_loaded`, `production_ready` and
`live_cutover_authorized`. Neither this PR nor a green GitHub run may
publish an image, merge to `main`, change Portainer, access the user's
existing installation, connect to external email providers or perform a
real v9→v10 cutover.
