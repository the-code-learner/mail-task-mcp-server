# v10 — original eight-service Core watchdog across actual HTTPS crash/restart (CI only)

**Stacked OSS-only draft:** builds on #339's GREEN certified HTTPS/TCP → MCP RS256 JWT → original owner grants → signed Rust Wasmtime guest, and inherits earlier actual eight-service Core state and five-container *synthetic* original v9 migration/rollback rehearsal. No main merge, daemon promotion, release, real Portainer, real user-v9 volume or external SMTP/IMAP is involved.

## Remaining gap addressed

The earlier #332 original eight-service Core watchdog ran **three distinct real nonroot Python children**, but communicated Core health primarily through private stdio plus *in-memory* ASGI requests. #336 proved **actual TLS/HTTPS** requests against original eight-service Core but constructed temporary web servers within one Python test process. #339 joined a genuine certificate-verified TLS ingress and original MCP JWT/owner permission → Rust/Wasmtime execution, but its test server was not independently process-supervised or subjected to a real unexpected process death.

This milestone introduces **four individually started child processes** under an *independent parent watchdog* running inside the source-built Python3.12.16/66-hash-locked-wheel/Wasmtime offline read-only OCI. The watchdog generates a new ephemeral x509 root and server key *per process* in private disposable tmpfs and passes only paths via a constrained developer-only process environment. The child constructs the **actual original eight-service Core** (file store, broker, knowledge, signed JWT+MCP SDK, mail-account/scheduler/tracking/analytics readiness) and starts a genuine Uvicorn HTTPS server bound to 127.0.0.1 with port 0. No mail or scheduler workers are started. The watchdog authenticates the real **TCP** listener independently using its original per-child trusted x509 CA and verified IP hostname. The fixture's original signed JWT is supplied only once over the parent's non-logged private child stdout pipe. Never place the synthetic bearer in CI logs, JSON reports or test assertions.

The watchdog performs **three independent HTTPS+MCP read probes in each child**, with independent native signed Core readiness checks. A valid original signed MCP FileStore list must return HTTP 200; an unauthorized delete, missing JWT and hostile HTTP Host must return HTTP 403. Fresh session-manager lifespans are established once per genuine child.

## Four concrete lifecycle phases

1. **Graceful shutdown:** signed HTTPS and actual MCP SDK reads repeatedly succeed; private STOP closes the real Uvicorn listener and original SDK lifespan, and original frozen v9-shaped fixture sources + encryption keys are rehashed after shutdown.
2. **Actual abrupt death:** a *different* running original Core responds successfully to real TLS and JWT requests; the parent sends **SIGKILL to its complete process group**, requires the OS exit status to be signal 9, and independently tests that its exact TCP listening port has closed.
3. **Fail-closed synthetic scheduler tamper:** a new independently verified Core receives real TLS traffic, then only its private disposable candidate scheduler copy is changed to \`sending\` without authorizing any outgoing mail. Core original readiness must revoke, the **independent watchdog HTTPS request** must now receive HTTP **503**, and the process must stop with original frozen sources+keys unchanged.
4. **Clean subsequent restart:** the watchdog creates an entirely new original Core process, brand-new Uvicorn/MCP lifecycle and independently trusted x509 leaf. Twelve total signed parent HTTPS/MCP probes and four *different* OS PIDs are required; all four process groups must terminate. No stale listener/credential/worker can be treated as accepted.

The original Core and watchdog never install plugins, exercise SMTP/IMAP egress, access user data, copy operator secrets, publish ports or enable a live cutover. The original signed Rust/Wasmtime guest remains tested by the inherited independent #339 real TLS/MCP/owner guest step, but **the watchdog does not invoke that guest itself**. This boundary is explicitly documented rather than conflating independent CI proofs.

## New source, admission and offline OCI

- \`ci/v10_container_supervised_https_child.py\` — child-only original eight-service Core read-only HTTPS lifecycle; exact nonce and private synthetic TLS paths.
- \`ci/v10_container_supervised_https_watchdog.py\` — parent-owned original process groups, private control pipe, independently certificate-verified x509 TCP, hard bounded deadlines, crash injection, original HTTP 503 after tamper, fresh restart.
- \`tests/test_v10_ci_supervised_real_https_restart_gate.py\` — 12 static fail-closed source guards.
- \`--ci-watchdog-real-https\` — **strictly** a one-shot CI-only entrypoint mode in the same pinned OCI build and script. GitHub Actions uses \`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true\`, nonroot UID65532, no host port publishing, no bind mount, no Docker socket, and a private \`/tmp\` tmpfs. The step asserts one JSON proof, four different PIDs, 12 parent HTTPS/MCP rechecks, positive crash/recovery and tamper 503 evidence, zero SMTP/IMAP and explicit production refusals.

Existing 129 static source tests, the original 125 signed Rust tests, 12 authenticated SDK tests, 6 real original MCP→Rust tests, 3 real TLS/MCP→Rust tests, original eight-service TLS tests and five-container v9 compatibility rehearsal remain in the CI workflow.

## What success cannot establish

This is bounded **preproduction process supervision**, not the complete unbounded production daemon or deployment manager. Its synthetic signed JWT is transferred inside a local CI-only pipe, not an operator login mechanism. Although actual TCP and x509 are used, there is no public Cloudflare ingress, signed durable deployment orchestration, real SMTP/IMAP send/retry safety, external credentials, real user-v9 migration, process-level persistent production data, or end-to-end disaster recovery.

This guard must never be treated as permission to run on the user's machine. The original v9 remains untouched: \`production_ready=false\`, \`live_cutover_authorized=false\`. The remaining priority is source-signed durable production packaging + fail-closed mail sender reconciliation + validated backup/rollback of all real legacy resources before first user-machine test.
