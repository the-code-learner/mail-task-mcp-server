# v10 OSS — durable SMTP pretransport WAL, original v9 source pin and five-container crash quarantine

**Preproduction draft stacked on #341, NOT a deployable service.** No real user-v9 data, live SMTP/IMAP, cloud Access, Docker socket, real Portainer, published port, host bind, credentials, real owner authorization or real SMTP provider connection is reachable by these gates. The active v9 and its queues remain untouched.

## Actual v10 library delivered

\`src/postmaster/core_v10_smtp_handoff_journal.py\` is an actual first-party Python 3.12 durable Core building block — not a mock. It requires a preexisting **0700 nonroot-owned directory**, stores a **0600 SQLite** journal and accepts an explicitly requested new origin. It refuses root, foreign owner/mode, path symlinks, broken schema and implicit automatic journal creation. Every command opens real SQLite connections, uses **WAL + PRAGMA synchronous=FULL** and an atomic \`BEGIN IMMEDIATE\` compare-and-swap transaction. Original operation and composer-idempotency identifiers are kept **hashed using a per-journal random salt** (no plaintext account/recipient/subject/body). Schema is fixed, state transitions explicit and each transition appended to an event chain, checked alongside \`PRAGMA integrity_check\` and foreign key consistency on restart. The local self-checking event chain is **not cryptographically signed evidence of integrity against a malicious disk writer**; a trusted off-host source and storage snapshot remain required.

A caller can \`prepare()\` a verified original v9 scheduled job (source V3 manifest sha256, #341 original scheduler × ReliabilityStore replay digest, approved payload digest and selected new runtime-generation hash). Preparing the exact same original job with unchanged authoritative evidence is idempotent. A changed original manifest, payload, generation or reused original composer idempotency key fails closed. Preparing does **not** enable a mail worker or invoke SMTP.

Before any hypothetical SMTP provider is allowed to perform network I/O, \`arm_before_any_transport()\` writes **\`in_doubt\`** with \`attempt_count=1\` and a one-time claim-token hash, appends the state transition and commits FULL synchronous WAL. **Only after SQLite COMMIT returns** is a short-lived opaque ticket returned to the original caller. **This library never invokes a provider.** A crash even immediately after the commit is conservatively considered an ambiguous SMTP handoff. No process, restart, duplicate RPC, stale generation or rollback is able to re-arm the same original job. This avoids claiming exactly-once delivery where SMTP has no such guarantee.

A still-running caller that actually observed a definitive server-accepted result may call \`confirm_server_accepted()\` **with its ephemeral in-memory ticket**; a wrong token, changed generation, stale or twice-used ticket is denied. A crashed process loses that ticket and cannot obtain another. Alternatively \`hold_for_operator_review()\` may mark a still-ambiguous operation as permanently **\`operator_review\`**, not as a new pending send. It **does not authenticate a real operator**; future Core signed owner authority integration remains mandatory and no automatic retry/release method is offered. The API's \`explicit_owner_send_authorized=True\` is a development-level *caller-side assertion*, **NOT** a production authorization grant by itself.

The immutable per-operation states are \`held → in_doubt → accepted\` OR \`held → in_doubt → operator_review\`. There is **no** \`in_doubt → held\`, retry, reserve-takeover, auto-unquarantine or resumable SMTP transport API.

## Real original v9 integration and independent POSIX tests

\`tests/test_v10_core_durable_smtp_handoff_journal.py\` has 23 test methods using the actual first-party SQLite journal, checked full WAL, original source drift, new source generation denial, idempotency collisions, forged tickets, tampered event chain, ambiguous crashes, irreversible operator hold and POSIX ownership.

Two high-value tests use **distinct OS processes**, not mocks: **five** children race to arm the same physical journal and precisely **one** must succeed; another child actually **commits before sending** and receives Linux \`SIGKILL\` (exit \`-SIGKILL\`). The next independent Python interpreter must reopen the committed \`in_doubt\` journal and refuse any duplicate.

\`tests/test_v10_durable_smtp_original_nine_source.py\` adds five more original full v9.8-era service integration tests with the original \`ScheduledEmailService\`, \`SchedulerEngine\`, \`ReliabilityStore\`, FileStore, mail accounts and knowledge/contacts, immutable source-pinned V3 backup and staged parity. They bind the actual #341 cross-ledger digest to the new journal, and refuse a newly \`sent\` SMTP attempt, an unsubscribe later than scheduling, or changed original manifest/generation. The full **28 cases must pass with zero skips**, under offline nonroot Linux.

## Five independent new OCI containers on ONE separately created durable Docker volume

\`ci/v10_container_durable_smtp_handoff_probe.py\` and the existing strictly whitelisted candidate boot entrypoint implement the following exact, independently started Docker phases:

1. **\`seed\`** — construct original nine-service v9 synthetic source and pinned offline V3 backup, separately source-audit the original scheduled/SMTP/recipient cross-ledger, copy only the two actual source SQLite files to an isolated read-only-in-use synthetic directory, create durable journal and prepare one original scheduled operation. No send, \`held\`.
2. **\`kill\`** — a DIFFERENT new OCI instance reopens the original pinned source and the SQLite journal, commits the original pretransport transition to \`in_doubt\`, emits a redacted single JSON proof, then its actual Python process calls \`os.kill(os.getpid(),SIGKILL)\`. GitHub Actions must inspect the **actual Docker exit code 137**, not merely accept the process's claim.
3. **\`reopen\`** — yet another independent OCI on the SAME persisted volume sees \`in_doubt\`, verifies the original source database SHA256 pins and refuses a repeat send.
4. **\`review\`** — a fourth OCI preserves ambiguous handoff as irreversible \`operator_review\` based on a **synthetic test-only review marker**, never rearming or resolving the remote server.
5. **\`final\`** — a fifth independent OCI again verifies the frozen original source and full SQLite event chain; both the original and a forged generation fail to rearm, and a different signed original manifest cannot hijack the historical job.

GitHub Actions uses only an **entirely new, disposable Docker named volume** for this one test, mounted at \`/mnt/postmaster-v10-fixture-state\`; *not* the host's \`/data\`. The host checks a single isolated volume mount (no host binds), \`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true\`, UID65532, no privileged mode or published TCP ports, and destroys the volume. It independently carries the pinned synthetic V3 manifest digest from the seed receipt into later container environments, validating every phase against that source. Process exits \`0/137/0/0/0\`; journal events \`1/2/2/3/3\`; original source and two SQLite hashes unchanged, zero live SMTP/IMAP.

Original full offline #341 migration/no-replay, #340 four-PID verified HTTPS watchdog with real SIGKILL and HTTP503, TLS→MCP→signed Rust Wasmtime, 125 real signed WIT cases, 12 original MCP SDK JWT cases, and five-container full synthetic v9 upgrade+rollback regression all remain in the inherited CI build.

## Critical boundaries still preventing production deployment

This **is not** yet a full Core/Runner SMTP worker, externally signed owner authorization provider, internet/network egress broker, production deployment package, long-lived daemon or an authenticated Portainer upgrade/rollback coordinator. The source pin is SHA256 verified by the independent synthetic GH Actions host, not a public release signature or external cryptographic HSM attestation. The 0700 private directory is a same-UID filesystem boundary; an attacker with that UID can rewrite it. No durable v10 journal should be hidden from a future v9 rollback: the rollback controller MUST reconcile unknown previous v10 SMTP operations and refuse to restart v9 scheduled mail autonomously.

If an SMTP submission was actually delivered but the response lost, the result must remain **\`in_doubt\`**, even across reboot or rollback; a local SQLite WAL alone cannot prove remote delivery.

**No merging to main, no publishing/deploying, no production data, no actual user-machine test.** Every receipt explicitly includes \`production_ready=false\`, \`live_cutover_authorized=false\`. Complete external owner auth, real recovery-controller integration, immutable OCI provenance, real secrets mount parity, mail and IMAP runtime, versioned plugin migrations and reversible cutover are still required.
