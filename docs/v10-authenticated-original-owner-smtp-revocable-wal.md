# Postmaster v10 OSS — REAL signed Access owner consent and atomic SMTP WAL

**Stacked on #344 original actual \`ScheduledEmailService.process_once()\` full-sync WAL adapter, #343 real v9 rollback mail quarantine, #342 crash/persistent send journal, and #341 original ScheduledEmail × ReliabilityStore source/stage audit. PREPRODUCTION/CI ONLY.**

## The security gap

In #344 the original v9 scheduler's real \`send_email()\` call was durably stopped behind a source-pinned journal; a trusted *Python callback* still supplied \`owner_authorization=True\`. This callback is useful in a networkless test but is NOT a cryptographic login or a reliably revocable production owner grant.

This milestone implements a real Core-only **locally RS256-verified Cloudflare Access JWT** authorization flow and persists an original-owner, original-job-scoped consent in the SAME WAL SQLite as the SMTP handoff. No new MCP endpoint, guest tool or permission mutation API is exposed.

## Runtime components

\`src/postmaster/core_v10_authenticated_mail_consent.py\` adds \`AuthenticatedOriginalMailOwnerConsentV10\`:

1. The original source V3 manifest + shared SMTP/suppression replay audit must have been externally pinned. \`grant_from_source_pinned_original_job()\` now also binds the **actual original v9 scheduler job owner ID** from the immutable original \`jobs\` row, in addition to original job/composer, account/sender, exact approved message+payload SHA and current generation.
2. \`approve_from_signed_access()\` accepts the actual Core browser's \`Cf-Access-Jwt-Assertion\`, calls the **existing first-party** \`CloudflareAccessVerifier\` through \`CoreAccessSessionBridge.authenticate_headers()\`, which verifies RS256 signature/JWKS kid, issuer, audience, type, expiration and an original revocable \`CoreAuthorityLedger\` host session. A supplied email address or unsigned header is never a principal. An explicitly trusted host resolver maps the verified principal/tenant to the ORIGINAL owner/group ID. The Core browser handler must also supply trusted CSRF and exact send approval assertions and a unique verified UI event reference; raw guest/MCP booleans and callback-originated fake owner identity are not accepted as authentication.
3. The consent is stored in the SAME private nonroot SQLite WAL as \`smtp_handoffs\`, with HOST-KEYED HMAC fingerprints for the original owner ID, verified Access principal, tenant, verified session and browser approval event (plus SHA of the original full approved grant). Its entire row is HMAC-SHA256 authenticated using a **separate trusted HOST secret that is NEVER written to SQLite or any CI proof**. The private journal's owner-mode marker is also HMAC sealed. Wrong key after restart, tampered row or wrong original owner cannot authorize a send. Repeated *identical* signed browser approval is idempotent; a second event, different original owner or a previously revoked original consent cannot silently reissue it.
4. \`revoke_from_signed_access()\` authenticates a freshly valid original signed owner session and permanently revokes the existing consent using \`BEGIN IMMEDIATE\` on that SAME SQLite database. A different signed principal, old revoked JWT session, missing CSRF or missing owner click cannot revoke another owner's scheduled mail.
5. \`arm_from_active_original_owner_consent()\` checks the HMAC-protected unrevoked consent and full original source/job payload/generation in **ONE \`BEGIN IMMEDIATE\` transaction**, atomically writes \`in_doubt\` plus the original SMTP event and commits FULL synchronous WAL **before returning a ticket to the original scheduler's client**. A revocation committing first causes this send to fail without touching transport; an arm committing first is already potentially in flight and is never automatically repeated. This is a deliberately defined serial ordering, not a way to recall an SMTP DATA command already issued.
6. Creating this authenticated owner mode table on the durable journal permanently disables the prior \`arm_before_any_transport(..., explicit_owner_send_authorized=True)\` boolean-only path for that SQLite file. The #344 \`OriginalScheduledV10GuardedMailClientFactory\` accepts this real consent authority and invokes its **same-WAL owner-arm method** instead of the earlier development callback. Without this authority it stays strictly \`POSTMASTER_V10_DEV_ONLY=1\` and cannot become a production sender by itself.

Every receipt contains opaque SHA fingerprints, counters and booleans only. No Access JWT, recipient address, original job ID, subject, body, SMTP password, original owner ID or host HMAC secret is exported.

## Real original source and cryptographic CI

\`tests/test_v10_authenticated_original_smtp_owner_consent.py\` runs **17 real tests** using:

- Real locally generated **RSA-2048 keys** to sign actual JWTs that the existing \`CloudflareAccessVerifier\`, \`CoreAccessSessionBridge\` and \`CoreAuthorityLedger\` verify and bind to a host session (no Cloudflare network call).
- The actual original nine-service v9 source-pinned backup, \`SchedulerEngine\`, \`ScheduledEmailService.process_once()\`, new HMAC-protected owner consent DB, and injected fake mail client.
- Real tests for successful signed one-time send with journal reopened in the provider proving pretransport WAL COMMIT; denied unsigned/spoofed/replaced JWTs, wrong owner, audience, expiration, type, missing CSRF/UI approval, forged original sender/body/replay SHA, denial after signed owner revocation, tampered consent HMAC, wrong host key on restart, revoked original Access session, inability to reapprove a revoked consent and refusal of the boolean-only legacy arm path when authenticated mode is present.
- **Two real simultaneous Python threads**, using a barrier and independent SQLite connections, racing authenticated owner revocation vs the atomic \`in_doubt\` SMTP handoff. Both must produce a valid serial order; no double-claim or send occurs in either outcome.

Three extra unmodified first-party \`tests/test_v10_access_jwt_auth.py\` cases check original RSA signature spoofing, algorithm confusion/unknown kid and local Access session revocation. A single isolated CI-only entrypoint \`--ci-authenticated-original-smtp-owner\` executes **20 real dynamic test cases**, zero skips.

14 new static denial tests grow the 186 previous source checks to **200 total**. The independent GitHub host validates one bounded no-token JSON report, exact 20 cases and zero skipped, real RS256/WAL, \`production_ready=false\`, \`live_cutover_authorized=false\`. The real original #344 guarded worker 24 cases, #343 rollback 38 cases, #342 five separate OCI Linux SIGKILL and source-pinned v9 rollback processes, #340 four live HTTPS watchdog Core PIDs, 125 real signed Rust Wasmtime WIT, 12 MCP SDK JWT, 6 MCP→Rust, 3 actual TLS/MCP→Rust and full original v9 no-loss upgrade and five-container rollback remain present in unchanged offline native builds.

## Boundaries still unsolved for real deployment

- The trusted owner-to-original-v9-project/group mapping, authenticated WebGUI CSRF/owner-click proof and host-secret lifecycle/rotation are **injected host interfaces**, not a deployed browser controller. These may NOT come from an MCP caller or a plugin.
- A signed Access JWT and live Core session are checked **at the approval/revocation browser request**. The original explicit scheduled send consent is durable and may remain valid after JWT expiration: this matches one-time scheduled mail approval semantics. Revoking a JWT session by itself does **not retroactively revoke previously approved scheduled mail**; the signed owner must revoke the scheduled mail grant explicitly or a future host policy must globally revoke its authority.
- Even an HMAC-sealed on-disk consent does not protect against a hostile compromised Core process holding the HMAC secret or a compromised trusted issuer/owner resolver. Host key secrecy and process-level confinement remain essential; no real network egress sandbox or SMTP provider is started here.
- The owner consent and handoff are atomically ordered in ONE local SQLite WAL file; there is NO distributed transaction with a remote SMTP server, the original v9 scheduler database or the separate original Core session ledger. A remote server can accept a send and then lose its reply, which must remain \`in_doubt\`. Exactly-once delivery is NOT claimed.
- The real owner-authenticated send path is still an explicit networkless development candidate. The production long-lived Core/Runner supervisor, true SMTP/IMAP services, host configuration/credentials, signed OCI release, Portainer cutover and safe real v9 migration are not yet finished.

**The active real v9 is not touched. Never merge to main, publish, mount /data, deploy, invoke a real SMTP server or test on the user's machine.**
