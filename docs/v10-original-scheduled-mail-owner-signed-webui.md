# v10 OSS — REAL signed Core owner browser for original scheduled SMTP

**Stacked on green PR #345** (locally RS256-signed JWT → original-owner consent HMAC → same-WAL revoke/arm), **#344** (ACTUAL unchanged v9 ScheduledEmailService.process_once through pretransport full-sync WAL), **#343** (original v9 rollback deny-send), **#342** (persisted SQLite WAL across five real OCI SIGKILL/restarts) and **#341** (original scheduled SMTP×ReliabilityStore×unsubscribe replay).

## Previously missing

The owner-consent module in #345 verified real RS256 Access tokens and stored genuinely revocable grants, but browser confirmation and CSRF were *injected test booleans*. No real HTTP endpoint invoked the grant through the existing first-party Core browser. Also an opaque source grant could inadvertently become a free-standing MCP authorization.

## New real trusted HTTP path

\`CoreOriginalScheduledMailOwnerWSGI\` is an **opt-in Core page only** at:
- \`GET /owner/v10/mail\` — view original source-pinned scheduled email permissions; no mutation or transport.
- \`POST /owner/v10/mail/approve\` — approve one existing original source-pinned scheduled email through the actual locally RS256-verified \`CoreAccessSessionBridge\` and original owner's durable HMAC WAL grant. No send happens.
- \`POST /owner/v10/mail/revoke\` — permanently revoke an existing original source-pinned owner's consent using the actual first-party revocation path; does not resume or replay a worker.

The module is mounted inside **the existing \`CoreSignedWitAccessGateway\`**, not a new internet endpoint. The original signed \`CoreV10SignedBrowserASGI\` forwards only HTTPS-origin, signed JWT, bounded form payloads. The gateway re-verifies signature, issuer, audience, type and original Core session; its private object-keyed WSGI identity is passed to the owner page. A separate **independent 32-byte Core-host CSRF key** is mandatory. The page also performs its own fresh signed login check at request entry and exit. It refuses direct HTTP, mismatched host, cross-origin or cross-site POST, blank/duplicate form keys, extra parameters, wrong content type, size too large, missing confirmation or forged owner-job selection.

**No client-provided source job IDs/owner IDs or recipients are accepted as input.** A host-provisioned Core-only callable returns at most 64 immutable \`OriginalScheduledSMTPSourceGrantV10\` entries for the authenticated principal/tenant. The source job's original \`owner_id\` must match the independent trusted host Core owner resolver. A form identifies ONE original grant using an **opaque HMAC** over its exact original job, sender-independent source manifest, original message SHA, payload SHA, reliability replay evidence and current generation, bound to the exact authenticated tenant, principal, session and configured HTTPS origin. A separate HMAC session CSRF and sealed event marker bind the exact checkbox action. A revoked/changed grant cannot be selected by a copied HTML form. The POST calls the original #345 \`approve_from_signed_access\` or \`revoke_from_signed_access\` with the actual HTTP-supplied signed JWT and the Core-verified CSRF+click results. The ledger independently checks the owner again.

The HTML intentionally exposes **only an index, short SHA fingerprint and approval state**, not source job ID, original owner ID, sender, subject, recipients, composer ID, SMTP credential, JWT or host HMAC. Browser page uses CSP \`default-src 'none'; form-action 'self'; frame-ancestors 'none'\`, no JS or external links, \`Cache-Control: no-store\`, \`X-Frame-Options: DENY\`, \`Referrer-Policy: no-referrer\`.

This is a **reconfirmation of an existing explicitly scheduled email**, not full message composition. Before enabling for real operators, the same source-pinned message needs a securely rendered source-verified content preview or a linked authenticated original scheduled-message preview so the owner can recognize recipients and exact content. The digest-only page is a production-readiness blocker for user acceptance, not proof of useful full mail UX.

New \`AuthenticatedOriginalMailOwnerConsentV10.status_for_grant()\` reads the exact original source-bound journal and signed grant state; it never creates any email job or grant. Result is one of \`not-approved\`, \`approved\`, \`revoked\`, \`already-claimed\`. An accepted/in-doubt operation never generates an "Approve" or "Revoke" button. Existing original WIT admin/owner, settings, file streaming and MCP continue unchanged; if the optional mail owner objects/key are not configured, this route returns 404.

## Actual CI coverage

**15 new actual signed-Core HTTP tests** use:
- First-party \`CoreV10ASGIAssembly\`, \`CoreV10SignedBrowserASGI\`, \`CoreSignedWitAccessGateway\`, original Core \`CloudflareAccessVerifier\`, \`CoreAccessSessionBridge\`, real locally RSA-2048-signed Access JWT and revocable host session;
- Original full nine-service v9 immutable source backup, original SchedulerEngine and ScheduledEmailService/process_once, pinned source grant and HMAC owner consent, real SQLite WAL;
- \`httpx.ASGITransport\` to invoke actual ASGI request/response routing and POST form processing; original SMTP provider is a fake.
- Genuine one-time signed Core browser approval followed by original scheduler \`process_once\` and WAL pretransport check; genuine browser revoke followed by a denied attempted mail; never a fake self-contained stub route.
- Signed JWT tamper, non-owner tenant, revoked original session, wrong Host, wrong Origin, cross-site, CSRF, unknown job claim, duplicate and extra fields, missing checkbox, same-grant idempotent request, never-configured optional route 404, XSS/PII prevention and independent host CSRF key.
- Four original existing first-party signed WIT browser/ASGI auth regression methods, making **19 zero-skip runtime cases** in a separately started, immutable source-pinned Linux OCI. No actual user v9 state, SMTP, IMAP, external network/Cloudflare provider or production secrets.

**16 new static gates** raise source checks **200→216**. GitHub CI explicitly compiles the new files, runs these admission tests and starts a separate **nonroot UID65532, read-only rootfs, \`--network=none --cap-drop=ALL --security-opt=no-new-privileges:true\`, zero host-mount, zero secret** Docker container with the original 66 SHA-locked cp312 wheels and real signed Rust Wasmtime guest. CI verifies exactly 19 cases/zero skips and a single privacy-preserving JSON result; \`production_ready=false\`, \`live_cutover_authorized=false\`. All previous #345 20 signed owner consent, #344 24 original guarded SMTP, #343 38 original WAL+rollback, #342 5 OCI real SIGKILL and four real HTTPS watchdog PIDs, 125 real signed Rust WIT, 12 MCP SDK JWT, 6 MCP→Rust, 3 real TLS/MCP→Rust, full v9 five-container data-and-code migration and rollback checks remain.

## Blocking gaps before real deployment

- Trusted host source-grant inventory and principal→original v9 project owner mapping are injectable **development interfaces**; a production host must derive them exclusively from a completed full signed V3 migration snapshot, Core group/actor ACL and independently verified source/target parity.
- The GET's digest-only display is insufficient for rich human email review; build privacy-preserving exact message preview with safe HTML/text without autoloading external links/trackers before production.
- The HMAC source selection and CSRF are bound to an original signed session, but this page is **not a standalone provisioner, email transport, automated scheduler or multiuser SaaS**.
- A signed production supervisor must still own all process lifecycle, SMTP/IMAP socket/network egress controls, credential distribution/rotation, owner ACL enforcement, config migration, plugin state adapters and safe native deployment/rollback. This PR does not connect real Cloudflare credentials or real mail provider and does not restore v9 writers.
- A remote SMTP acceptance may be ambiguous after transport interruption: in-doubt stays quarantined; no exactly-once claim. Reverting to v9 always forbids autonomous mail start without the separate #343 original rollback audit and operator reconciliation.

**No release, main merge, real user v9 install, live data or actual SMTP send. CI-only DRAFT.**
