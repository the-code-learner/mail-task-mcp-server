# v10 OSS — original scheduled-mail owner inventory and inert signed preview

**CI/DRAFT only.** This milestone extends #346 real Core ASGI/WSGI RS256 owner approval, #345 signed HMAC original owner consents, #344 actual original v9 ScheduledEmailService transport fence and #341–343 durable SMTP/rollback quarantine.

## Closed gaps

Prior #346 had a host-owned interface returning an immutable tuple of source grants but did not yet implement the actual original v9 owner inventory. The signed WebGUI also displayed only a message digest; the owner could not review subject/recipients/content before explicitly reconfirming the scheduled send.

\`SourcePinnedOriginalScheduledMailInventoryV10\` now implements the trusted Core inventory directly against the **frozen original v9 scheduler backup**, with:
- Absolute, nonsymlinked source DB, physical original-source SHA256 checked before and after each read; no \`-wal\`, \`-shm\` or \`-journal\` sidecars. SQLite \`mode=ro&immutable=1\`, \`PRAGMA query_only=ON\`, \`integrity_check\`, \`foreign_key_check\`, no original writer instantiation or worker start. Max source 64 MiB, max 32 original entries per owner, max 1 MiB source payload, bounded previews.
- Original owner/group derived solely from the already signed Core \`CoreRequestIdentity\` and host owner mapping in the SAME first-party \`AuthenticatedOriginalMailOwnerConsentV10\`; not an owner or job ID supplied by the browser or a plugin.
- Only original jobs matching \`owner_id\`, \`action_type=scheduled_email_send\`, \`status=scheduled\`, \`approval_mode=automatic\`, \`schedule_type=once\`. Every job is independently rebound through the existing first-party \`grant_from_source_pinned_original_job\`, including original V3 source manifest, #341 original SMTP/ReliabilityStore replay evidence, current v10 generation, account/sender/composer key, original job/owner and exact canonical message/payload SHA.
- The **same inventory object** must be used by the signed Core gateway and browser; passing a substituted lambda, different owner authority, or unrelated frozen backup is denied at construction. This eliminates the previous unconstrained hand-assembled grant list in the source-backed WebUI mode. The full V3 and original nine-service replay/suppression audit is still a separately mandatory prerequisite before trusting the externally pinned manifest SHA.

## Exact owner-requested preview, no external tracking

The actual original RS256 JWT protected \`CoreV10SignedBrowserASGI\` / \`CoreSignedWitAccessGateway\` now optionally supports:

**\`POST /owner/v10/mail/preview\`** — only after the user clicks "Preview approved message safely" from the **signed owner GET page**. No preview content on GET by default. POST is confined by the existing independent host-only same-session CSRF and original owner source/grant HMAC claim, exact HTTPS Origin, fetch-site restrictions, four bounded unique form fields, and a distinct **\`original-source-preview-event\` HMAC**. **A preview form token cannot be reused as an approval or revocation action**, even if its HTTP action path is modified. No consent, send, retry or worker start occurs during preview.

The inventory reopens the SHA-pinned original source read-only and independently rechecks original owner/job/status, original source V3/reliability/generation, exact sender/composer, typed recipients, full approved payload SHA and canonical original message SHA. It returns an immutable \`OriginalScheduledMailSafePreviewV10\` with sender, To/Cc/Bcc, subject, plain body and HTML **as source text, never as active HTML**. The browser HTML-escapes every field into an inert \`<pre>\`. All raw external http(s), ftp and www URLs are **replaced with "[external link hidden]" BEFORE any HTTP response bytes are produced**. No external images, links, iframes, scripts, attachments, provider URLs or browser auto-tracking are loaded. CSP \`default-src 'none'; form-action 'self'; frame-ancestors 'none'\`, no JS, no cache, no referrers, no frames. Original mail contents and recipients appear ONLY when a signed original owner explicitly asks for preview, not on page load.

The owner may subsequently approve one existing original scheduled email or permanently revoke previous permission using the separate #346 forms and the real #345 same-WAL HMAC consent / pre-SMTP commit. The preview action has no side effect on the SMTP journal.

## New real CI evidence

- **14 dynamic test cases** instantiate the actual frozen original nine-service v9 source, original source manifest verification, real locally RS256-signed JWT CoreAccessSessionBridge, Core WSGI + ASGI with true HTTPX ASGITransport and the first-party immutable scheduled mail ledger.
- They prove source-derived owner inventory, no PII/preview on GET, exact source preview on authenticated POST, no SMTP, changed original SHA/SQLite sidecars/oversized source blocked, wrong generation/owner denied, cross-origin/site and forged original opaque claim refused, *preview token cannot approve SMTP* (and approval token cannot open preview), no raw URL/tracking and HTML escaped, bounded long bodies, and source inventory cannot be replaced with an arbitrary host lambda. 
- Two additional existing #346 genuine real JWT/Core browser tests add **16 zero-skip actual OCI cases**.
- **16 new source static checks**, bringing source admission **216→232**. The GitHub CI builds exactly the same SHA-pinned CPython3.12.16/66-wheel/Wasmtime Rust signed binary OCI and executes a new \`--ci-original-owner-mail-preview\` in UID65532, read-only rootfs, \`--network=none --cap-drop=ALL --security-opt=no-new-privileges:true\`, no real user /data mounts or email credentials. CI verifies a single redacted JSON, exact 16/16 cases and zero skipped, \`production_ready=false\`, \`live_cutover_authorized=false\`. The previous 19 real owner WebUI HTTP tests, 20 signed owner consent, 24 original guarded SMTP, 38 original WAL/rollback, 5 real Docker OCI SIGKILL and four real HTTPS watchdog Core PIDs, 125 real signed Rust WIT, 12 MCP SDK JWT, 6 MCP→Rust, 3 verified TLS→MCP→signed Rust and full v9 synthetic migration/five-container no-loss rollback remain active.

## Remaining production blocks

This source inventory is **not the original full V3 upgrade preflight** and cannot authenticate the original replay digest by itself; the trusted host must independently verify a full source and target parity of all v9 data/secrets/files/metadata and plugin adapters.

Link redaction is deliberate: operators can verify the exact source message subject, recipients and body as escaped text, but cannot click source URLs or launch remote tracking from this preview. A larger encrypted at-rest content/attachment preview or a special copy-link action would require separate authenticated controls, never automatic background resource fetch.

This feature does not start live workers, real SMTP/IMAP, cloud provider egress, Portainer, real Cloudflare JWT/JWKS or host secret rotation. A complete signed Core process supervisor and user-facing full migrator are still prerequisites. It cannot grant an automatic no-loss v9 rollback SMTP restart; #343 requires signed operator reconciliation of every in-doubt / accepted operation.

**No merging to main, release, real Portainer, /data, mail provider or user machine migration. Still preproduction CI-only, source-pinned to disposable v9 fixtures.**
