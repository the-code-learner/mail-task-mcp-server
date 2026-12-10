# v10 original SMTP — real offline EHLO/MAIL FROM/RCPT TO/DATA over a Linux-kernel-confined socketpair

**OSS preproduction, developer CI only. No live SMTP/IMAP/network or user-machine migration, no production secrets, no main merge/deploy.** Stacked on signed original owner+journal kernel broker, SMTPUTF8/7bit MIME source-proof and independently parent-verified accepted WAL.

## The gap closed

The original broker #349-351 has two independent same-DB FULL-sync HMAC WAL claims, source-pinned original v9 immutable scheduled job, real Core signed RS256 owner approval and actual separate compiled C Linux seccomp+Landlock OS broker, but its final synthetic provider returned a hardcoded success JSON. That verifies crash safety and journal invariants but not a real SMTP wire dialogue.

This commit adds **a real standard-library SMTP client dialogue** on an AF_UNIX stream socketpair preconnected to a fixed local synthetic server. There is NO IP socket, host/address argument, DNS, external SMTP, TLS, AUTH or credential. The original compiled C kernel blocks IPv4/IPv6 and arbitrary AF_UNIX connect. AF_UNIX socketpair is deliberately permitted for Python asyncio self-pipes and this single self-contained test. The actual original kernel-fenced broker invokes the dialogue **only after both irreversible source/owner/HMAC WAL claims**, before it can record a synthetic fake provider 250 acceptance.

Real protocol operations:
- SMTP 220 greeting and EHLO parsing; host-supplied synthetic SMTPUTF8/8BITMIME extensions are reverified from the fake server, never treated as real external post-STARTTLS EHLO.
- Source-pinned exact sender \`MAIL FROM\`, with both \`SMTPUTF8\` and \`BODY=8BITMIME\` only when the internationalized localpart requires them; otherwise no such options.
- All immutable To/Cc/Bcc envelope recipients via real \`RCPT TO\`; Bcc never appears in MIME headers.
- Real \`DATA\` framing and dot-stuffing through Python smtplib; the fake server removes SMTP dot-stuffing and rehashes the exact original generated seven-bit-safe MIME bytes. MIME and envelope cryptographic digests are independent, preventing Bcc edits while leaving mail headers unchanged.
- True fake 250 acceptance, fake 550 recipient refusal, fake 554 DATA refusal and **EOF after the full immutable DATA bytes but before 250**, which must remain \`in_doubt\` and **never automatically retry**.

The fake server is a short-lived internal thread which only has a socketpair endpoint, never the trusted host HMAC signing secret, original DB, owner JWT, plugin permissions, an external network endpoint or credentials. Reports contain fixed phase names, booleans and zero real SMTP/IMAP external calls, without subject, recipient or raw wire payload.

## Binding and strict tests

The existing deterministic original MIME plan now SHA-binds the entire sender+To+Cc+Bcc envelope; a memory mutation of Bcc that leaves MIME bytes unchanged invalidates the plan. The preexisting original source-pinned immutable message digest and approved owner input remain mandatory.

**16 additional real smtplib protocol tests** on the exact pinned nonroot CPython3.12 Docker CI candidate require zero skips. They check ASCII and Unicode subjects, internationalized sender and Bcc, IDNA domains, HTML/AMP, actual RFC 5321 dot-stuffing, fake SMTP 550/554 and post-DATA EOF, invalid mode/extension/opt-in, tampered MIME+envelope and explicit no DNS or \`socket.create_connection\`. The real original signed 9-service v9 ScheduledEmailService path runs the same dialogue inside the genuinely compiled C kernel-constrained child; existing actual SIGKILL after the broker's second WAL COMMIT stays active. All previous SQL/JWT/TLS/MCP/Rust/migration checks remain mandatory.

## Deliberate limit

This does not implement, authorize or simulate a connection to any production SMTP host. No real STARTTLS certificate identity, authenticated post-TLS EHLO, credentials/vault, network policy, SMTPUTF8 fallback in production, DSN/rejection reconciliation, verified provider acceptance or external delivery exists. A synthetic \`250\` is never evidence of real delivery.

\`production_ready=false\`, \`live_cutover_authorized=false\`. v9 operator data, Portainer and deployment YAML remain unmodified.
