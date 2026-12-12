# v10 original SMTP RFC3207 STARTTLS — CA+SAN-verified handshake and post-TLS EHLO in the original kernel broker

**PREPRODUCTION CI ONLY, no live SMTP, no customer machine, no secrets, no deployment.** Stacked on #349 original signed RS256 owner + frozen v9 ScheduledEmailService + double FULL SQLite/HMAC WAL, #350 MIME/SMTPUTF8, #351 Core independent durable accepted WAL, #352 real protocol socketpair, #353 third real kernel broker process for post-DATA EOF no-retry.

## Missing security boundary now actively tested

The earlier realistic synthetic SMTP RFC5321 dialogue used a plaintext AF_UNIX socketpair: good for demonstrating Bcc, RFC2047/IDNA/SMTPUTF8 and original in-doubt WAL semantics, but it did not test TLS server identity, post-TLS EHLO, or STARTTLS downgrade. Production transport cannot safely reuse pre-TLS capability advertisements or treat a plaintext 250 as remotely authenticated.

The revised original real C-kernel-seccomp+Landlock broker invokes genuine **stdlib smtplib.STARTTLS(context=...)**, which:
1. Creates an entirely new short-lived P-256 ECDSA issuer certificate and server leaf in a private, source-owned mode0700 **disposable** root. The private key files are mode0600, no-follow, deleted in all outcomes. These are test certificates only, with no persistent secrets, live provider, DNS or operator input.
2. Uses a fixed private AF_UNIX socketpair with real TLS cipher negotiation (minimum TLSv1.2) and full Python OpenSSL verification **CERT_REQUIRED + hostname match against a DNSName SAN**, never CERT_NONE. The fake server runs as a thread which has no access to the owner JWT or broker HMAC key.
3. Requires *STARTTLS* in the initial EHLO, then explicitly performs a **second EHLO over the verified encrypted socket**; ignores pre-TLS SMTPUTF8 and 8BITMIME capability claims. An internationalized sender/recipient is denied if either required capability disappears after TLS; an ASCII-only sender remains interoperable without SMTPUTF8.
4. Only after TLS identity, hostname and the post-TLS SMTP capabilities are verified can the broker send original immutable source-pinned sender, exact To/Cc/Bcc recipient envelope and quoted-printable seven-bit DATA with genuine RFC5321 dot-stuffing.
5. The original source-approved kernel-fenced separate broker child exercises all three events: fake TLS-secured \`250\` receipt, actual SIGKILL after durable broker \`in_doubt\`, and full authenticated TLS DATA followed by socket EOF before \`250\`. Both HMAC WALs remain \`in_doubt\` and fresh Core cannot replay.

**20 additional real TLS tests** (no mocks for TLS, OpenSSL, X.509, socketpair or smtplib) exercise trusted CA/SAN, bad CA, wrong SAN host, expired and future leaf, absent STARTTLS, pre-TLS SMTPUTF8 forgery, missing SMTPUTF8 or 8BITMIME after TLS, original unicode sender/recipient/Bcc, IDNA A-label, seven-bit MIME/AMP/HTML, 550 and 554 refusals and DATA-250 EOF, no DNS/host connection, mandatory developer opt-in and automatic certificate cleanup. Failures are fixed redacted categories with zero automatic retries.

The exact pinned nonroot CPython3.12 Docker CI invokes the 20 tests with **zero skips** before spawning the broker, then executes the SAME implementation in the separately compiled Linux kernel-confined OS child. Native Wasmtime, original 9-service no-loss v9 migration/rollback and previous tests remain mandatory. No change to production v9, Portainer or release YAML.

## Explicit non-goals

This is **not live SMTP TLS**: no real server certificate, DNS name provider identity, MX route, STARTTLS policy lookup, MTA-STS/DANE, external authenticated SMTP, provider credentials, DSN reconciliation, actual network egress or live cutover. The generated ephemeral fake CA is never a production trust anchor. A fake TLS-secured 250 only proves deterministic internal protocol behavior, **not real delivery**. \`production_ready=false\`, \`live_cutover_authorized=false\`.
