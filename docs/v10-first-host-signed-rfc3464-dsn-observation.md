# Preproduction v10 — original signed RFC3464 DSN host observation

OSS-only CI proof, stacked after PR #359. No real SMTP/IMAP/network or user v9 machine/volume.

RFC3464 https://www.rfc-editor.org/rfc/rfc3464.html and RFC6522 https://www.rfc-editor.org/rfc/rfc6522.html define delivery status MIME reports. An inbound DSN can be forged: neither its From header nor Original-Envelope-ID confers authority; a claimed delivered action is NOT proof an actual person read the message. An authenticated original MAIL FROM/Data 250 is not sufficient to guarantee ultimate recipient delivery.

This host-only no-network demonstration requires a distinct volatile 256-bit HMAC from a **trusted synthetic receiving-mailbox observer**, bound to the exact report SHA, original signed v9 operation and source grant, and fixed synthetic SMTP provider identity. It reopens the original immutable scheduler physical SHA, audits the original RS256 owner HMAC and both SQLite FULL WAL states even when the ephemeral claim ticket has been lost, and verifies the AES-GCM credential spent/revision2 authenticated row. A real mailbox importer still requires independent sender/provider/mailbox verification and anti-spoof checks not present here.

Only approved original To/Cc/Bcc recipients and well-formed RFC3464 Final-Recipient, Action, Status combinations can be recorded. Unsupported MDN, unknown recipient, repeated fields and forged/tampered report HMAC are rejected. The original source-owned mode0600, synchronous FULL SQLite journal adds two append-only HMAC-sealed tables with a digest of the DSN, HMAC of each original recipient (never plaintext Bcc), action/status and counts. All raw MIME, original subjects, SMTP credentials and tracking URLs are discarded.

No DSN changes accepted/in_doubt Core or broker states, grants an automatic retry, reissues a spent credential, creates an email or marks an original v9 job completed. Distinct later status reports append as evidence rather than rewriting the sender's history.

20 mandatory actual source-backed owner/WAL/AEAD/RFC3464 tests (zero skips) and 8 bare-host source checks. Previous 12 full SMTP TLS AUTH host chain, 24 AES credential Linux crash tests, 24 SMTP AUTH TCP tests, six real kernel broker processes, 125 real Wasmtime WIT and complete v9 synthetic migration/rollback remain mandatory. production_ready=false, live_cutover_authorized=false. No main merge, deployment, Portainer or production v9 change.
