# v10 original scheduled SMTP — synthetic SMTPUTF8 / 7-bit MIME wire admission

**Preproduction / OSS / isolated CI only. No operator data, no Portainer, no network SMTP, no production secrets, no user-machine tests.** This milestone extends the original signed-owner, frozen-source, WAL-once, Linux-kernel-fenced broker from the preceding stacked draft; it does not promote or replace it.

## Why this layer exists

A Unicode subject or body is **not** by itself a reason to require SMTPUTF8. When the SMTP envelope addresses are ASCII, RFC 2047 encoded headers and quoted-printable MIME permit a 7-bit-safe transport even if the server advertises no SMTPUTF8 or 8BITMIME. Internationalized **domain names** use IDNA A-labels; an internationalized **localpart** cannot be downgraded and requires BOTH SMTPUTF8 and 8BITMIME capabilities. An unsupported localpart fails closed before any synthetic provider call. RFC 6531 also mandates both `SMTPUTF8` and `BODY=8BITMIME` on MAIL FROM when SMTPUTF8 is needed, even if the MIME DATA is transferred as quoted-printable seven-bit text. The synthetic report records both exact options without ever transmitting them. Domains that stdlib IDNA2003 would silently remap to a *different* approved recipient are rejected, rather than silently redirected. This is different from the v9 blanket non-ASCII header check.

## Host-only admission, no transport

\`src/postmaster/core_v10_smtp_wire_admission.py\` accepts only a typed original frozen scheduled-message shape, a trusted host-supplied original sender, and an explicitly synthetic EHLO extension set. It validates strict addr-specs, email localpart byte bounds, IDNA domains, recipient count/duplicates, header injection/control bytes, MIME parts and final octet limits, then renders a deterministic stdlib RFC-compliant CRLF EmailMessage. To and Cc appear in MIME; Bcc is **envelope only**, never an email header. Text/HTML/AMP bodies use 7-bit quoted-printable; an unchanged source message produces the same digest and MIME bytes. This helper never performs DNS, network, SMTP/IMAP or secret reads.

The redacted immutable wire admission report contains only original message digest, MIME wire SHA-256, octet count, recipient count, synthetic capability requirement and explicit \`production_ready=false\`. MIME contents and addresses are excluded from repr. The kernel-broker will recheck this plan after original physical source and approved payload digest verification, before its one-shot WAL broker-dispatch record and before calling the strictly fake provider. It does not get to alter the signed owner grant or revive in-doubt sends.

## Limits and rejection semantics

This is a **synthetic capability negotiation**, not a post-STARTTLS EHLO on an external server. No endpoint, connection, TLS certificate or authentication is verified by this module; the host and first-party broker never use this proof as authorization to open network sockets. Unknown or absent SMTPUTF8/8BITMIME for a non-ASCII localpart is a hard offline refusal. 7-bit fallback applies only to original owner-approved content and does not change the stored original v9 payload or source bytes. Header-control characters, non-addr-spec inputs, unexpected message fields and attachments are rejected; real-file MIME attachment snapshot migration remains separate.

CI adds explicit Unicode subject/body, internationalized localparts, IDNA, Bcc, multipart HTML/AMP, MIME determinism, 7-bit fallback, request tamper, overlong/invalid mailbox, injection, and hard byte-limit cases. Existing real kernel broker SIGKILL and WAL once semantics remain mandatory.

**Not implemented:** production SMTP/TLS/STARTTLS, authenticated actual EHLO capability discovery, domain/IP egress allowlists, provider credentials and delivery/DSN reconciliation, no-loss live original v9 migration or operational host activation. Live cutover remains forbidden; all earlier CI checks and v9 production state are untouched.
