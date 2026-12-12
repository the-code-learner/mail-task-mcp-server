# Original signed v9 worker: six real kernel-broker process paths including three TLS identity failures

**Preproduction source/CI-only, NO real SMTP/IMAP, NO external network and NO machine migration.** Stacked on RFC3207 STARTTLS/CA+SAN/post-TLS EHLO draft #354, real socketpair/RFC5321/post-DATA uncertainty #352-353 and original signed double FULL HMAC WAL #349-351.

The prior STARTTLS tests rejected wrong SAN, untrusted CA and absent STARTTLS in the pinned nonroot OCI, and the original broker performed real TLS success for synthetic 250 plus actual SIGKILL and post-DATA EOF. This PR additionally exercises **THREE MORE actual original v9 ScheduledEmailService.process_once paths**, each with its own signed RS256 original owner click and source-pinned consent, first Core WAL \`in_doubt\`, second independently authenticated broker WAL \`in_doubt\`, and a separate **compiled C seccomp/NoNewPrivs+Landlock** Linux child using a private inherited pipe and AF_UNIX TLS socketpair.

Three strict, allowlisted host-only IPC test modes cannot be selected by an MCP guest/plugin and cannot choose an external SMTP provider:
- \`tls_no_starttls\`: synthetic EHLO omits STARTTLS, no TLS downgrade to plaintext is permitted.
- \`tls_untrusted_ca\`: fake TLS leaf is independently issued from an untrusted CA despite syntactically valid TLS, OpenSSL rejects the peer's chain.
- \`tls_wrong_hostname\`: trusted CA signs a leaf with a wrong DNSName SAN, verified client identity fails.

In each case \`smtplib\` never reaches MAIL FROM, RCPT TO or DATA. The broker refuses to write accepted/revision2, the process exits with the fixed redacted error, both persistent SQLite FULL HMAC journals remain \`in_doubt\`, the original frozen v9 job never becomes \`completed\`, a fresh Core owner consent cannot rearm it, and no mail is resent. This ordering favors strong at-most-once safety; a real future SMTP adapter should perform non-dispatch preflight where possible so a TLS failure does not unnecessarily hold mail. Such a future policy is **not** authorized by CI.

Six genuinely distinct compiled-kernel broker process PIDs are hard-required: successful synthetic TLS+SMTP 250, real SIGKILL after broker WAL, TLS-protected DATA then missing 250, missing STARTTLS, bad CA and wrong SAN. The 20 OpenSSL STARTTLS tests, 16 prior plain SMTP tests, 20 MIME cases, parent HMAC 7, RS256 JWT 18, Rust/Wasmtime WIT, MCP/TLS/JWT, synthetic legacy full migration and rollback across five separate immutable nonroot OCI containers remain mandatory. No production SMTP credentials, host volumes, SMTP network route, DNS, cert key committed to Git, Portainer, release YAML or real user machine touched.

\`production_ready=false\`, \`live_cutover_authorized=false\`. A TLS-encrypted fake provider 250 is **not** a real delivery receipt.
