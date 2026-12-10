# Original signed kernel broker — independent Core parent WAL acceptance proof

**OSS-only preproduction draft.** No production SMTP/IMAP/network, no real v9 dataset or operator Portainer, no customer machine activation, no cutover. Stacked on original kernel-broker #349 and source-derived SMTPUTF8/MIME admission #350.

## The issue

The first-party original signed scheduled v9 worker makes a durable **in_doubt** first claim and sends a one-time message into a separate C-seccomp/Landlock kernel child over inherited host-only stdio. The child makes a second full-sync WAL claim and returns an explicit fake acceptance. Previously, the Core parent trusted a bounded *positive child stdout JSON* to return "sent" to the old worker. A malformed/compromised child that printed the exact affirmative JSON without ever recording the **broker accepted** signed WAL row could make the original v9 worker report completed even though no provider outcome was durably attested. This is unacceptable for later auditing and recovery.

## Change

Only after a correctly shaped affirmative stdio receipt, the parent **independently reopens** the original Core-owned source-pinned SQLite full-sync journal with the trusted host HMAC verifier and independently checks the original immutable job grant, original owner HMAC consent, ephemeral exact ticket, first durable original SMTP handoff, second durable broker dispatch HMAC and **status accepted + revision 2**. A positive stdout without an accepted broker WAL record, or with an in_doubt claim, bad HMAC, wrong authority or original source mismatch, cannot mark the original v9 scheduler completed. This is read-only audit; it never creates, retries, re-arms, sends or marks a broker operation accepted.

Seven dedicated nonroot original RSA/JWT + actual frozen v9 scheduler + sqlite tests exercise absent second claim, in_doubt second claim, legitimate HMAC accepted claim, forged stdout, corrupted accepted HMAC, wrong host key and owner revocation after real acceptance. They run in the locked CPython3.12 zero-network synthetic OCI **before** the two genuine kernel-confined OS broker children and actual SIGKILL. Existing original MIME20, owner JWT18, kernel broker child2, rollback fences and other CI suites remain mandatory.

No external SMTP, no network opening, no authorization extension, no original data changes, no v9 machine. \`production_ready=false\`, \`live_cutover_authorized=false\`. A successful synthetic ack must never be treated as proof of real SMTP delivery.
