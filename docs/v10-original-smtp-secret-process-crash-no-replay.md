# v10 secret lease real OS SIGKILL and two independent host processes — never replay

Stacked DRAFT PR #358 on #357 source-pinned original RS256 owner + double HMAC/FULL WAL AES-256-GCM/HKDF credential lease. This adds two **actual Linux OS processes** behavior proofs to the 22 crypto/WAL tests, now **24 mandatory nonroot OCI tests with zero skips**.

## Actual crash immediately after irreversible durable spent commit

A child process is forked *after* original v9 RS256 owner approved its immutable v9 source and the actual Core and broker have separately committed \`in_doubt\` to the same SQLite WAL. The encrypted credential lease is still \`sealed\`. The real child calls the production-code method \`consume_once_after_durable_commit\`; only at the AES-GCM \`decrypt\` call (which occurs **after** synchronous FULL, BEGIN IMMEDIATE, transaction COMMIT of \`spent/revision2\`) does a **test-only** decrypt double issue actual \`SIGKILL\` to the OS PID. The parent observes \`WIFSIGNALED\` / \`SIGKILL\`, verifies credential lease \`spent/revision2\`, original Core + broker \`in_doubt\`, then creates a fresh vault instance with the correct keys. This fresh host **cannot consume, unseal or reissue the same lease**. Nothing reaches SMTP or sends even synthetic mail in this test.

## Two simultaneously contending real host PIDs

Two distinct forked Linux OS processes each wait on a one-way pipe then race to consume the exact same original owner-approved ticket, SQLite FULL original WAL, provider identity and encrypted credential. The process code receives the credential locally and exits with an opaque exit code; no secret is returned on stdout. **Exactly one succeeds**; the other is denied by the database's \`BEGIN IMMEDIATE\` + \`sealed/revision1\`→\`spent/revision2\` conditional UPDATE. Reopen is still denied, original mail remains \`in_doubt\`, no automatic resend.

This exercises real OS death/concurrency, but it does **not** make the Python interpreter a trusted secret vault or an actual C kernel seccomp+Landlock SMTP credential broker. The existing six actual kernel-confined SMTP processes and no-network RFC3207/8314 AUTH tests remain separately mandatory. No production SMTP/IMAP, host volumes, v9 machine, live provider, release YAML or deployment are involved. \`production_ready=false\`, \`live_cutover_authorized=false\`.
