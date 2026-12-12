# Preproduction v10 — original v9 signed owner → double FULL WAL → AES-GCM spent → verified SMTP AUTH TLS → final 250

**OSS-only CI proof, not an operational SMTP provider.** Stacked draft after PR #358 (24 signed host-only AES-GCM secrets/crash tests), #357 (separate source-bound provider secret lease) and #356 (24 genuine TCP TLS AUTH tests). The original separate C seccomp/Landlock original v9 broker still cannot open any IP sockets; this **different host-side protocol rehearsal** runs strictly in disposable, nonroot, \`--network none\` CPython3.12 OCI.

## One original operation, never a new autonomous send

A first-party host supplies the exact ephemeral **already armed** ticket from the original RS256 JWT, approved one-time v9 job. The coordinator independently reopens the original immutable SQLite scheduled source using its expected physical SHA, obtains an independently derived source grant, and compares the *entire* grant plus exact original MIME/message digest (including private Bcc). Any mismatch, forged sender, CA/profile identity, account ID, mode or source SHA is rejected before the second broker WAL claim, while the original Core claim remains conservative \`in_doubt\`.

Only once the source and CA SHA and fixed profile identity are bound:
1. Original source owner Core WAL \`in_doubt\` already durably claimed, no replay.
2. Independent broker original HMAC \`in_doubt/revision1\` committed (\`BEGIN IMMEDIATE\`, SQLite \`synchronous=FULL\`).
3. One synthetic username/password bound to this exact operation/provider/CA encrypted with independent AES256-GCM/HKDF and HMAC in the same WAL.
4. An authenticated \`spent/revision2\` lease is FULL committed **before** the test-only credential is AES-GCM decrypted.
5. The preconnected real \`127.0.0.1\` TCP socket executes original \`smtplib\` with verified OpenSSL CA/SAN TLS >=1.2, second post-TLS EHLO and RFC4954 AUTH PLAIN; only then exact original sender, all original To/Cc/Bcc RCPT and MIME SHA/dot-stuffed DATA.
6. **Only final fake SMTP 250 after DATA** allows authenticated broker accepted/revision2 and Core original accepted to commit. A fresh independent broker read then verifies the durable signed receipt. Missing 250, TLS CA/hostname, AUTH 535, missing STARTTLS, revoked owner and changed source stay permanently \`in_doubt\`; spent secret cannot be reclaimed/reused.

**12 new integrated tests** reuse the exact same actual ephemeral X509 local SMTP server of the previous standalone 24 tests, without a fake transport success callback. They verify real signed original v9 consent, both durable WAL rows, AEAD spent, two TLS transport modes, authentic AUTH, original wire SHA and Bcc separation; plus final 250, lost DATA reply, TLS/trust/auth failures, CA/source mismatch and revoked consent. These run with **zero skips** inside source-pinned nonroot Docker CI, before existing six Linux kernel broker process tests. Extra eight pure-host source gates prevent a CI regression that accidentally drops tests.

**Explicitly unfinished:** this function is NOT invoked by the original production scheduled worker and does NOT grant network egress, access a real credential vault/KMS, open SMTP outside 127.0.0.1, or prove remote server acceptance. Real operational SMTP requires a separate reviewed privileged host egress broker with kernel policy, per-account credential isolation/rotation, externally trusted certificate pinning, robust SMTP accepted vs ambiguous classification and original-worker integration; this test route cannot be promoted in place. \`production_ready=false\`, \`live_cutover_authorized=false\`. No v9 machine, deployment, Portainer, real user volume or main merge changed.
