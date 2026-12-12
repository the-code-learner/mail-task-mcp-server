# Actual kernel-confined original SMTP: post-DATA EOF never resends, even on v9 rollback

**Draft / CI-only / original frozen v9 source / zero network. No production SMTP/IMAP credentials, no live operator files, no Portainer, no main merge.** Stacked on original signed-owner broker #349, RFC2047/SMTPUTF8 plan #350, independent parent accepted WAL #351 and real isolated SMTP socketpair #352.

## Third independent real C-kernel-seccomp/NNP/Landlock broker OS process

Previous #352 executes real \`smtplib.SMTP\` commands against a fixed local AF_UNIX socketpair fake peer only **after the exact same original job** was approved by real RS256 signed original owner and committed in-doubt to both Core and broker SQLite FULL WAL. It proves accepted fake 250 and physically kills a second broker after the second claim. This PR exercises a third failure cut at the **dangerous SMTP phase boundary**: the remote peer has received every source-bound, original-MIME SHA-verifiable dot-stuffed DATA octet but the Core never receives SMTP \`250\`. SMTP alone cannot establish if the recipient server accepted or discarded the DATA.

The third distinct, genuine nonroot Linux kernel-fenced broker OS process, spawned by the same reviewed C launcher and inherited host-owned stdio, executes:

1. Original source-pinned v9 \`ScheduledEmailService.process_once()\`, signed Cloudflare Access RS256 original owner click and revocable HMAC consent.
2. First Core-owned original SMTP \`in_doubt\` WAL COMMIT (synchronous FULL).
3. Second source+ticket+owner HMAC broker \`in_doubt\` WAL COMMIT (synchronous FULL).
4. Actual \`smtplib.SMTP\` 220/EHLO/MAIL FROM/RCPT TO/DATA on a private preconnected UNIX socketpair under actual seccomp/NoNewPrivs/Landlock. The fake server reconstructs and SHA-verifies every original MIME octet, including correct RFC5321 dot-unstuffing. The mock provider closes its socket **after the complete DATA but before answering 250**.
5. The broker returns no acceptance, exits with fixed error 71; the parent sees EOF and never treats it as an SMTP success. Both journal rows remain \`in_doubt\`, original scheduled job is not completed, fresh Core cannot re-arm or retry and source original bytes are unchanged.

The same standalone original \`source+owner+ticket\` proof remains required in all three genuinely separate OS processes: one fake accepted, one real SIGKILL, one post-DATA uncertainty. No path, SMTP server hostname, source owner, active sender, recipient list, JWT, credentials or session secret can be supplied by an MCP plugin; explicit developer opt-in and initial source-V3 provenance gate remain mandatory.

Existing all synthetic Unicode/MIME, active socketpair/SMTP, original signed JWT, v9 rollback and no-loss CI tests remain mandatory. GitHub CI explicitly validates **three independent real kernel process PIDs** and hard-refuses any missing post-DATA undecidable-state evidence. \`production_ready=false\`, \`live_cutover_authorized=false\`. Any actual production SMTP transport/reconciliation and live v9 migration remain separate, not authorized by this source-only stage.
