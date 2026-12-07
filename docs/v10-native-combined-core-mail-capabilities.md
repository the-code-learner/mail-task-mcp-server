# Native OSS v10: combined IMAP, recipient policy and opt-outs

DEVELOPMENT ONLY. NOT AN INSTALLER/RELEASE. NO LIVE V9 CUTOVER.

This branch integrates the features in PRs #260, #261 and #262 on top
of #259, with no imported legacy v9 mail runtime and no SMTP transport.

## One original Core, separately gated abilities

| Original nonroot process configuration | MCP tools | Behavior |
|---|---:|---|
| Baseline native Core | 10 | Own-project migrated data; original scheduled SMTP jobs inert |
| Explicit local original-mail operator | 23 | Encrypted native drafts, policy and opt-out CHECKS only |
| Local mail operator plus EXACT original IMAP hostname | 24 | Read-only IMAP EXAMINE and BODY.PEEK headers only |

The private host-only recipient policy import is a third, mutually
exclusive one-shot CLI process mode, not an MCP/WIT tool. It reads a
verified original-owner 0600 JSON file from a separate 0700 directory,
never from original v9 volumes or full Core private backups. Exact
prior policy generation and original operator confirmation are required.
Policy recipients do not appear in command arguments or CLI outputs.

No agent-supplied actor, project, IMAP hostname, opt-out record,
operator confirmation or recipient-policy JSON is accepted by an MCP
tool. These are original process-host trust decisions.

## Full original-state preservation

- Original v9 encrypted accounts, Stored Files, scheduler and project
  data are SHA-pinned, staged read-only, and have a separate rehearsed
  copy-only rollback.
- The new nonroot v10 Broker stores encrypted drafts, idempotency
  HMACs, original sender policy, append-only local opt-outs, never-send
  review receipts, and original SMTP quarantine.
- Original private Fernet key is retained together with ALL encrypted
  or HMAC-protected Core state. Missing key refuses startup even if
  zero draft rows remain but policy, local opt-outs or review records exist.
- Any additional opt-out increments the monotonic suppression generation
  and invalidates earlier human review status. To, Cc and Bcc are
  checked in the original Core under the same SQLite transaction fence.
- Independent offline v10-to-v10 private snapshot/restore verifies
  original ciphertext, HMAC, source identity, original key, immutable
  reviews and anti-send ledger. Original v9 snapshot remains untouched.

The added integration regression uses actual prior-v9 encrypted account
fixtures, explicit IMAP host, sender policy, hidden Bcc block, send
review, new private snapshot and restored original identity with
network sockets prohibited.

## Production blockers, explicitly NOT solved here

A successful allowlist or no matching LOCAL block is not complete
recipient authorization: historical v9 and third-party opt-outs are
not authoritatively reconciled. The current native Core has no
production SMTP approval, transport, once-only delivery/uncertain-state
handling, remote Access authentication or proven plugin kernel #136.

Approved-to-send, SMTP capability and live-cutover flags all remain
false. Both exact-head GitHub Actions suites must pass before any
development merge; passing those tests is NOT permission to deploy.
