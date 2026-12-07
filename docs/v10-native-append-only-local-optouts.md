# Native OSS v10: append-only local opt-outs before any possible SMTP

**Status: development only, stacked after PR #259. No mail sending, no release, no production cutover.**

The previous native Core can create encrypted drafts, show their RFC5322 previews,
check an explicit host-managed recipient allowlist, and prepare IMMUTABLE human
review receipts. None of those operations is authorization to contact someone.
A recipient may be explicitly allowlisted and **still have opted out**.

This stage adds `NativeV10SuppressionRegistry` in the same **new independent
nonroot v10 Core private Broker SQLite** (not in any original v9 volume).
It is initialized only under the existing trusted local instance-mail operator
opt-in. There is NO plugin/WIT write or list service, NO HTTP endpoint and NO
original SMTP transport.

## Trusted local host evidence, not inferred engagement

A verified **original local Core actor** may append an explicit opt-out or
manual do-not-contact address to a sender account in its own project group.
Each host call requires the exact source kind, a bounded private evidence
reference, operator confirmation and compare-and-swap on the exact current
generation. Email addresses and evidence references are encrypted with the
original separately backed-up private Core Fernet key. The keyed HMAC is
domain-separated and binds the **exact actor, project, account and generation**.
Updates only add; old blocks cannot disappear through replacement, retry,
duplicate import or accidental truncation. A retry with the **same evidence**
is idempotent and does not change the generation. A different verified
proof for an already blocked address is preserved as an additional
independently authenticated (address, source, reference) record in encrypted
document format v2. It advances the suppression generation and invalidates
earlier review receipts, even if the set of blocked addresses stays unchanged.
Old format-v1 ciphertext is still verified and readable; only a new host
append migrates v1 to v2 atomically with the original Fernet key. The
private backup verifier accepts both exact formats but rejects duplicate,
missing or reordered proofs.

The private host method is `suppression_registry.append_by_host(...)`. The
only corresponding original MCP tool is the **read-only counts-only**
`postmaster_mail_suppression_check(draft_id)`. It checks actual decrypted
**To/Cc/Bcc** from an actor/project-owned draft against its current private
snapshot; it returns no blocked email, Bcc, evidence reference, entire register
or private HMAC. Missing snapshot => `local_suppression_clear=false`; old
Sent, ContactBook, tracking, historical approvals and email opens do not
generate implicit consent or an inferred opt-out import.

## Lossless receipt and private-state transition

The send-review table gains two **additive** columns,
`suppression_generation` and `suppression_hmac`. Older development
receipts retain their IDs, content commitment, earlier recipient-policy
columns, cancellation and original draft ciphertext. Their default version
zero is **not** accepted as a completed local opt-out review.

Draft/review creation rechecks the exact recipient allowlist **and** private
local opt-out generation under the SAME SQLite `BEGIN IMMEDIATE` transaction.
Any later new block changes the local register generation, making a previously
prepared review stale even if its draft and allowlist are unchanged. Reprepare
of that same draft revision is refused. A new draft revision and a distinct
human review are necessary, never automatic approval.

The native mail draft key loader now refuses to mint a *replacement* key if
a previous draft-format marker, recipient-policy row, local opt-out row or
review receipt remains, **even when no actual draft rows exist**. A missing
original private key requires an explicit backup recovery, preserving the
existing encrypted/HMAC evidence rather than silently orphaning it.

The independent offline v10→v10 private backup/restore verifier also decrypts
and authenticates the original Core recipient policy AND local opt-out register
using the retained private key. It checks ciphertext, HMAC domain, scope
and canonical payload before issuing a snapshot or restore receipt, while
preserving the pre-existing version-1 manifest/proof shape so earlier verified
development backup manifests remain readable. The original v9 two-volume
snapshot/rollback remains read-only and independently SHA-pinned.

## Explicit non-goals and remaining production blockers

A host append-only local register is NOT a complete unsubscribe system.
Historical v9 opt-outs, unsubscribe APIs, legal bases, bounce complaints,
suppression across all projects/accounts and trusted external unsubscribe
imports have **not** been authoritatively reconciled. Therefore
`authoritative_optout_ingestion_complete=false` and
`suppression_policy_verified=false` are returned even when local blocks do
not match the draft. This must not be interpreted as permission to send.

`approved_to_send=false`, `smtp_send_possible=false` and
`live_cutover_authorized=false` remain invariant. There is no host approval
API, SMTP connection, scheduled replay, WIT plugin send, or unattended
resubscribe/unblock operation. Before any release: prove immutable original
opt-out source ingestion, cross-scope suppression policy, human delivery
authorization, one-shot uncertain-SMTP handling, nonroot plugin kernel #136,
remote identity/auth, actual GitHub Actions passes and final all-or-nothing
fresh/old-install cutover.

This is an isolated **stacked draft development branch**. Do not deploy it
over existing Portainer volumes, release tags, production YAML or real email
accounts.
