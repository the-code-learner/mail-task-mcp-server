# Postmaster OSS v10 immutable *review-only* email preparation

Native v10 Core now has a durable **human review request**, NOT a
sender or automatic scheduling API. A trusted local MCP client
may call `postmaster_mail_send_review_prepare` specifying an exact
encrypted native draft ID, CURRENT revision and a stable idempotency
key; the original host process fixes the actor+project group.
The Core calculates a deterministic MIME preview under the original
read-only sender account, validates the CURRENT draft revision under
one SQLite `BEGIN IMMEDIATE` transaction, then writes a private
non-sendable request record.

Core stores only the generated opaque review ID, actor/project,
draft ID/revision, sender-account ID, recipient count and SHA/HMAC
commitments. Body, To/Cc/Bcc, subject, reply text and client
idempotency key are NOT stored or logged in this review table.
The HMAC key is domain-separated and derived from the existing
separately preserved 0600 Fernet key; it does not expose a guessable
plaintext message/recipient hash. Exact retry and retries with a
second key for the same draft/revision return the same review ID;
key reuse for different content/draft is denied.

`postmaster_mail_send_review_list` returns only owner/project-scoped
safe review metadata, including a flag showing whether the original
encrypted draft has since been edited or discarded. Changing the
draft invalidates the old request; a new revision requires a NEW
review. `postmaster_mail_send_review_cancel` atomically and
irreversibly cancels one pending review; it cannot be reactivated.

Every state is non-sendable. There is NO method or MCP tool to
approve, queue, dispatch, retry, claim or send. The return format
always declares: `approved_to_send=false`, `smtp_send_possible=false`,
`requires_fresh_explicit_human_approval=true` and
`recipient_policy_and_suppression_not_yet_rechecked=true`.
Original previously scheduled v9 messages remain in their separate
permanent `QUARANTINED_NEVER_EXECUTE` safety ledger.

Before ANY future SMTP integration, a distinct host-authenticated
one-time explicit approval MUST be bound to exact HMAC+MIME digest
AND freshly checked recipient/domain permissions, suppressions,
account identity and original uncertain-send reconciliation. A
durable single-use send claim must be recorded before contacting
SMTP; if acceptance is uncertain, it must never be retried
automatically. Neither of those capabilities is added in this PR.

Tests exercise actual previous-v9 MailAccountStore, offline pinned
two-volume backup, encrypted Core draft, HMAC idempotency and
project/owner scope, revision changes, cancellation and corrupt
input. A separate complete *new v10 private Core* offline snapshot
and copy-only restore must reproduce the unchanged no-send review
request; the original v9 rollback and its idempotency keys remain
untouched. Official MCP SDK 2.x and one no-network OCI smoke
exercise preparation/cancellation, never SMTP.

All draft/preview/review operations remain inaccessible to
arbitrary plugins and are not an authenticated remote MCP service.
Kernel isolation #136, verified remote Access JWT per-request scope,
full mail recipient safety and signed Portainer cutover remain
mandatory blockers to live release.