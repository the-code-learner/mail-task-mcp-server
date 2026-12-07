# Postmaster OSS v10: explicit owner/project sender recipient policy

Original v9 Sent history, ContactBook, tracking and previous manual
send approvals are NEVER current authorization for native v10.
The first native recipient preflight checks the actual decrypted
To/Cc/Bcc of a private native Core draft against an independently
configured local host-owner policy for the exact actor, project group
and existing enabled original mail account.

A trusted local Core owner can update the FULL policy via
`NativeV10RecipientPolicy.replace_by_host`, which is deliberately
NOT exposed through MCP or WIT. A verified operator confirmation,
matching original Core actor, exact previous generation and SQLite
BEGIN IMMEDIATE compare-and-swap are required. No policy means DENY.

Rules can allow exact addresses or exact domains, with explicit
per-address DENY taking precedence, including blind-copy recipients.
Allowed domains never silently include subdomains. Rules are JSON
canonicalized, Fernet encrypted with the existing preserved private
Core draft key, authenticated by domain-separated HMAC, and
versioned. Stored policies and results never expose the actual
allow/deny list outside the owning privileged Core process.

One SDK MCP tool `postmaster_mail_recipient_policy_check` is visible
only after trusted local operator mail opt-in. The MCP client supplies
only its own draft ID; result includes original sender account ID,
counts of recipients allowed or not allowed and the current
version (not addresses or Bcc list). No MCP tool changes the rules.

An additional atomic fence freezes the exact current policy
generation and HMAC with every NON-SENDABLE human review receipt.
Existing development review records are additively migrated with
version 0/empty policy without changing IDs, cancellation or
draft bodies. Changing policy makes old review stale; a new
draft revision and new human review must be requested.

IMPORTANT: even a successful allowlist decision NEVER authorizes
SMTP. Current suppression/opt-out verification, legal/recipient
policy, fresh operator approval, one-shot handoff, the uncertain
SMTP outcome and full remote Access authentication are separate
mandatory stages, not supplied by these tools. Old scheduled v9
SMTP jobs remain QUARANTINED_NEVER_EXECUTE.

Real original v9 encrypted mail accounts, full pinned snapshot
and independently restorable rollback fixtures cover default
denial, blocked Bcc over an allowed domain, version staleness,
scope separation, bad operator updates, corrupted ciphertext,
private Core backup/restore and OCI default nonroot SDK tests.
Development only; no v9 production YAML or volumes changed.