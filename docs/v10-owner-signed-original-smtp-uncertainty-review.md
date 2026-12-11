# V10 Signed Owner Manual Review of Ambiguous Migrated SMTP

**Preproduction draft only.** This is a one-way quarantine operation on
already uncertain original v9 mail, not a way to send, resend, resume,
correct, requeue, accept, cancel or override an original job.

This extends the first-party source-pinned, signed Core RS256 owner browser
of #378–#382. A genuine RS256 Access token, live Core session identity,
original owner-to-group mapping and the exact original V3 source-attested
grant are required before the WebGUI will expose an action. No original job
ID, recipient, SMTP address, subject, bearer or raw URL is placed in any
HTML field.

The owner GET now displays inert, no-cache/no-link explanations when an
original mail journal is:
- in_doubt: SMTP outcome uncertain; delivery may already have occurred;
- accepted: provider acceptance durably recorded; never resend;
- operator_review: explicit no-retry manual review quarantine.

Only the in_doubt state gets a manual-review form. That form requires
the already-existing exact HTTPS origin, same-session HMAC CSRF,
source-bound opaque claim, independent review-event domain HMAC, explicit
checkbox and real signed owner identity re-verification before and after
the handler. Plugin, MCP guest and user-supplied job IDs are not accepted.

The host-only AuthenticatedOriginalMailOwnerConsentV10 checks the real
source-bound original grant, same host HMAC signed-consent table, and
existing HMAC/SQLite FULL WAL source fields. It calls the existing
first-party hold_for_operator_review atomic in_doubt-to-operator_review
transition, recording a separate owner-session-bound HMAC evidence digest.
This operation is irreversible, and still has no replay path. Attempts to
apply it to held or accepted mail, repeat it, or bypass the browser CSRF
are denied. A reviewer still needs independent real-world provider
evidence before deciding whether a new owner-authorized operation is
appropriate; no new operation exists in this PR.

The existing actual nine-service original v9 DATA+CODE, isolated
source-signed Rust/Python OCI acceptance increases to **23 zero-skip cases**,
adding authenticated WSGI/ASGI source-owner review of a genuine synthetic
in_doubt original SMTP and refusals on held/accepted states. No
production provider, network, operator volumes, host ports or live
credentials are used.

This does not close #381: after-crash production startup authority, signed
live-host deployment and full permission-brokered SMTP provider egress
still require completion and separate promotion.
