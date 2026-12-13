# v10 source-free first install: original ninth ReliabilityStore group

**Preproduction only. No v9 source, SMTP, IMAP, DSN processing, automated
retry, tracking calls or operator deployment.**

## Why the service was missing

A source-free fresh Core already initialized the eight **physical**
original first-party SQLite persistence stores. However original v9
`ReliabilityStore` is a NINTH distinct first-party *service group* with
delivery attempts, suppression records, original DSN/bounce state and
conversation/reply evidence. It shares **EmailAnalyticsStore's same
analytics SQLite DB**, not an independent ninth DB. Therefore a true
fresh install must create and verify this ninth real original schema,
without treating absence of v9 historical data as permission to send.

## End-to-end implementation

- Construct the genuine original `ReliabilityStore` against the same
  private original `email_analytics.db` as `EmailAnalyticsStore`,
  under the same signed Core host UID65532, flock and process-wide
  restrictive 0077 mask, with actual SQLite WAL and synchronous FULL.
- Run the original **additive** schema constructor including all real
  `tracking_deliveries` reliability/delivery columns and original
  `delivery_attempts`, `recipient_suppressions`,
  `suppression_events`, `conversation_events` tables and indexes.
  No fake ninth file, synthetic v9 source or unverified table shim.
- Every authenticated signed Core readiness, owner-account enrollment
  and clean HMAC generation now performs original read-only WAL
  `PRAGMA quick_check`, confirms all five native reliability
  tables, every original delivery-reliability column, and **zero**
  attempt, suppression, event, DSN and analytics/delivery rows.
- The original effectful first-party operations `record_attempt`,
  `suppress`, `unsuppress`, `record_bounce`, `correlate_delivery`
  and `process_inbound` all deny regardless of caller. No SMTP
  socket, provider secret lease, retry thread, auto reply, DSN fetch
  or suppression mutation is ever instantiated. One signed owner
  may still store an **encrypted disabled** account through the
  separately HMAC-bound same-WAL consent flow, without activating
  mail delivery.
- The existing clean signed physical HMAC tree already covers the
  whole analytics DB, WAL/SHM, encryption key and other seven real
  original stores. The extra original reliability tables and columns
  therefore automatically become part of the same independent
  restart generation, rather than a second untracked state file.

## Actual acceptance

Three more original first-party networkless UID65532
`--network=none --read-only`, signed HTTPS/JWT/MCP + compiled
Rust/Wasmtime real acceptance tests raise the first-install Core suite
**23 → 26 zero-skips**:

1. Exact real original reliability tables and delivery columns are
   present on the **same** analytics DB; no ninth file and no v9 rows.
2. Actual first-party attempt, suppression, bounce, DSN and reply
   mutation calls are denied, with native SQLite rows remaining zero.
3. An actual unauthorized direct suppression SQL bypass is detected by
   native signed Core readiness and refuses all subsequent Core
   requests before any SMTP or IMAP provider can run.

The complete pre-existing offline original nine-service **v9 DATA+CODE
upgrade and full rollback**, source/rollback physical SHA/permissions,
signed owner SMTP no-retry HMAC, source-free HMAC generation, eight
native store schemas, dormant owner credential custody and original
compiled Rust guest are still mandatory CI acceptance.

## Not yet a releasable email service

Signed owner provider activation, import/custody of real credentials,
key rotation/KMS, authorized per-mailbox IMAP sync, actual at-most-once
SMTP provider egress, live DSN/suppression state transitions and
operator-reviewed recovery are **not implemented in the fresh runtime**.
These are explicit following system milestones, never silently
activated by source-free schema creation.

No main/v9 Portainer, real user DATA/CODE/secrets, live mail, external
WhatsApp plugin repo or production release is touched.
`production_ready=false`, `live_cutover_authorized=false`.
