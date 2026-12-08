# V10 Core staged-restart admission

Status: **inert draft OSS v10**, stacked on #298. No installation, runtime start, SMTP, Portainer, v9 source change, or live migration is authorized.

Persisting v10 administrator settings is not equivalent to applying them. A candidate Core must not launch from a stale browser preview, a secretly changed parent environment, an unregistered/privileged override or a truncated settings audit.

The new host-only SystemSettingsRestartGateV10 introduces a strictly scoped prepare/admit sequence. A fresh 32-byte-or-longer independent host key signs an HMAC ticket covering the exact instance identity, original entire trusted process environment, settings revision and canonical non-secret overrides, randomized nonce, requested restart keys and expiration. No plaintext credentials or offline password hashes are in tickets or diagnostics.

Under SQLite BEGIN IMMEDIATE the gate verifies each persisted override against the original reviewed Core specs, replays all audit revisions and final digests, rejects invalid or missing history, and validates effective Core restart settings including context overlap, weight totals and attachment/message envelope compatibility. No plugin, bootstrap, secret, identity, hot File Store or deployment variables are inherited as administrative restart overrides.

The independent trusted supervisor, NOT untrusted MCP JSON or HTTP fields, must explicitly approve admission and start the new Core child synchronously inside the short context. The gate returns an immutable fresh child-environment snapshot, never modifies os.environ or caller dictionaries, and holds the SQLite writer fence only for the spawn handoff. Successful handoff consumes the ticket exactly once; failed synchronous spawn rolls back its admission.

This component deliberately does NOT spawn processes, attest health, switch ingress, migrate original v9 data, edit Docker, perform runtime rollback or give release approval. The production supervisor must separately implement health probes, explicit rollback, service-state idempotency and signed artifact/volume checks. The SHA-based settings audit provides consistency, not an external anti-rollback root; durable independent protection remains required.

The new test workflow exercises disposable local SQLite DBs, stale/replayed/expired admissions, credential changes, protected keys, audit corruption, invalid combined settings and a genuine concurrent writer-fence test. Run with PYTHONPATH=src python -m unittest discover -s tests -p test_v10_settings_restart_gate.py -v.

The read-only offline settings preflight now independently verifies the admission table primary-key schema, each nonce digest, exact instance identity, original settings revision floor and every durable record. It returns system_settings_restart_admissions_verified; absent admission tables remain legitimate for pre-existing v10 snapshots. This detects malformed ledger data but does not replace a separately anchored rollback floor.
