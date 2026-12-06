# v10 OSS — independently witnessed *entire* Permission Broker SQLite snapshot

**Opt-in development security slice, stacked on #205. Never automatically mount
this on v9, install arbitrary plugins, or treat a local in-memory witness as
production anti-rollback.**

## Why the existing WIT policy witness is insufficient

The existing `CoreExternallyWitnessedWitPolicy` protects the independent
publisher-contract SQLite database. It cannot detect replacement of the
**separate Permission Broker SQLite database** containing installed
plugin generations, Core sessions, Cloudflare Access bindings, per-resource
actor ACLs, administrator-selected signed WIT resource plans, original scoped
owner consents, five separate grants and revocations. Copying an older valid
broker DB and its HMAC audit history could revive authorizations even when the
reviewed publisher contract itself has not changed.

`WitnessedPermissionBroker` is an opt-in subclass of the **original**
`PermissionBroker`. All original Core functions that receive this broker
continue to use the same permission tables and original grant/ACL checks.

## Independent cross-Core monotonic witness contract

- `CoreExternalBrokerWitness` is a host-only abstract interface requiring
  a strongly consistent **independent security and failure domain** with
  authenticated reads, durable compare-and-set, all-worker serialization,
  anti-replay, non-resettable state and strict sequence increments.
- The witness commits only `(monotonic sequence, SHA-256 canonical snapshot
  digest)`; **no contact data, credentials, JWTs or individual grants** leave
  the Core for the witness. The digest hashes the entire logical SQLite
  application schema and typed table contents, including previously existing
  unrelated Core/plugin permission tables. The guard's own data row is excluded
  to avoid self-reference, but its schema is included.
- A brand-new empty broker file must be explicitly initialized with
  `bootstrap_new=True` while the external witness is in zero state. An
  existing unsealed DB is **never silently migrated**. Subsequent independent
  workers must reopen with `bootstrap_new=False` and the identical witness.
- Every witnessed `with broker._connect()` starts `BEGIN IMMEDIATE`,
  verifies both external state and local full snapshot, and computes the
  updated digest within the same locked broker transaction. If the schema or
  data changed, an external CAS advances **before** SQLite COMMIT. A CAS
  refusal/outage cancels the local transaction.
- Once the witness has advanced, a crashed SQLite COMMIT, power loss, partial
  filesystem restore or complete broker-file replay leaves the witness ahead:
  all subsequent protected authorization/changes **fail closed**. Operators
  need a separately designed, independently authenticated recovery protocol;
  code must not infer the missing rows or rewind the witness.
- `executescript` is handled statement-by-statement under the witnessed
  transaction (SQLite's native `executescript` implicitly COMMITs). Outside
  the context, ordinary SQL, explicit commit and direct attached databases
  are refused. Existing Core calls that issue a redundant `BEGIN IMMEDIATE`
  are handled as an already-reserved transaction, never as a weaker one.
- The existing `SqliteAtomicGrantFence.transaction` now calls the opt-in
  broker witness checker **after** reserving both the Core domain SQLite DB
  and attached permission broker. A restored older grant/session/owner ACL
  therefore cannot authorize a contact-domain mutation or outbox write.

## Fail-closed acceptance tests

`tests/test_v10_broker_external_snapshot_witness.py` exercises real SQLite:

1. First-only explicit bootstrap and separate Core reopening, refusing
   silent migration from a previously unprotected broker.
2. Actual Core sessions, resource ACLs, permission grants and revocations
   advance the independent witness, with a second broker instance seeing
   only the current revoked state.
3. Full broker SQLite copy-and-restore from before a revocation cannot
   authorize anything, and an independent new Core instance fails to open.
4. Direct SQL modification of original actor ACLs, or an unexpected schema
   addition, is detected even if local row audit HMACs remain valid.
5. External outage and remote-ahead mismatch deny normal reads and writes.
6. Rejected external CAS rolls back actual pending grant/session SQL.
7. Direct non-transactional calls cannot use the guarded broker connection.
8. The original Core attached SQLite domain transaction refuses a restored
   permission DB **before** inserting another domain event.
9. Original Core `executescript`/nested `BEGIN IMMEDIATE` do not allow
   non-witnessed commits and only one CAS occurs per changed transaction.

## Actual Rust/Wasmtime, independently authenticated browser and restored broker

`tests/test_v10_broker_witness_real_wasmtime_e2e.py` instantiates the
**unchanged existing** independently RSA-signed admin/owner Access JWT,
original WSGI two-stage resource selection and original Core owner ACL
assignment, five distinct owner WSGI consent grants, Ed25519 signed
four-import Rust/Wasmtime guest, and the same real Core CRM/HTTPS sources
from #205. The **only** changed original dependency is the original Core
PermissionBroker instance, which is now a witnessed subclass.

After one successful guest execution it saves an authentic pre-revocation
broker SQLite copy, revokes the contact owner's three original grants via
the real authenticated admin browser, restores the old SQLite image
(including HMAC history), and attempts a fresh signed Wasmtime execution.
The original Core must deny the stale restored authorization without an
additional provider GET; the same remote witness rejects the restored DB
on a fresh separate Core process/instance.

A separate real Runner test confirms full guest execution is denied with
no HTTP send when the independent witness is unreachable after five
otherwise valid owner approvals. These are **actual Rust execution tests**
on nonroot Linux, not a mock WIT plugin; the remote CAS fake remains
test-only as above.

The test-only `FakeExternalCAS` is intentionally **not independently
durable and cannot be deployed**. It is an adversarial simulator of the
abstract remote interface, not a local replacement for remote KMS/HSM/
consensus storage.

## Pre-production constraints (still open)

- Implement and validate a real external, mutually authenticated,
  independently operated, strongly consistent CAS witness. Design the
  unauthorized/remote-ahead disaster recovery and secure initial import
  procedure; merely placing a second SQLite file next to the broker is
  insufficient.
- Audit every production broker access path, including any external raw
  SQLite connections, attached DB writes, non-transactional caches and
  migrations. Only processes using the witnessed broker and verified
  atomic domain fence are protected. A privileged hostile host/root may
  bypass the Python wrapper; runner OS isolation remains mandatory.
- Prove throughput, timeouts, availability and fault handling across
  genuinely separate Core processes/hosts and remote witness partitions.
  The canonical snapshot hashes the entire application ledger and is
  intentionally expensive; larger databases need a similarly strong
  authenticated incremental commitment without broadening attack surfaces.
- Integrate deployed Core contact/file catalogs and approved resource
  directory with the corresponding signed WIT pathways. The existing
  v10 development CRM is not v9 production contacts.
- No live deployment, `postmaster-mcp.yml` edit, core release, v9 runtime
  change, SaaS/multiuser closed-source implementation or merge is included.
