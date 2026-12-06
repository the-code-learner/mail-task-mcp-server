# v10 OSS — Remote mutual-TLS Permission Broker witness (development-only)

This is a **real TLS 1.3 transport and a remotely callable linearizable CAS reference service**, stacked on PR #206. It is not proof of an independently operated security domain, KMS/HSM monotonic storage or a production-ready anti-rollback system. The deployed v9 mail/MCP/WebGUI/Portainer stack remains untouched.

## Host-only architecture and protocol

The module `plugin_core_remote_tls_witness_v10.py` implements the existing original `CoreExternalBrokerWitness` contract. The original Core configures one HTTPS origin, exact ledger ID, trusted CA certificate, Core client certificate and owner-only Core private key. TLS 1.3, server name verification and client certificate authentication are mandatory; there is no HTTP fallback, redirection or guest-selected URL. Invalid/missing certificate, untrusted peer, timeout, malformed JSON, unknown response or unknown state **fail closed**. No guest, plugin, MCP agent or browser can configure this adapter at runtime.

The separate `plugin_reference_remote_witness_service_v10.py` provides a reference HTTPS listener with mutual TLS 1.3 and a simple SQLite backing store. It requires the Core certificate's exact SHA-256 DER fingerprint to be pre-registered for each immutable ledger ID. A certificate trusted by the CA but not assigned to a specific ledger is denied. There is no anonymous ledger creation, browser CORS, catch-all capability, override endpoint, recovery endpoint or grant-mutation API.

| Method | Route | Response |
|---|---|---|
| GET | /v1/ledgers/{ledger_id}/state | Exact committed sequence + digest |
| POST | /v1/ledgers/{ledger_id}/cas | 200 applied=true, or 409 applied=false |

The POST JSON contains only the exact expected state and the next state: sequence increments by exactly one, each digest consists of 64 lowercase hexadecimal characters. No contact rows, JWTs, credentials or plugin file content are sent to the witness. The protocol is strict about Content-Type, bounded length, duplicate fields, Host, HTTP method, TLS peer identity and redirects.

The reference SQLite backend requires explicit only-once initialization, owner-only database directory and file permissions, rollback journal, synchronous=FULL, and BEGIN IMMEDIATE serialization. The **TCP bind interface is not an authenticated public hostname**: a non-loopback listener requires an explicitly host-provisioned `expected_host_header` (for example `witness.example:8443`), independent of a `0.0.0.0` bind address. It denies malformed/forged Host headers; Core clients still independently verify the server's real TLS certificate hostname. Never infer the public hostname from a reverse-proxy header. It returns CAS success only after the remote SQLite commit is completed. After restart it reads its previous state rather than implicitly recreating an absent store.

The original witnessed Permission Broker remains authoritative for exact Core permissions: installation generations, tenant-specific actor ACLs, sessions, all consent-backed grants and revocations, HMAC-signed selected resources, and service finalization. Every protected operation compares its **entire** canonical SQLite state against the independent witness under a transaction. The witness advances before the Core commits. If the witness advances but the Core crashes or loses the HTTPS acknowledgment, the Core's old snapshot must fail closed on every subsequent read or write.

## Real acceptance tests (not synthetic TLS mocks)

The new CI uses an ephemeral RSA signing root and real server and client certificates with a TLS 1.3 loopback listener. It checks:

- Real mutual certificate authentication, certificate chain and server hostname verification, unsafe private key permissions, wrong CA, missing client certificate, authorized certificate against the wrong ledger and CA-valid but unauthorized client.
- Fixed routes and rejection of malformed JSON, duplicate keys, unsupported methods/Host/path, replayed or nonmonotonic CAS requests.
- Remote witness process shutdown/restart and state retention; refuses missing or reinitialized witness storage.
- Four independently **spawned** Python Core processes writing independently authenticated session rows to the same original broker SQLite file while the remote service serializes CAS updates. The final session count and witness sequence must match the successful writes.
- Complete rollback to a previously authentic Core broker SQLite file after a revocation. A fresh Core or existing broker cannot resurrect the revoked grant even when its old local audit history is complete.
- Actual independent CAS success with simulated lost network acknowledgment, and full remote TLS outage: no local grant may commit and the remote-ahead mismatch remains closed.
- The **actual original Rust/Wasmtime four-import Ed25519-signed guest** with independently RSA-signed admin/owner login, two-stage admin selection, per-resource original Core owner ACL and five separate owner consents. It runs with the TLS witness and the same real development Core contact and approved HTTP provider as previous PRs. After one successful guest call, restore an authentic pre-revocation broker file: a second call is blocked without an additional HTTPS provider request. Also test TLS isolation before invocation and after four actual WIT callbacks but before accepting the final proposal.

The test TLS service runs on a separate socket and stores its state in another SQLite file. Four **separate processes on one machine do not prove separate hosts or security domains**.

## Mandatory independent security and operational controls still missing

The reference service SQLite file is **not itself rollback-proof**. A compromised remote root user, writable VM snapshot or coordinated restore may roll back the witness as well as the Core. Merely moving this service to another VM does not satisfy the production anti-rollback security contract.

Production adoption requires an independently maintained monotonic external authority (hardware protected monotonic counter, independently operated HSM/consensus log, or equally strong tamper- and rollback-resistant storage), per-ledger client certificate issuance and revocation, key rotation, separate networking and storage protection, external audit, multi-host race/failover tests, bounded request capacity, backup and recovery exercises and verified crash durability.

The current full-snapshot digest is O(number of database rows) per protected transaction and should be benchmarked and hardened before real workloads. A faster incremental hash may only replace it with an equally complete, tamper-evident commitment including schema changes, all rows and cross-table audit semantics.

### Fail-closed recovery policy

When the external witness is ahead, a Core service cannot safely guess the missing state. Operators must quarantine the affected Core, suspend plugin/background side effects and preserve the original SQLite file, its guard, relevant backups and independently authenticated witness state. Recovery may resume only with a **separately verified exact Core image whose whole-state digest equals the current independent witness**. If no such image exists, this version has no safe automated recovery. Never decrement/reset the witness or advance it to a guessed local digest; this could restore revoked grants. A future audited, multi-party authorized recovery transaction requires its own separate design and acceptance.

There is deliberately **no** HTTP route or MCP tool for force-reset, witness rewind, privilege escalation, storage file upload or automatic reconciliation.

## Scope and rollout

This is an isolated open-source development PR and is not merged or activated. No postmaster-mcp.yml, v9 runtime or production config changes are included. Untrusted community ZIP execution and deployed v10 contact/file catalog integration remain blocked pending issue #136 security acceptance. SaaS-specific and closed-source features remain outside this repository.
