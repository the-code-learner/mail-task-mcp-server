# v10 strict eight-original-service Core assembly (preproduction only)

This is a nondeployable, signed-stage, same-owner-PID Core-host assembly
requiring all eight physically pinned original v9 DATA+CODE V3 SQLite
store classes BEFORE any real HTTPS/MCP or Rust Wasmtime process starts.

Core must provide the original verified source mount, a first-party
read-only migrated FileStore, signed host JWT bridge and gateway, signed
first-party broker readiness and operational state. This factory binds
the other seven original database service classes from that same mount:
Knowledge/Scopes, MailboxCache, Analytics, SchedulerEngine, MailAccountStore
metadata, ContactBook and TrackingApprovalStore. Construction refuses
any missing/mismatched mount or unsupported v10 development opt-in.

Only the existing signed FileStore read-only browser/MCP route is admitted.
Other stores remain host-private readiness witnesses. No historical
approvals or contacts grant new consent; no v9 mail keys are decrypted;
no IMAP/SMTP, automatic worker or new tools are enabled. All services
open fresh per-thread immutable/query_only owned SQLite readers and
recheck their verified physical source identity. A broken source revokes
Core ingress/reaps the exact supervised Rust child.

Four additional OCI tests increase the original complete signed-stage
long-lived service suite to 56 strict zero-skip cases: all-eight admission
and thread-safe readiness, missing opt-in refusal, unexpected SQLite
WAL refusal, and real TLS/HTTPS/Rust source drift fail-closed.

CAUTION: This is NOT a production Core runtime and does NOT prove
full owner/project/tenant ACL migration, installed v9 writer/restart
stop, operator Portainer cutover or rollback, actual SMTP provider
at-most-once recovery, guest plugin sandbox, or released signed OCI
image. In particular do not interpret a stage with all eight read
models as full DATA and CODE service activation. Keep all release
blockers open and production_ready=false.

## Permanent fast source admission alongside full OCI

CI now audits every original eight-store first-party source module on
all PRs targeting the preproduction integration branch, not only after
a branch merge. It parses Python AST and refuses missing/replaced source
classes, missing bind entrypoints, stage names differing from the exact
eight known SQL stores, omitted binding calls or missing signed HTTPS
readiness injection. Twenty-four deterministic adversarial checks cover
source omission, comment-only masquerading, malformed AST, SQLite store
name replacement, missing signed app binding and symlink admission.

This fast check supplements, never replaces, the 56 genuine nonroot
offline OCI signed HTTPS/Rust test cases. The source receipt always
asserts production_ready=false, cutover_authorized=false and no send.
