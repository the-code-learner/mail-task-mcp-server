# Native v10 OSS — original Core private signed ZIP staging (no execution)

**Development-only and explicitly NOT an installer, Runner launch path,
MCP tool, Portainer release or approval to send email.**

PR #291 integrated the original durable Ed25519 publisher trust verifier
as a read-only host-only API on the *actual* nonroot native v10 Core.
This change connects the same verified publisher-signed Component Model
bytes to the **already existing** `CoreSignedPackageJournal` in the
original Core's existing owner-private `PermissionBroker` SQLite.

This is the safe preparatory persistence step for a future signed plugin
installer. The signed bundle is data stored in the Core, never executable
authorization. It is not downloaded by the Core, fetched from the
internet or loaded by an interpreter.

## Host-only staged / reinspection / abandoned lifecycle

The three Python methods are available only on a trusted
`NativeV10Core` object and are deliberately **not** registered with
MCP, HTTP, WebGUI, WIT or any plugin manifest:

- `stage_signed_candidate_by_host(...)` requires the original Core's
  already authenticated actor and project, explicit authenticated
  administrator review, exact host-pinned SHA256, and the original
  `CoreSignedWasmPackageVerifier` backed by the **durable** approved
  publisher public key store. It reuses the already installed canonical
  Ed25519 verifier, checks current publisher revocation, then atomically
  records exact signed bytes and a `stage` audit event with generation 1.
- `reinspect_staged_signed_candidate_by_host(...)` retrieves the same
  private SQLite archive after a new native Core restart and requires
  both byte-for-byte package digest and a fresh publisher signature
  plus the **original durable publisher trust revision**. A key
  revoked then reapproved is *not* enough to revive the old review.
  The original latest stage journal and full manifest identity must
  still match.
- `abandon_staged_signed_candidate_by_host(...)` requires exact
  package SHA and original journal revision for an optimistic
  compare-and-set. It marks the exact `staged` archive `failed`
  without deleting its original package bytes, prior audit,
  installation ID or actor proof. Failed/abandoned/duplicate IDs
  cannot silently be reused.

The plugin authority ledger, original per-project permissions, grant
table, trust roots, actor sessions and original v9 data are **not
updated** by staging. Signed archives never create an active Core
installation; `postmaster_tool_invoke` remains hard-denied. No Rust
binary, subprocess, guest WIT callback, mail runtime, SMTP socket,
Docker daemon/socket, new network port or dynamic Core service is
introduced into the native Core image.

Installation IDs are globally unique inside the original Core, even
across different project groups: the journal now also refuses two
different tenants from staging the same exact ID. Permissions and
owner-scoped records still cannot be inferred across projects.

## Original Core boot and error recovery

The native Core's existing read-only
`NativeV10SignedPluginRecovery.snapshot_by_host()` runs before MCP
startup and on status. It now also discovers the original signed ZIP
journal if present and validates the following for current project:

- signed blob SHA256 agrees with the persisted signed package digest,
  with a strict per-package 8 MiB limit and at most 64 candidate rows;
- two journal tables coexist, no silent half-created schema;
- every signed package has matching last original journal audit for
  project, installation ID, plugin ID, component/package hashes,
  generation and expected lifecycle event;
- `staged` requires journal revision 1 / generation 1 and **no**
  installed plugin entry, even under a different project;
- `active` (which this code NEVER creates) must correspond to exact
  existing original Core enabled installation. `disabled` cannot
  retain an enabled installation.

Any inconsistency fails the **native Core boot before exposing MCP**.
No part of recovery deletes, silently repairs, reenables or revokes
historical state. That matters for cryptographic audit, rollback and
lossless migration. Redacted current-project status shows staged,
failed, active-but-unattested and disabled counts only. There are no
signer private keys or plugin source bytes in MCP status.

The boot check verifies the stored byte hash and original SQL
lifecycle only: **it does not reverify a publisher signature at boot**
because the Core does not automatically trust/restore the public
publisher key. Explicit host reinspection is required. SQLite internal
audit is not an immutable external witness and must never be treated
as a substitute for one.

## Acceptance and release blockers

The new tests use **actual** nonroot native Core fresh installation,
a real owner-private SQLite, original trusted `CoreAuthorityLedger`
and a freshly generated Ed25519 publisher key signed only in memory.
They cover real staging, SQL byte equality and audit, reboot,
read-only reinspection, revocation and revoke/retrust denial, CAS
abandon preserving signed package and audit, missing/forged lifecycle,
changed signed bytes, incorrect actor/admin authorization and
cross-project installation ID collision. They assert no active
installation/grants, no child Runner, no SMTP and no MCP staging tool.

The real native development OCI build carries only the native
signed verifier/journal Python modules; Rust/Wasmtime are absent.
The **full original v9→v10 lossless migration pipeline** includes these
tests as well as native OCI first-install/old-data cutover rehearsals.

Do **not** confuse a signed ZIP stored as `staged` with a signed
package's approved WIT imports, genuine kernel-attested Wasmtime,
a delegated per-plugin cgroup, separately isolated user/network
namespaces, resource owner grants or an authorized activation.

The final single-YAML Portainer deployment and issue #136 are
still unresolved. Host-private journaling is a building block toward
an operator-reviewed installer that will require fresh signature,
per-plugin OS isolation, service review and resource-owner consent
before executing any untrusted guest.

## Full private Core copy-first disaster recovery for signed archives

The existing native Core independent private snapshot utility now validates
**every project group**, not just the current actor, before it accepts a
signed backup. It independently checks the exact original Core signed ZIP
blob SHA256 and length, global installation-ID uniqueness, matching original
last lifecycle audit and that no staged/failed archive has an active Core
installation. A missing journal table or orphan audit **rejects the entire
snapshot**; no partial ZIP archive can be declared recoverable. The count
scan uses a hard `LIMIT 4097` before materializing rows; 4096 global and
64 per-project archives are the current bounded developmental profile.

The full copy-first backup serializes all private Core files using SQLite's
safe logical backup, independently pinned manifest SHA-256, modes and xattrs.
The original **public** durable publisher trust store must be provisioned
under that same owner-private Core snapshot root to survive loss of a host
volume; merely restoring the signed ZIP without its original public key
revision is insufficient for safe reinspection. The added real Core test
stores `publisher-trust.sqlite` inside the private root, snapshots both
SQLite files, verifies the separately pinned manifest, restores to a NEW
Core directory, restarts the actual original Core, reopens the restored
public trust and Ed25519-verifies the original signed ZIP. All records,
archive bytes and audits remain unchanged and no WIT/Runner starts.

The backup refuses intentionally corrupted signed ZIP bytes and missing
audits **before creating any accepted snapshot destination**. It does not
trust a package signature as a grant, enable SMTP or bypass issue #136.
The standalone snapshot reader performs SHA and SQL consistency checks only;
a current Ed25519 trust decision still requires the separate original host
reinspection after restore, and an external operator-retained pin remains
necessary to prevent full-snapshot rollback.
