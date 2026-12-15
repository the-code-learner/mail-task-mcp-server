# v10 file-only first-party clean profile witness (preproduction)

The actual fresh and original v9 upgrade native processes share a new
first-party profile clean-stop contract. The original Core generation
seal and the outside HMAC HEAD alone do not describe the separately
stored identity/authority/settings databases. Do not treat either alone
as a full recoverable installation.

## Native first boot inputs

The signed first-party profile key directory now contains seven distinct
32-byte files, including a new `profile-state.key`. All are private 0600
files under a private 0700 directory; the original owner claim binds
their digests and directory identities. No automatic migration of an old
six-key profile, regeneration of a consumed approval or new authority.
The native, installer and profile keys must remain disjoint.

## Clean stop

After the existing original SDK drain, generation seal, outside HEAD
append, Runner reap and signed installation recheck, the file-only
activation adapter publishes one additional receipt. It reacquires the
actual outside HEAD lease and locks the pinned profile and ledger
directories. It hashes the exact three database files
(`authority.db`, `reviewed-wit.db`, `settings.db`) and original
bootstrap-consumption marker. Only the exact four private regular files
are accepted. WAL, SHM, journal, unexpected entry, alias, symlink,
changed inode, metadata or bytes refuse the witness. The witness reads
raw bytes, never performs SQLite recovery or checkpointing. Database
bytes, file identities, original owner approval/claim/consumption,
installation HMAC, source commit, mode and exact outside Core HEAD are
bound by a separate HMAC. The receipt is written with O_EXCL and fsync
outside the profile; partial receipts are never erased or retried.
A native CLI clean-stop report requires this receipt.

The independent operator must retain both reported digests outside the
candidate installation: `trusted_independent_host_generation_head_sha256`
and `first_party_profile_clean_receipt_sha256`. They are not credentials.
The earlier one-use approval remains consumed. SIGKILL must not create
a clean receipt or enable an automatic restart.

## Read-only independent process

Both `python -m v10_owner_file_fresh_service_cli` and
`python -m v10_owner_file_upgrade_service_cli` accept `verify-stopped`
in place of `serve`, with exactly the original signed input arguments,
`--signed-operator-approval-file`, and the two mandatory independent pins:

* `--expected-clean-head-sha256`
* `--expected-clean-profile-receipt-sha256`

This reopens original signed handoff and approval files, verifies the
consumption marker, outside HMAC chain and exact profile files. Success
returns `event=verified_stopped`, `read_only_recovery_admission=true`,
`automatic_recovery_authorized=false`. Failure returns 71 with fixed
redacted diagnostic; no native constructor, profile SQLite connection,
checkpoint, repair, deletion or provider access. The existing original
signed handoff verifier still reads original installation evidence.
All other invocations reject the extra pins.

## Limits and next system work

This is a generation-one, fail-closed admission prerequisite, not a
full persistent restart. Profile receipt publication occurs after the
original Core outside HEAD publication and uses an independently pinned
second receipt, not a single atomic cross-filesystem transaction.
Any crash in that gap leaves no acceptable profile witness. The read-only
command proves the profile and outside chain, not every mutable Core
generation byte. The actual subsequent native restart must revalidate the
original sealed Core generation under its original exclusive lock, verify
and spend the profile witness under a lifetime lock before any profile
SQLite constructor, and emit the next jointly bound generation. The
current directory locks are cooperative; no protection against hostile
host root or rollback of all locally stored keys and externally retained
pins is claimed. Independent remote monotonic trust, source-global writer
fence, safe mail adoption and production plugin authority remain separate
gates. No v9 live access, production `--core`, real SMTP/IMAP or deploy.

The two mandatory real executable TLS/clean-stop cases now also verify
both independent pins twice, refuse missing/wrong pins, preserve the
receipt and profile during validation, reject WAL and altered DB bytes.
The two real SIGKILL cases require absence of the profile receipt and
refuse stopped verification as well as a new serve. Exact-head full OCI
CI is required; source assertions are not runtime evidence.

## Explicit native fresh recovery extension

Fresh `verify-stopped` now additionally verifies every byte in the original Core generation under its original exclusive directory lock before opening profile databases. Fresh supports `--expected-clean-generation` (defaults to 1 only for verify-stopped). `recovery-preview` requires the original signed approval, both retained digest pins and explicit generation. It emits a distinct `RECOVER_EXACT_CLEAN_GENERATION_ONCE` claim bound to the original owner/installation and exact prior generation. The independent operator signs this canonical claim with the existing owner Ed25519 domain into a separate private file. `recover` requires `--signed-recovery-approval-file` plus the same inputs. A new generation-specific receipt is durably consumed under the held profile lease before any profile SQLite construction. The original Core revalidates the full prior generation again under its native lock; no reinstall. The profile lease remains held until final clean seal, which chains the exact consumed recovery record to the new outside HEAD and profile receipt. Prior pins cannot be reused even if a process crashes before making any database change. Subsequent generations use new independent approvals and pins; old receipts remain immutable. No auto-restart. Upgrade uses the same explicit per-generation approval protocol and original migration recovery constructor. The original two-publication gap and cooperative-lock limits remain. The mandatory sixteenth real process case exercises actual MCP Knowledge persistence, two successive recoveries, wrong signer, replay refusal and SIGKILL without a third clean receipt.

Each explicitly recovered generation creates a new exclusive, short private `/tmp/v10-recovery-ipc-<original-claim-prefix>-<generation>` directory **after** the durable recovery spend. This preserves the prior Runner socket and never silently reuses or deletes a stale IPC endpoint. The original signed bootstrap directory remains bound; the recovery directory is a deterministic host-only derivation, not an operator-supplied path. The original Runner requires a direct `/tmp` child. No rearming after constructor failure.

## Upgrade recovery extension

The upgrade `verify-stopped` command additionally opens the original completed stage in immutable read-only mode, verifies the full native clone generation under both canonical private clone locks, and closes the source mount. A proof-only source object has no Settings database and cannot enter the writable FileStore constructor. On a new independently signed recovery, the same durable profile spend occurs before profile SQL. The existing original stage is remounted read-only, the exact clean original host witness is loaded again, and the original recovered Core constructor rechecks/spends it under its native clone locks. No derivative mkdir/derive call, original source write or mail replay. The source mount remains owned by the activation until final receipt or refusal. Runner IPC is fresh per generation for both modes. Extensions remain disabled: a predecessor that requires a native extension snapshot is refused. The mandatory seventeenth case repeats authenticated MCP persistence and SIGKILL across independent upgraded Core processes, verifies original v9 DATA/CODE rollback after each clean stop, and rejects stale pins/replay. Exact-head runtime validation remains required.

## Optional independent monotonic authority (CI only)

Both file-only native roots may contain exactly one additional private directory, `remote-head` (0700), containing `url.txt` (canonical HTTPS localhost:port), `operator-token.hex` (64 lowercase hex characters), `signer.pub` (32 raw Ed25519 public bytes), and `ca.pem` (bounded PEM CA). All files are owner-only 0600. The independent original owner claim binds the directory identity, all four byte hashes and the derived stable installation stream. The token and receipt signer must be distinct from installation/profile/owner/publisher keys. Removing the directory or substituting any file changes the signed approval claim. Preview parses and pins TLS without making a network request. First boot checks signed remote genesis before consumption or profile SQL. The existing native outside anchor verifies local/remote parity before Core and performs one remote CAS after local HEAD fsync under native locks. Clean profile publication requires acknowledged CAS plus signed remote readback; verify-stopped/recovery preview/spend require exact prior remote HEAD and locally pinned receipts. An uncertain CAS or remote/local mismatch quarantines the candidate; no automatic retry/reconciliation. Two new actual process tests cover wrong signer before mutation, TLS/Ed25519 CAS for fresh and upgrade generations 1–2 and independently advanced remote checkpoint denial of otherwise valid local pins. No external-host deployment, network policy or off-host operator service provisioning is claimed. Authority remains loopback-only preproduction, maximum 128 generations; older local-only mode does not imply remote rollback protection.
