# Postmaster v10 OSS — consolidated preproduction source candidate

This is a **CI-only consolidation branch**, not a v10 release, automatic
upgrade, v9 deployment replacement or approval to send email.

Source baseline: `de42da32fd65167789c12df2ac919079e9d9944f`
(draft PR #432, stacked on #431 and its ancestor PR chain).
Actual main baseline: `496431ec46a14d97e51c3c01c12b34d348ddffbb`
(four more recent docs-only commits on main).
This branch carries all source files from the v10 head plus the TWO
missing main documentation files, without rewriting `postmaster-mcp.yml`,
`requirements.txt`, `VERSION` or the already-installed v9 stack.

## Why this integration branch

The previous development line accumulated hundreds of stacked draft PRs.
A source snapshot under one branch enables coherent CI and a single
staging review while old PRs remain historical evidence. It does NOT
retroactively merge the old PRs or provide kernel/runtime acceptance
for the physical host. The two main-only docs are restored by their
original Git blob SHA, avoiding silent loss.

The consolidated CI contract refuses regressions of five exact main blob
identities; verifies 15 original first-party Core/Runner/install/outbox
source landmarks; requires the v9 feed to remain major-9-only, and
rejects a provider-specific WhatsApp module in Core. A new job performs
full source Python syntax compilation plus 16 synthetic adversarial
release-boundary tests and 52 actual Linux source/inotify tests.
All tests remain on GitHub Actions' disposable environment with
no credentials, SMTP/IMAP/network provider access or real DATA/CODE.

## Still blocked for release

#130 full operator-owned host shutdown and reliable fresh/upgrade/rollback
cutover; #133 new independent v10 feed acceptance; #136 runtime sandbox
isolation acceptance; #381 no-replay SMTP crash reconciliation;
#394 generic source→WIT event delivery and recovery; #405 source physical
immutability / no external writers. Do not mark any of these resolved from
a static CI audit. The original signed nine-service cross-OCI migration
workflow and signed Core/Wasmtime test runs on draft PR #432 are separate,
fully green source evidence, not release authority.

No release/tag/Portainer/main change is made by this branch.

## Focused integration execution on every candidate update

The consolidated branch runs exactly four independent existing real-source
workflows on push (plus its new fast contract CI), without opening a draft
PR to `main` that would trigger ~95 unrelated path-filtered suites:

- Source physical safety: original nine-service/eight-original-SQLite-store
  DATA+CODE on independent RO OCI containers with Docker/native writers,
  inotify, byte/inode witnesses, and rollback.
- Original signed SMTP: owner review and recovery under Linux OS lease,
  including no-automatic-retry after crash.
- Rust Wasmtime: five signed owner browser consents, isolated Runner and
  scoped revoke through a real guest.
- Generic Core events: original WAL commit → durable one-use handoff →
  real Rust WIT and explicit acknowledgement with no automatic replay.

These are **mandatory development CI** on the exact consolidated Git commit.
Their completion must be reported individually; a green fast static audit
is not equivalent to four independent green integrated workflows. The
full Core/Runner OCI supply-chain build remains independently tracked and
is not declared green by this source-only gate.

## Original offline Compose and native OCI acceptance on same Git SHA

Next consolidated acceptance extends the five existing green source/migration,
Core-WIT, SMTP review, owner-permission and signed-feed results with four
additional real source-backed CI workflows on the exact candidate commit:

1. Actual normalized Docker Compose denial gate: malformed service, volume,
   network, mount and environment attempts must fail before any container.
2. Full candidate Python 3.12.16 and signed Rust/Wasmtime OCI offline
   lifecycle, including the five declarative stateful Compose phases
   `v9-seed`, `v10-stage`, `v9-reopen`, `stage-tamper`, `fresh`,
   with synthetic rollback/SMTP no-send guarantees.
3. Original native C/ELF/glibc and Python wheel dependency closure; build
   the signed exact-source OCI Core and separate Rust Runner artifacts twice.
4. Independent Ed25519 v10 offline release candidate that cannot land
   in the legacy GitHub v9 `latest`/`beta` feed.

Each workflow checks the same immutable integrated source SHA. Existing OCI
and Compose checks are still **CI-disposable only**: no real operator v9
mounts, production secrets, network mail transport, Portainer deployment
or authorization of a live cutover. Green tests distinguish this integrated
candidate from the still-unimplemented operator-owned final activation.

## Explicit root Compose transition — source files now tracked

The integrated candidate now includes an exact v9 bootstrap source copy
(`postmaster-mcp-v9-legacy.yml`, with DEPRECATED banner) and a deliberately
inert single-file schema-2 architecture candidate
(`postmaster-mcp-v10.candidate.yml`). The original `postmaster-mcp.yml`
remains untouched. The transition test that previously referenced missing
files now executes in CI with real Docker Compose normalized config and
up-to-date v9 release feed major-9 guards. See
`docs/v10-compose-transition-preproduction-contract.md`. This is not a
production installer or operator migration cutover.

## Corrected one-YAML fresh/upgrade source isolation

A new install never needs v9 volumes in its Core mount namespace. The
separate disabled `offline-migration` profile alone may see legacy DATA+CODE
RO during a separately authorized upgrade; both ordinary Core and Runner
have no direct legacy mount. CI checks the actual normalized two-service Core-parent
Compose rather than relying only on YAML text.

## Signed OCI archive and original complete-install readback (2026-12-12)

The candidate now has an explicit first-party release-to-install readback:
`scripts/v10_operator_signed_staging_preview.py` combines the real
independently signed manifest, the original private OCI archive bytes,
the immutable Git commit, the actual two-service Core-parent Compose normalization
and exact Docker volume metadata. Its follow-up
`verify_original_v10_complete_install_bound_to_signed_preview`
**re-runs** the existing complete original offline installation verifier:
fresh installs cannot inherit v9 files or SMTP claims; upgrades require
the already-tested complete original DATA+CODE rollback, nine-service
secret inventory and Core WAL held-mail reconciliation. The output is
an ephemeral HMAC-bound **preproduction observation**, never an upgrade
token or provider send authority.

Mandatory fast CI now covers **34 cases** plus actual Docker Compose
normalization. In the actual reviewed nonroot/networkless v10 OCI build,
**two additional end-to-end cases** replay the real original nine-service
fixture through independent signed-staging verification after the 15
unchanged original complete-install cases. The upgrade case deliberately
mutates the test archive and refuses re-admission; the fresh case
requires zero phantom old mail or old-volume state. The original signed
image and source trust anchor are synthetic/ephemeral in CI; an official
v10 publisher, persistent hostwide source/restart fence, owner-approved
Portainer controller and production mail/network authorities are not
implemented by this verification layer. Refer to
`docs/v10-operator-signed-oci-volume-compose-preview.md`.

## Resolved incompatible Core/Runner container PID model

The preproduction YAML previously contained a standalone
`plugin-runner` container while the ORIGINAL Rust Runner authenticated
an exact Core-parent Linux PID. That independent Compose service could
never satisfy the actual trusted Core parent PID (UID-only authorization
would be a security downgrade). The updated `postmaster-mcp-v10.candidate.yml`
now models the already-real tested architecture: **one Core container
launches the signed Rust Runner as an independently sandboxed OS child**;
**one separately profiled offline migration container** alone may mount
original v9 DATA+CODE read-only. Core owns only distinct *new* v10 DATA
and plugin-private package storage. Final Linux/WASI plugin filesystem
isolation, all plugin activation and real production startup remain gated
by #136/#130. The signed OCI/Compose preview and Docker normalization
refuse adding an independent Runner service. This corrected a deployment
architecture incompatibility; it did NOT activate user v9 or turn the
preproduction candidate into a production image.

## Signed DATA+CODE stage watched during one real Core+Runner lifetime

On 2026-12-12, `scripts/v10_original_signed_stage_runtime_guard.py`
introduced a runtime-stage coupling rather than another isolated
`verified=true` receipt. First-party `verify_original_v10_complete_install_bound_to_signed_preview`
runs on actual original nine-service/eight-SQLite DATA+CODE
upgrade/rollback (or fresh no-legacy stage), an independently pinned
Ed25519 release signature, real physical OCI archive bytes, exact
disabled two-service Compose topology, original v9 Docker-volume
identity metadata, original encrypted config/key inventory and
original Core FULL-WAL all-held/no-replay evidence.

The signed stage must be valid **before** the existing sustained Core
HTTPS/MCP and kernel-child Rust/Wasmtime supervisor can open a socket.
During service operation the original complete first-party staged
install, backup, signed archive and SMTP-held WAL are fully reopened
and checked periodically. Any denied source verification, signature
drift, original staged scheduler mutation or unexpected watchdog
failure revokes request admission and reaps Rust, instead of permitting
restart or SMTP mail replay. An unchanged stage is reverified after
graceful exit. The disposable original OCI tests exercise real live
HTTPS/MCP while upgrading, fresh-installing and tampering with the
source; the additional watchdog-death case ensures the verifier
itself cannot fail silently.

**Explicit remaining gate:** The continuously running original Core
is still constructed from separate disposable read-only stores, not
yet from the v10 staged DATAs mounted as an actual production volume.
This *preproduction stage-to-lifetime trust guard* does not mean a
complete v10 daemon, a signed production OCI registry release,
operational plugin WASI filesystem sandbox, hostwide v9 writer/restart
fence or authorized Portainer cutover. The original v9 and main
are unmodified.

## Real staged eight-database SQLite handles inside the Core process

The prior bridge rechecked a genuine complete original staged installation
while the Core's actual HTTPS app used separate disposable stores. The new
`scripts/v10_original_stage_sqlite_core_mount.py` opens **the eight
original migrated SQLite databases** in the same Linux Core process
that owns the supervised Rust Wasmtime child. It independently re-runs
the complete first-party offline install verifier before opening any FD.
It resolves six original configured paths from the source V3 backup and
private original/candidate configuration, plus the two fixed historical
contact and tracking-approval databases, never from MCP/browser/guest
inputs. It checks every inode, owner-only mode, one-link identity, the
independently pinned original manifest SHA256 of each actual database,
refuses live WAL/SHM/journal sidecars, and starts an immutable/query-only
SQLite transaction on every real staged file.

The existing signed-stage guard opens these real DB handles **before**
it permits the first-party HTTPS/MCP/Rust startup and rechecks them
during every stage-integrity poll. Any switched source inode, altered
scheduler, unexpected WAL, missing table or unsigned changed file
causes the original 503 Core fence and Rust child reaping. All SQLite
handles are closed on success or failure. Truly fresh installs do not
invent old v9 database handles. Additional real nonroot OCI cases
verify all eight actual source handles and their schemas during signed
HTTPS/MCP calls, independent fresh no-v9 boot, forbidden hardlinks and
WAL, missing explicit opt-in and inode swapping while running.

**Not yet complete**: the existing 8-service application's *own*
FileStore/Mail/Scheduler/Tracking/Knowledge objects still point to
separate test sources. Opening these physical migrated handles makes
the staged data real and accessible to the trusted Core host, but does
NOT yet wire all eight services to these new handles or produce a
full deployable Postmaster daemon. No v9 volumes, Portainer, SMTP,
public ingress, plugin install or official OCI publication is changed.

**Physical legacy file mode compatibility:** original v9 SQLite snapshots
preserve each source file's POSIX mode exactly. The trusted read-only
bootstrap therefore accepts historical owner-private or world-readable
`0644` SQLite *file* modes only under the verified owner-only `0700`
v10 stage root; it still rejects any group/other **WRITE** bits, symlinks,
hardlinks, stale journal sidecars and inode drift. It never silently
changes modes of original files or rewrites SQLite data. Two additional
tests cover a genuine copied legacy `0644` mode and refusal of `0666`.

## Cross-process original SMTP adopted WAL exact one-winner kernel stage lock

An existing original full OCI SMTP WAL adoption test encountered a
rare **zero-winner** race when both original independent processes
performed concurrent SQLite-intensive *preclaim* source verification.
The original one-use O_EXCL stage directory correctly denied unsafe
adoption, but it did not ensure progress under safe concurrent readers.
The first-party original
`scripts/v10_original_scheduled_mail_core_wal_adoption.py` now holds a
**Linux fcntl.flock(LOCK_EX)** on the already-existing owner-private
0700 stage DIRECTORY inode for the entire source/held-WAL readback,
original Core WAL prepare, HMAC fsync commit and final source
verification. It requires a real owner-private inode under O_NOFOLLOW,
pins the kernel inode before/after acquiring the lock, and creates
**no new lock file** in staged user data. The old one-winner and
SIGKILL/quarantine assertions remain unchanged: one successful
adoption wins, the other refuses, a failed/crashed winner cannot be
silently resumed, and no mail is ever sent. The lock does not
quiesce any running operator v9 writer or authorize production cutover.

## Original migrated FileStore served through first-party signed Core MCP

The new host-only scripts/v10_original_migrated_file_store_core_binding.py
defines OriginalV10MigratedCoreReadOnlyFileStore, a REAL first-party
FileStore subclass bound to the previously verified original V3 DATA+CODE
stage file SQLite and its original content-addressed blobs. No FileStore
constructor touches the stage: its normal initialization mutates files,
directories and GC. Original SQLite is read immutable/query_only with
per-handle inode/owner and WAL refusal, all original blob SHA256 and
metadata rows are validated; save/import/edit/delete/GC and writable
database connections are denied before any side effect. Browser status
redacts private source/backup filesystem paths.

The source-backed OriginalV10MigratedCoreFileReadiness extends the
genuine CoreV10LiveFileMcpReadiness and rereads actual source state
before every authenticated Core JWT/SDK MCP call or browser request,
rejecting any modified source identity. The paired real Starlette
application is assembled using the existing create_v10_core_files_app.
With the other original preproduction seven service fixtures the
running Core still has eight source-backed services and one kernel-child
Rust Runner, while ONLY its original FileStore is wired to the migrated
SQLite and blobs. No stage-to-principal implicit owner remapping.

Seven further real original offline OCI cases cover original source
read/list/bytes/Base64, no mutating methods, owner-private bounds,
live stage blob mutation, real signed HTTPS/MCP/Wasmtime with the actual
migrated FileStore gateway, and refused mismatched source/gateway.
All original v9 DATA+CODE, rollback, secrets and SMTP held WAL stay
unchanged; no production-ready claim, Portainer, external ingress,
SMTP provider or third-party plugin execution is introduced.

Remaining: the other seven application service objects still rely on
disposable test sources; owner identity migration and complete first-
party operational bootstrap on actual v10 volumes are pending.

## Original staged KnowledgeStore + scope service bound into the same Core

The new host-only scripts/v10_original_migrated_knowledge_core_binding.py
opens the previously V3 source-pinned actual migrated Knowledge/Context
SQLite file as a first-party KnowledgeStore AND KnowledgeScopeStore.
Neither original constructor is called because both can create schema,
scope index tables and FTS. Their real first-party get_item, list_items,
lexical_search, embedding and scope lookup methods now read using
immutable/query_only SQLite; CREATE, update, embedding writes, delete,
scope synchronization and writer connections are denied. Exact source
inode and physically pinned V3 SHA256 are verified on each use.

OriginalV10MigratedKnowledgeReadiness subclasses the existing first-
party live Core knowledge source policy, pins original history,
revisions, multi-project scopes, FTS5 and embedding bytes from the
genuine staged snapshot, and invokes the source inode check on every
browser/MCP readiness verification. The existing original Core HTTPS
and MCP application may now combine BOTH migrated FileStore and
migrated Knowledge/Scope actual service objects alongside six other
separately sourced preproduction service fixtures. The real Rust
Wasmtime child still has no direct access to either staged service.

Six new real isolated OCI cases verify genuine historic memory/skills
and scope reads, disabled mutators/no rewritten SQLite, opt-in,
knowledge inode replacement denial, signed live eight-service JWT/MCP
TLS with *both* migrated services and fail-503/reap on source mutation.
Original owner identity remapping and production plugin execution
remain blocked, as do the other six application service mount gaps.
