# v9 legacy and v10 single-file Compose transition contract (preproduction)

**NOT DEPLOYABLE. Do not copy the candidate YAML into Portainer.**

The primary root `postmaster-mcp.yml` is the EXISTING v9 operational
bootstrap and remains byte-for-byte unchanged. No source release, test,
or CI step here restarts, edits, renames or deletes an installed v9 stack.

The added `postmaster-mcp-v9-legacy.yml` is an immutable **source-level
copy** of the existing v9 bootstrap, with a single deprecation comment.
In current major-9 development the legacy content must equal the
current primary YAML byte-for-byte, after stripping that comment.

The added `postmaster-mcp-v10.candidate.yml` is the first **declarative
schema-2 single-YAML architectural placeholder**, NOT the production
installer. It illustrates TWO independently scoped Docker services: the ordinary
Core process that launches the signed Rust Runner **as its exact kernel
child** and mounts distinct new v10 DATA plus private plugin package
storage, and the separately profiled one-shot migration process that
alone sees original v9 DATA+CODE mounted **read-only**. The Runner is
a real separately supervised/sandboxed OS process, **not an independent
Docker container**; the Linux SO_PEERCRED and PPid protocol requires
the trusted Core to be its exact parent.
A true fresh install never requires an original v9 volume at runtime. The original source physical
volume names must be independently inspected and supplied — **Compose
volume prefixes vary across Portainer projects**, and using a fresh
empty replacement is prohibited. All four volumes are external, so the
candidate cannot silently create an empty data volume.

The file intentionally refuses real deployment in several independent
ways: both service profiles are disabled by default; each image reference
contains a required, non-hex `REPLACE_WITH_VERIFIED_*_IMAGE_DIGEST`; each
entrypoint names an intentionally nonexistent executable; no published
ports, external networking, providers, SMTP/IMAP, privileged Docker socket
or Portainer credentials exist; policies require no restarts and no
production approval. The distinct v10 and plugin volumes are also
unresolved external placeholders. None of these placeholders should be
removed until actual independently signed immutable Core/Runner images
and a reviewed operator deployment controller exist.

The Linux CI now runs the existing v10 transition contract and additional
negative assertions, then asks **real Docker Compose** to normalize the
candidate into JSON and checks root volume segregation, image placeholders,
disabled profiles, read-only source mounts and missing executable
entrypoints. It does NOT run `compose up`, pull an image, create a volume,
open sockets, inspect real v9 data, send mail or authorize cutover.

This closes a source-tree integrity gap: tests for the v9/v10 YAML contract
previously referred to two nonexistent root files and obsolete text
patterns for the separate v9 stable/beta feed, so they provided no real
assurance. This implementation supplies both files and updates assertions
to the actual v9-major-only publisher guards. It is an intermediate
release-readiness prerequisite under #130/#133, not their closure.

## Explicit original v9 Compose volume identity preview

`scripts/v10_operator_volume_map_preview.py` is a no-Docker, read-only
review of **already inspected** Docker-volume metadata, with three mandatory
exact physical legacy names (`mcp_data`, `mcp_code`, `mcp_venv`) under
one operator-specified Compose project and two **disjoint, explicit** planned
v10/Runner volume names. It validates Docker local driver/scope, project and
Compose volume labels, canonical physical `<volume>/_data` directory identity,
no bind-driver options, no symlinks, no reused inode and no source/target
collision. A missing, unlabeled, reused or project-mismatched volume
refuses rather than guessing an empty path. It reads no SQLite contents,
secrets, original email state or mounted file bytes, and never invokes
`docker create`, `docker compose` or `docker volume` itself. Its
redacted receipt **does not claim source quiescence, nonexistence of new
volumes, host restart prevention or any production/cutover authority**.
Seventeen synthetic real-Linux metadata/alias/label/collision cases run
in the existing Compose CI; actual operator host collection and approval
are not activated.

## Fresh install and legacy upgrade are now distinct process permissions

The first candidate placed read-only legacy volumes in the ordinary Core,
which would give even a fresh v10 Core unnecessary access to previous mail
accounts and secrets. The corrected schema-2 draft eliminates access to original v9
volumes from the ordinary Core. The trusted `core` mounts
`new-v10-data` and `plugin-private` but **never original v9 DATA/CODE**.
Only the explicitly disabled `offline-migration` profile sees legacy
DATA/CODE as immutable read-only volumes. The signed Rust Runner is an
independent child OS process supervised from inside Core, not a second
Docker service. The guest code must still be denied access to Core data
by the actual Rust Wasmtime/WASI, seccomp and Landlock sandbox; this
production filesystem-isolation acceptance remains OPEN under #136. This offline job also mounts a distinct writable v10
target for staged migration and is never part of the ordinary Core/Runner
boot profile. The missing verified production entrypoint, signed OCI image
and owner-authored migration controller continue to deny all deployment.
The real Docker Compose normalized CI now enforces both Docker service
mount boundaries, including a first-install Core without legacy mounts.

## Corrected parent-PID protocol topology

The original kernel-authenticated Rust Runner's UDS checks SO_PEERCRED,
UID and the **exact PID of its Core parent process**. A sidecar Runner
Docker service started by Compose does not have the Core as its real
Linux parent; retaining it would make that architecture either unusable
or tempt a dangerous UID-only authentication downgrade. The new
schema-2 candidate therefore declares one Core-owned Rust OS child
and one separate offline migration *service*. The trusted Core owns
plugin package storage and v10 DATA, but untrusted guest code must
still prove it cannot access Core DBs through its Wasmtime/OS sandbox.
The parent-child topology is real in the existing
`OriginalV10CoreRunnerSupervisor` integration tests. This YAML is
**not a runtime launch**: the verified production Core startup
factory, release publisher and controlled operator deployment remain
blocked. No deployment, v9 volume or v9 transport change occurs.
