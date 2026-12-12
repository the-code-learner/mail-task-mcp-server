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
