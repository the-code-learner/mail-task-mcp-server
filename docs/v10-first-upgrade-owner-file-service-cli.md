# Original signed v9 upgrade: independent file-only Core service (CI only)

Companion to the fresh owner-file executable. Start only from the completed,
signed original offline nine-service installation and its one-use handoff.
Use `python -m v10_owner_file_upgrade_service_cli preview|serve` with the
same private intent, release root, operator key/pin, ledger and first-party
profile paths as fresh, plus `--upgrade-native-bootstrap-root` and
`--upgrade-native-ipc-root`. Serve requires the independent detached approval.

The private native root (0700) contains exact 0600 files `runner.sha256`
(64 lowercase ASCII characters), `tls.pem`, `tls.key`, five distinct
32-byte keys (`database-derivative.key`, `blob-derivative.key`,
`generation.key`, `host-head.key`, `outside-head.key`), and an empty
0700 `v10-outside-original-head-native` directory. IPC is a separate
private direct /tmp directory. Native root and IPC are disjoint from
workspace, original backup, environments, intent, profile and trust roots.
The exact signed claim includes file digests, directory identities,
canonical fixed private derivative layout and first-boot-only mode.

Preview constructs no native source mount or writable runtime database.
Serve checks that no private derivative or generation journal already
exists, consumes the signed activation before creating settings, opening
the existing original stage in read-only Core mode and deriving the private
eight SQLite copies and complete content-addressed blobs. It reuses the
original source-bound signed Core/Rust factory, not a second installer.
No owner adoption, mailbox provider, SMTP worker, arbitrary plugin or recovery.
A failed attempt leaves consumption and partial derivative evidence
in place. Do not retry or remove evidence automatically.

Mandatory real OCI cases: independent exec, authenticated TLS/MCP, clean
SIGTERM and outside HEAD plus untouched original v9 rollback; missing
approval, altered native key and existing derivative refusal before
consumption; real SIGKILL without clean receipt or restart. Existing
twelve fresh/upgrade activation tests remain mandatory. No production
authorization, remote monotonic trust, recovery, or deployment is implied.
