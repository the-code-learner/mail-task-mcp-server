# v10 clean first installation — independent nonroot networkless OCI fresh-state staging gate

**Development / preproduction only.** This is a separate, *actual fresh-install staging path*, not a v9→v10 upgrade disguised as a fresh installation. It never writes to the original installed v9 DATA/CODE, touches Portainer, starts SMTP/IMAP, retrieves mail, connects to a provider, generates release credentials, deploys or authorizes production.

## Why this path needs a separate proof

The v10 design must serve two populations: an operator installing Postmaster MCP for the first time, and an operator upgrading an existing version with a lossless DATA+CODE+secrets migration and rollback. Treating an empty or corrupted v9 backup as a successful upgrade could silently lose original messages, files, signed permissions, approvals, schedules or tracking; treating an upgrade containing old credentials as a first install could erase historical state. **Fresh and upgrade have distinct, mutually exclusive state intentions.**

The real existing `scripts/v10_state_transition.py` already exposes `prepare_fresh` / `verify_fresh` and `stage_verified_upgrade` / `verify_upgrade_stage`. This branch hardens the shared private stage marker and fresh verifier, and makes them pass side-by-side in a separate nonroot networkless OCI, *before* all the original eight-DB/nine-service physical source migration gates.

## Security changes

- Shared fresh **and upgrade** stage state marker is read once through a true Linux `O_NOFOLLOW|O_CLOEXEC|O_RDONLY` file descriptor. Before accepting JSON, the validator compares `lstat` and `fstat` device/inode/UID/GID/mode/size/mtime/ctime/link count before reading and after reading, caps reads at 8193 bytes, requires **exactly 0600**, and rejects hardlinks, truncation, symlink swaps, stale or concurrent inode replacements and extra fields. Deterministic Linux tests inject both a link swap between `lstat` and `os.open`, and an identical-content inode replacement immediately after FD open; both must fail. A FIFO marker is refused before any blocking read. No special-case bypass for existing backups.
- Fresh root is an **absolute** path with no symlink in any ancestor. Both `stage/` and `stage/data/` must be exactly mode **0700**, have the same owner, and belong to the invoking staging process. The marker must have the same owner and an exact fresh/unactivated object.
- The fresh stage must contain exactly one child directory `data` and exactly one file `data/.postmaster-v10-state.json`. Any legacy code archive, encryption key, scheduler DB, WAL sidecar, user mail account database, foreign file or directory fails admission rather than being silently adopted.
- A fresh state marker always contains `install_mode=fresh`, null old manifest, `origin_complete_v9_data_and_code_preserved=false`, `authorized_for_live_cutover=false`, `external_stack_secrets_reconciled=false`, `application_restore_test_passed=false`, and `legacy_release_pin_reused=false`. A forged "upgrade", external backup SHA, additional fields, altered state or unauthorized cutover flag denies.
- Atomic final `mkdir` is the only stage claim; two simultaneous fresh staging attempts must produce precisely one success and one deterministic denial. Rechecking state does not write or alter marker bytes/inode. A second totally separate fresh stage is independent.
- Original v9 DATA/CODE are **synthetic** fixtures whose entire file byte hashes, inode, modes and nanosecond metadata are attested to remain unchanged, including failed hostile attempts. The test never mounts live /data and receives no credentials.

## Mandatory true OCI test

The existing temporary image `ci/v10_original_mail_recovery_networkless.Dockerfile` runs the **actual script**, its CLI, 30 new Linux test cases and 10 original historical fresh/upgrade migration tests under UID/GID 65532, `--network=none --read-only --cap-drop=ALL --security-opt no-new-privileges`, bounded CPU/memory/PIDs, and a private writable `/tmp` tmpfs. The checkout is mounted read-only. **40 mandatory tests, zero skips or expected failures**; both runtime staging modes use only synthetic data. Original frozen V3 DATA+CODE upgrade in a second independent OCI, physical integrity checks and no-replay SMTP checks all remain mandatory. No true Core/Runner startup, integration into a production installer or user-machine migration is claimed.

## Still blocked for a deployable complete v10

A strictly isolated fresh stage is **not** a first-install activation. The actual signed Core/Runner OCI boot, initial operator identity and key provisioning, initial plugin scopes, tenant→project grouping, permission grants, external service configuration, secrets and encrypted state lifecycle, health checks, plugin no-network default and recovery still require independent end-to-end proofs. An upgrade additionally needs a real host-global writer stop/no-restart fence (Docker/Portainer and any other supervisor), full DATA+CODE+secrets preservation and deterministic rollback, SMTP mail owner ambiguity review and operator approval. Preserve v9 operation and keep #130/#381/#405 open until these gates are met.
