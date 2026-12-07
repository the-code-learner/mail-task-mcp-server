# Real original-v9 -> full staged-v10 preflight -> original-v9 rollback

This is a single **offline integration test** of the whole already-developed
v10 lossless installation/migration chain, not individual hand-authored
half-schema checks. It builds authentic v9 account/Files/tracking/scheduler
state with the original application APIs using only synthetic credentials,
future scheduled mail and fully disabled network access.

1. Freeze BOTH original v9 /data and /opt/postmaster with the version-3
   WAL-aware verified offline backup and independently pinned manifest SHA.
2. Stage into an entirely new v10 root, retaining both original volumes,
   original keys/IDs/job history, empty folders, user xattrs and permissions.
3. Rehearse a separate second clone of the original v9 data+code roots as
   rollback evidence, without writing or starting either original v9 service.
4. Create two owner-private 0600 copies of synthetic Portainer environment
   (before and candidate) with real original DB/key/Store paths. Keep v9
   source-version selector only in the OLD env.
5. Execute the exact unified v10 `preflight_upgrade`: logical SQLite parity,
   original Fernet decryption, tracked-link HMAC key, binary file ID and blob
   hash, configured paths, queued scheduled mail approval and idempotency,
   nonroot permissions, Portainer env parity, rollback filesystem verification.
6. Negative tests deliberately corrupt staged blob, old/new password
   equivalence, rollback archive, nonroot UID and repeated destination.
   Each MUST fail closed; no original data are deleted or replaced.
7. Separately exercise truly new v10 install staging and verify its empty
   marker; it must not magically contain a previous account or v9 code.

The only successful outcome is `candidate_test_only=true` and
`live_cutover_authorized=false`. No real send, Portainer, Docker, external
network, product version switch or live v9 storage. This test proves
the *offline* staging + preflight path with current v9 stores, not booting
the final plugin-enabled v10 Core or executing a production cutover.

Actual v10 image, plugin sandbox issue #136, network/secret reconciliation
and operator-approved stop/restore/rollback remain unreleased blockers.
## All-or-nothing acceptance now refuses unresolved prerequisites

A complete original backup alone cannot prove that a legacy scheduler
schema has a working v10 migration adapter, that a configured but missing
state path was intentionally empty, or that a past-due scheduled email
has never been accepted by SMTP. The unified `preflight_upgrade` now
**fails closed** if any of these conditions is present; it cannot return
a misleading green test-candidate result. The underlying read-only
component audits may still report counts/adapter-needed flags for
operator diagnostics. Tests inject these outstanding states into the
real full-pipeline integration fixture to verify no bypass.
