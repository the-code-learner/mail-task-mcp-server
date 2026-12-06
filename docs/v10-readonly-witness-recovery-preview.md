# v10 OSS — Host-only, read-only remote witness incident inspection

**Security response facility, not a recovery function or permission to activate production.** This draft is stacked on PR #207 and deliberately has no MCP tool, WIT import, browser route, install hook, privileged plugin call or scheduled task.

The original Core now has `CoreWitnessRecoveryPreview`, a diagnostic that accepts only an already constructed **original witnessed Permission Broker**. No user/guest-supplied URL, ledger ID, DB handle, witness client certificate or arbitrary permission request is accepted.

## Locked live-state inspection

`inspect_locked_broker_by_host()` obtains an original SQLite `BEGIN IMMEDIATE` broker write reservation before comparing the **entire actual logical database** and original local guard to the independently authenticated remote witness. This removes startup-style read/remote timeline races without modifying the database, granting anything or advancing CAS.

The diagnostic returns only a fixed status and local/remote monotonic sequence numbers, never contact data, raw URLs, JWTs, owner ACL contents, protected file bytes, provider credentials or remote TLS private keys. Statuses distinguish: consistent-at-inspection, invalid local guard, unavailable local DB, unavailable remote witness, remote ahead, remote behind and divergent digest at the same sequence.

A status of consistent-at-inspection means **only** that the two states agreed while the Core held the lock; it is NOT a durable authorization, a grant, permission for automatic startup or proof of independently rollback-proof remote storage.

## Offline candidate comparison, not restoration

`preview_offline_candidate_by_host(candidate_path=...)` accepts a host-provisioned Python Path to a separate, owner-only, offline **single-file SQLite candidate**. It refuses live broker inode/hardlinks, symlinks, world-readable files, WAL/journal sidecars, missing/oversized files and unparseable or changing snapshots. It opens the candidate read-only and immutable, recomputes the original **whole-state canonical digest**, and requires the candidate's exact original guard to match that digest.

The remote witness is read once before and once after candidate inspection. If its authenticated state changes during comparison, the preview is inconclusive; if it is unavailable, the candidate cannot be accepted. If a candidate is authentic but **older than a known revocation**, it is refused rather than silently restoring old permissions.

Even the strongest successful result is explicitly named candidate_matches_at_inspection: a **provisional operator diagnostic only**. Another Core can advance the remote witness immediately afterward. Neither method exposes COMMIT, remote CAS, a restore action, one-click reset, forced reconciliation or ledger decrement. A later safe recovery mechanism will need independently verified source snapshots, operator-controlled downtime, multiple independently authenticated approvals and full audit before altering any security state.

## Test-only acceptance

Dedicated Linux CI uses an actual TLS 1.3 mutual-cert reference witness, the original fully witnessed Core broker and real on-disk SQLite:

- matching locked broker and offline owner-only copy: no witness CAS and no grant mutations;
- remote-ahead after Core grant/revoke plus an otherwise authentic old broker copy: local and candidate rejected;
- direct SQLite schema tampering, unreachable remote, and same-sequence/different-digest diagnostics;
- symlink, hardlink/live inode, permissive modes, WAL sidecar, missing/oversized candidate rejection;
- remote witness state change between the two read-only candidate checks;
- exact prevention of production server/MCP/Portainer integration and unsafe reset methods.

This work addresses **visibility and safety during incident handling**; it does not solve the still-open production requirement to use an independently rollback-resistant remote HSM/consensus authority. No production deployment, mainline merge, v9 source or postmaster-mcp.yml modification is included.
