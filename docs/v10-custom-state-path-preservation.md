# v10 OSS — configured state paths must survive the transition

The v9 Portainer stack can redirect account keys, SQLite databases, files,
knowledge/memory, scheduler and plugin resources to custom absolute paths.
An otherwise complete default `/data` backup may miss those paths.

The new `v10_state_path_audit.py` uses operator-private old/new environment
settings from the v10 external-config gate to resolve configured state
locations. Only original `/data` or `/opt/postmaster` code-volume contents
are currently accounted for by the verified two-volume snapshot.
Custom locations outside these roots are **blocked, not dropped**, until
an additional operator-approved migration adapter inventories them.

The legacy `/opt/postmaster/...` path is not writable in a new immutable
v10 OCI image. If used as a configured application state location, the
candidate env MUST point to the exact preserved archive path:

`/data/.postmaster-v10-migration/legacy-code/...`

and the old and new copies must still agree. This narrow deterministic
mapping is the only permitted old/new configuration difference besides
the already excluded v9 source-updater controls. It does NOT mean the
v10 application is ready to consume these custom paths automatically.

For a fresh install, persistent state settings must already reside under
the new independent v10 `/data` mount. Both fresh and upgrade variants are
now included in `v10_install_preflight.py` and its negative tests.

The check covers known Postmaster state naming conventions such as
`*_DB_PATH`, `*_KEY_PATH`, `*_ROOT`, `*_MODEL_PATH`, and GeoIP databases.
Unknown vendor-specific keys may require further bespoke review.
Actual service-level restore and complete Portainer acceptance remain
blocked; this is only an offline dry-run proof. No v9 mutation.