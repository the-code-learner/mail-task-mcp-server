# v10 OSS — actual encrypted account and Stored File restore on custom paths

Previously the default-location preflight checked Fernet mail credentials
and Stored File blobs, but a Portainer environment may redirect any of
those stores to another subdirectory under persistent /data or the old
/opt/postmaster code volume.

`v10_configured_storage_audit.py` now resolves the *actual* configured
old/new accounts DB+key, tracked-link/email analytics DB+HMAC key, and
Stored File metadata DB+content-addressed blob root. It opens databases
strictly read-only, never creates a key or account, decrypts every original
IMAP+SMTP password token inside memory, verifies every referenced file
hash and length and validates the analytics HMAC key and DB integrity.

Any wrong key, missing blob, changed root or malformed database fails
closed. The tests use real generated Fernet ciphertext and real SQLite
rows, not placeholder secrets or fake hashes.

The check is always included in the unified prior-version upgrade
preflight. A brand new install has no historical accounts/files and
must pass the separate fresh-only origin and state-path gates.

Outstanding acceptance: actual v10 runtime service-level semantics,
Portainer secret mounts, hostname/TLS and scheduled mail deduplication.
Offline success always returns `live_cutover_authorized=false`.
No existing v9 data/YAML/container is modified.
**Empty legacy code volume edge case:** the version-2 offline backup
records source scope identity independently of file records. A real but
empty v9 code volume is preserved; a missing or unrecorded code volume
is rejected. The upgrade still refuses an empty data volume falsely
presented as an already used v9 instance.
