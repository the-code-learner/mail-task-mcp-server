# v10 original encrypted MailAccountStore: staged metadata only

This candidate deliberately runs only in isolated CI/nonroot preproduction.
It does not operate on a real v9 installation, update a Portainer stack,
change main, access real provider mail or authorize a production release.

The OriginalV10MigratedReadOnlyMailAccountStore subclass uses the real
first-party MailAccountStore metadata-only list_accounts, resolve_id and
get_account(include_secrets=False) methods on the physically pinned
original V3 DATA+CODE mail_accounts SQLite source. It never calls the
existing mutating constructor, schema migration or v7 legacy-env import,
and never creates, reads or decrypts a Fernet key. Every SQLite connection
is owned by the current worker thread, uses mode=ro&immutable=1,
PRAGMA query_only=ON, is closed deterministically and is guarded by signed-
stage inode, symlink, sidecar, UID, HMAC/physical SHA-256 and same-PID assertions.
The independent signed installer continues to validate the old and new
key/configuration separately; this binding does not replace secret migration.

The subclass denies all old account mutations, encrypted getter invocation,
password encryption/decryption, full Settings construction or provider setup.
This service is NOT exposed to HTTP/MCP clients. Its host-only readiness is
checked against the same eight-database stage before starting authentic
Core HTTPS/Rust and on each authenticated ingress, and test tampering revokes
ingress/reaps Rust. Only aggregate account counts may appear in readiness
receipts; no addresses, secrets, encrypted blobs, host paths or IDs returned.

Five new full offline OCI test cases raise the signed original
stage/Core/Runner suite from 40 to 45. Success is NOT release
authorization: original account ownership/project permission mapping,
credential material transfer and real SMTP/IMAP/network sandboxing remain
separate release blockers. All mail sending, replay, worker execution and
production readiness remain disabled.
