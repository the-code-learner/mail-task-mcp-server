# Postmaster OSS v10 native Core OCI — real fresh + old v9 upgrade tests

**Development only.** This image deliberately is NOT the old `v10`
prototype from #134, which still packaged the v9 mail server. The
`docker/Dockerfile.v10.native.dev` image contains ONLY the new
v10 Core broker/authority/scoped-grants/progressive tools, its exact
first-install/upgrade admission gate and migration audit scripts.
No legacy server, old mail client, old automatic updater or WebGUI is
copied into this separate image. It uses the official MCP SDK v2.

An entirely separate non-published GitHub Actions workflow builds
ONE Docker image and exercises two real startup origins, both through
the actual MCP stdio protocol inside **cap-drop=ALL, no-new-privileges,
network=none, read-only-root** Docker containers. The host test prepares
original v9 MailAccountStore/FileStore/analytics/scheduler fixtures,
including Fernet passwords, tracking, a queued outgoing message and
binary Stored File. For upgrade it mounts the pinned original backup,
fully staged new v10 data and independently recreated v9 rollback
ALL READ-ONLY, plus original/candidate private example .env files.

The Core security SQLite lives in a DISTINCT mount (created only after
all preflights pass). Nonroot OCI UID must match the test's owned
candidate data: CI runs containers under the CI nonroot UID so there
is no silent `chown` or privilege escalation of the old source. The
image default UID 10001 is independently asserted. Production
migration must later implement a verified *copied data only*
UID/ACL converter as part of the Portainer/controller cutover.

The real MCP SDK verifies initialize, tools/list, host Core status,
empty progressive discovery and rejection of an unapproved plugin
invoke for BOTH origins. After container exit, original v9 backups
and all original user data are verified untouched. No SMTP, network,
Docker/Portainer API, external plugin or live users are contacted.

**Not a release:** dependencies/image base are not immutable digest
pinned, no remote access/JWT authentication or HTTP listener exists,
no complete mail/Files scheduler service is exposed from this
development Core, no true kernel-enforced plugin isolation under
Portainer was demonstrated (#136), no live upgrade/rollback is run.
Existing v9 YAML, updater and production persistent volumes stay
unchanged. This is a real native Core container first-boot proof only.

## Real Docker test of copy-only target UID 10001

The same no-publish CI now starts a separate one-shot root process
with all original inputs mounted read-only and ONLY a new empty
destination writable. Capabilities are limited to CHOWN, FOWNER
and DAC_OVERRIDE, with no network or Docker socket and
no-new-privileges. It verifies every migrated byte, mode, xattr,
SQLite row and symlink before/after reowning the NEW copy.

A second, unprivileged container runs at the image default UID 10001
and proves that the new dataset has matching ownership and readable
directories, files, keys and databases. Reusing the existing target
is refused. The original v9 backup is re-verified untouched.

CI restores ownership ONLY on its ephemeral test output for cleanup;
no production volume or original staging file is chowned.
