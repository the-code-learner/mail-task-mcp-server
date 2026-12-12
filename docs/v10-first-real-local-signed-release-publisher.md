# Independent v10 local Ed25519 release publishing (real filesystem output)

**Preproduction; never a production release, registry upload, GitHub Release
publication, Portainer operation, container deploy, provider call or cutover.**

`scripts/v10_local_signed_release_publisher.py` now writes **actual**
canonical v10 version/channel metadata and detached 64-byte Ed25519
signatures into an operator-owned **mode 0700 local release directory**.
This is no longer an in-memory synthetic signer-only receipt. It is
operator-invoked offline code with an explicit one-use signing opt-in;
the caller retains exclusive control of the private signing object,
and supplies a separately pinned public Ed25519 trust anchor,
immutable source commit, registry OCI manifest SHA and independent
on-disk OCI archive SHA. The private key is never loaded from Git,
a plugin, Core, Runner, HTTP/MCP, environment variables or a file by
the publisher.

A real local publishing attempt:
1. Requires an absolute canonical owner-owned, 0700 release root and
   separately private, one-link archive file (no symlink, hardlink,
   group/other read or inode drift).
2. Takes an exclusive Linux `flock` on an owner-only 0600 lock file.
   Re-reads the currently published signed manifest/signature and
   independently checks its Ed25519 signature, prior monotonic
   sequence and original source version. Invalid or interrupted
   prior transactions block a new publication; automatic resume
   and race-based overwrite are prohibited.
3. Reads and SHA256-checks **every original OCI archive byte**
   through an O_NOFOLLOW file descriptor with post-read inode
   identity/ownership/ctime/mtime verification.
4. Creates a canonical, digest-addressed manifest for a version in
   `v10.x.y` or `v10.x.y-beta.n`; signs using a separate in-memory
   Ed25519 key. Re-verifies via the existing first-party independent
   release verifier, which requires an operator-provided host policy
   and **strictly refuses** `production_ready=true` or
   `live_cutover_authorized=true`.
5. Writes `release-<sequence>-<version>/manifest.json` and
   `manifest.ed25519`, each mode 0600, `fsync`s files/dir, commits
   the immutable release directory through same-filesystem rename,
   and atomically replaces `current.json` with an O_EXCL temporary
   pointer after another full signed readback. A crash between
   immutable release rename and pointer commit leaves an orphan:
   the next invocation **refuses**, requiring human review.
6. Returns a redacted local receipt without any signing secret,
   operator filename, original emails or login tokens.

Stable and beta have **distinct subdirectories and monotonically
independent sequence floors** under this local offline destination.
The code never uses or writes GitHub Releases. It also never moves
an OCI image to a registry, attests official compiler provenance,
enables a Core/Runner entrypoint, or authorizes a live migration.

**26 real Linux/cryptography test cases** exercise the signed on-disk
manifest and readback, multi-version publishing, beta/stable separation,
actual archive mutation, forbidden symlinks/hardlinks, wrong signer,
wrong major version, replay/downgrade, signed-metadata corruption,
orphan interrupted transaction, and simultaneous publishers with
one winner. The GitHub CI runs these tests without access to operator
signing keys, v9 data, network mail or Portainer.

**Remaining release gate #133:** use a separately provisioned real
publisher key/HSM, independently attested real Core+Runner OCI builds,
an operator-approved independent v10 remote feed/registry publisher
and controlled image rollouts. This stage deliberately does not
publish to the v9 GitHub feed.

## Independent installer-side reader: no signer, no promotion

`verify_v10_local_signed_feed_for_staging` is the complementary
read-only consumer for the output directory. Its input is the operator's
independently preinstalled Ed25519 **public** key, chosen stable/beta
channel, source commit, real archive location and external SHA256; the
publisher's signing private key is deliberately neither needed nor
accepted. The reader audits the durable signed current pointer and
the actual original on-disk signature and manifest, enforces the
consumer's **own** rollback sequence and prior version floor, and
re-hashes the full local archive after publication. A stale signer,
modified release pointer, substituted archive or forged source commit
is refused before any installer receives a validated digest.

Its result identifies the exact current immutable OCI image, source
commit and sequence, but explicitly denies any claim about OCI
registry/publisher provenance, host migration, live v9 writers,
production readiness or Portainer cutover. The publisher+reader
together are a **locally functional v10 signed metadata feed**:
neither component fetches an image nor alters the v9 GitHub feed.
Seven additional on-disk consumer tests exercise the success path and
public-key, source, archive, rollback and pointer refusal cases.

## Human-operated offline CLI (signing key never enters Core or Runner)

The independent offline command `scripts/v10_local_release_cli.py`
supports two strict actions:

- `--action publish` requires `--explicit-offline-sign`, an
  operator-owned 0600 Ed25519 **private PKCS8 PEM** in a private 0700
  directory outside the release root, and a **separately preprovisioned**
  owner-private 0600 raw 32-byte Ed25519 **public trust anchor**.
  The signer file is read through `O_NOFOLLOW` with inode, permission,
  ownership and hardlink checks and is never echoed, copied into the
  release directory, put in the image, obtained from a network provider,
  or passed through command-line secret bytes.
- `--action verify` explicitly rejects **any** private signing key,
  publication opt-in, or caller-selected signed release version/digest;
  it re-verifies the durable local signed feed and original archive
  against the operator's independent public key and source/rollback
  policy. It cannot authorize Docker, Portainer or live cutover.

Both actions print only the redacted safe receipt or a fixed redacted
error. An offline nonroot host must supply all exact paths and pinned
source/image values; no self-generated trust anchor or key recovery
is offered. This still does not publish to any remote registry or
supersede the official external signer/HSM and provenance requirements.

**Eleven further real Linux/cryptography tests**, including an actual
separate Python subprocess CLI invocation, test key mismatch, public
anchor mismatch, owner-private modes, hardlink/symlink, signer kept outside
release root, invalid PEM, required manual opt-in, and read-only
verification that refuses even an accidental private-key argument.
