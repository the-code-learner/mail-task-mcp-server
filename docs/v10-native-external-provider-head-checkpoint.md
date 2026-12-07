# Native OSS v10 — independently pinned complete signed-provider head

**Non-deployable DRAFT. Host-only; no provider API, SMTP, IMAP,
remote listener, untrusted plugin or installed v9/Portainer changes.**

## Why the internal signature/HMAC chain is not sufficient

PR #273 authenticates each Ed25519 signed provider-adapter batch and
the encrypted recipient-deny proofs by the original Core actor, project,
provider/feed, cursor and independent local registry generation.
It detects an isolated deleted batch, stolen ciphertext, HMAC edits,
or altered local proof. But a valid **earlier full backup of BOTH the
signed batch ledger and its recipient proofs plus original Fernet key**
can still pass all internal HMAC and signature checks. A fully
rolled-back private Core simply has no evidence it was once newer.

This PR closes that **opt-in recovery and future feed-import gap** by
requiring an **independently retained SHA-256 pin of a complete,
HMAC-authenticated original provider-head checkpoint**. The checkpoint
must live outside the entire original v9 backup, rollback and stage,
and outside the new private Core snapshot. The hash returned to the
trusted original owner MUST be kept off the Core host or in separately
managed immutable storage. Never store both its pin and checkpoint
exclusively in the same backup whose rollback you want to detect.

This is *not* an independent realtime remote KMS/HSM/CAS witness, and
cannot defend against a malicious authorized host able to discard the
external pin, or a full rollback when the operator chooses not to
provide that external pin. It does NOT prove that external provider
events were complete or that the exporter was authenticated to the
actual SaaS provider. It does not activate any SMTP send path.

## Host owner export / verification

Call the existing independently pinned original v9→v10 Core with ALL
required arguments: \`--upgrade\`, exact original DATA+CODE backup SHA
and rollback rehearsal, staged copy, old and new private env, original
nonroot UID, actor/project and Core Broker. Add these host-only flags:

Export the complete HEAD into a new one-time owner-private path:

\`\`\`text
--operator-mail-metadata
--host-export-signed-provider-head
--operator-confirmed
--provider-head-checkpoint-file /separate/private/checkpoints/head-0001.json
\`\`\`

The destination directory must be original nonroot-owned 0700,
a regular file is created 0600 with O_EXCL|O_NOFOLLOW, never replacing
or overwriting an earlier checkpoint. The Core first fully validates
EVERY stored original encrypted signed source, ALL Ed25519 signatures,
all cursor/HMAC links and all associated recipient-deny proofs;
only then may the head be exported. A simultaneous source write must
be externally quiesced by the operator; a checkpoint may otherwise lag
a later valid append, but never silently report a newer one. No key,
event ID, recipient address, account ID, provider ID, feed name, cursor,
or recipient message is returned in stdout.

The result includes \`external_head_sha256\` and the number of
signed source heads. Record that SHA-256 separately and independently.

Verify an earlier retained checkpoint against the now-current Core:

\`\`\`text
--operator-mail-metadata
--host-verify-signed-provider-head
--provider-head-checkpoint-file /separate/private/checkpoints/head-0001.json
--pinned-provider-head-sha256 <64 LOWERCASE HEX DIGITS FROM INDEPENDENT STORE>
\`\`\`

Verification re-reads the exact single owner-private inode and refuses
symlink paths, world-readable files, overlong/invalid JSON, duplicate
JSON fields, in-flight inode edits, missing or different independent
SHA, mismatched Core scope/HMAC or a source HEAD below the externally
witnessed revision. Newer valid Core states are allowed for read-only
audit, reporting \`checkpoint_lags_current_head=true\`; a stale witness
may NEVER authorize a later source append.

## Cryptographic details

A checkpoint is bounded (at most 256 complete feeds, no truncation),
canonical UTF-8 JSON with no plaintext original recipient/account
details. It seals one original actor/project via a domain-separated
private Core review HMAC and contains one opaque actor/project/sender/
provider/feed scope HMAC, source sequence, source SHA and prior
independent signed receipt HMAC per feed, sorted and unique.
The complete document gets an additional domain-separated
\`seal_hmac\` under the exact original Core private key.
The entire checkpoint file is then SHA-256 pinned outside the Core.

The *entire* currently sealed native signed source table is audited;
the external checkpoint is invalid if any previously witnessed
source is missing, old source SHA has been replaced, older
receipt HMAC is different, or old signed source history was
truncated. Even when current is newer, the exact earlier signed
source row and receipt must survive — a sequence>= comparison alone
would incorrectly allow alternative forks.

After an initial signed batch, every **new** signed batch requires
the currently pinned exact, complete predecessor HEAD as an input
to the existing exact owner/operator CAS import:

\`\`\`text
--host-import-signed-provider-batch
--operator-mail-metadata
--operator-confirmed
--private-signed-provider-batch-file /separate/private/signed-0002.json
--private-provider-signer-key-file /separate/private/approved-public.key
--expected-signed-feed-sequence 1
--expected-suppression-generation 1
--provider-head-checkpoint-file /separate/private/checkpoints/head-0001.json
--pinned-provider-head-sha256 <EXTERNAL ORIGINAL PIN>
\`\`\`

Both the previously sealed source HEAD and the original local
suppression proof register are checked inside the SAME private
\`BEGIN IMMEDIATE\` transaction before appending the new signed
source and all independent To/Cc/Bcc deny evidence. If the
checkpoint is missing, stale, forged, owner-mismatched or ahead of
the restored Core, the ENTIRE signed import is denied without
a partial proof. The first signed batch from a source-free new
Core does not require an earlier impossible witness; no-write exact
duplicate replay stays backward-compatible. Existing #273 signed
batch data remains entirely intact and can be securely adopted by
exporting its first external checkpoint before the next append.

After each successful later append, the owner must export a NEW
immutable checkpoint and retain its new independent SHA; an old
head is insufficient to import the next batch.

**Important:** this protection cannot be self-enforcing when the
operator deliberately discards all external pins and chooses not
to supply them for verification/recovery. The Core exposes no
SMTP/approval capability either way. Never claim fully automatic
global rollback prevention or completeness.

## Independent OFFLINE backup & restore

\`scripts/v10_native_core_private_recovery.py\` adds optional flags
\`--provider-head-file\` and \`--provider-head-sha256\` to **all three**
existing modes: \`--offline-snapshot\`, \`--verify-snapshot\`
and \`--copy-only-restore\`.

When supplied, a separate verifier (no live Core, plugin or SMTP
imports) checks the source backup's entire Fernet/HMAC/Ed25519 chain,
then independently checks every externally witnessed head against
actual original private source history and original Core review key.
A snapshot with an otherwise valid old manifest pin, original
Fernet key, authentic old signed batches AND old recipient proofs
fails if the separately pinned head proves that there was a
newer signed source. Copy-only restore refuses that old snapshot
BEFORE materializing a new destination. A current or newer valid
backup can prove preservation of an earlier external head.

Older original v10 backups without the new external witness option
are still accepted for ordinary compatibility, but they explicitly
report \`external_signed_provider_head_verified=false\`. A successful
backed up and verified external head reports the true boolean. An
operator cannot interpret this as an API completeness certificate,
recipient consent or SMTP authorization.

## Acceptance and development-only limits

The genuine original-v9 \`MailAccountStore\` and pinned
DATA+CODE backup/rollback fixture creates an independent ephemeral
Ed25519 signer, real signed unsubscribe/spam complaint/hard bounce
To/Cc/Bcc source and sealed recipient register. The tests export
an independent 0600 checkpoint and exact SHA, verify a no-overwrite
rule, wrong pins, forged HMAC, world-readable/symlink files, and
attempted second source append without the exact old head.
A second contiguous signed source and independent second head
are created, while an earlier *fully internally valid* private
Core backup is demonstrated to pass legacy private verification
but be denied by the newer external head during verify and restore.
The current full backup and independent native private restore
pass with the most recent external pin. Missing/altered provider
events and keys remain rejected.

As in previous work, the native UID10001 no-network OCI MCP SDK
boot/fresh upgrade and full old-v9 source migration recovery must pass
at exact PR HEAD. DRAFT, no merge, no release, no old v9 writer,
Portainer edit, source credential export, provider/API call or SMTP.
The release must still address true authenticated provider API
permissions, trusted cursor completeness, independent REAL remote
witness/KMS, plugin isolation and native installer/upgrade.
