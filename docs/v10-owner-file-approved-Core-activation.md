# v10 operator-file activation of the signed original Core

**Preproduction CI only. No deployment, no production --core role, no provider
or original user's data.** This connects the existing owner-private install
intent and signed HMAC/OCI single-YAML receipt to actual Core+compiled Rust
host construction in BOTH installation modes.

## Original path, no second installer

`operator/v10_offline_handoff_cli.py` now exposes one host-only loader
`load_private_install_intent_by_host`: the same exact file format, separately
pinned publisher key, private file checks and typed original installation
arguments used by the existing offline CLI. This loader does not create
state or run an installer. Rechecking an already completed installation
still uses the existing first-party HMAC/OCI/source verifier.

`operator/v10_owner_file_bound_core_activation.py` adds a host-only
adapter. The trusted host supplies the original typed Access/Gateway,
settings, TLS and Runner construction arguments, and independently chosen
owner key file SHA256 and consumption-ledger directory. It NEVER deserializes
a Python factory/callback, imports a user-selected executable, accepts a
generic MCP/HTTP grant, or uses the mutable intent as an authority.

1. Preview the exact private activation claim using
   `preview_original_v10_owner_file_core_activation_by_host`. Its signed
   domain differs from the inert Portainer approval. It binds the mode,
   original install-intent bytes, verified install HMAC, source Git commit,
   signed archive, immutable Compose, held-mail count, owner public-key
   SHA256, ledger directory dev/inode, public host, source-compiled Runner
   SHA256 and private TLS certificate/key file hashes. It is not approval.
2. An outside owner signs the canonical claim with independent Ed25519
   (not the release publisher). The owner private key never enters this
   verifier. Supply the canonical envelope with claim and standard
   base64 detached signature in an owner-private 0600 file.
3. `assemble_original_v10_owner_file_core_activation_by_host` rederives
   the complete original evidence, verifies the exact independent
   signature and consumes the install HMAC once in a separately chosen
   0700 ledger. A directory-fd-bound O_EXCL/O_NOFOLLOW marker is fsynced
   with the directory BEFORE invoking the existing canonical native
   Core constructor. It is never deleted or rearmed after an error.
4. The resulting single-use host adapter reopens approval and consumption
   evidence before serving and after clean stop. It uses the already tested
   SIGTERM/SIGINT lifecycle with original signed TLS/MCP, Rust child,
   clean generation HEAD and source preservation. A valid signature is
   not a health receipt; no new startup or cutover authority is implied.

An invalid signature, same publisher/operator key, changed intent,
different ledger identity, changed TLS bytes, already consumed approval,
or failed native constructor cannot authorize another start. A failure
before start retires only the unstarted owned candidate, preserving
consumption for manual recovery.

## Limits

The new host adapter is **not yet a standalone file-backed production CLI**:
trusted Access/Gateway/settings and original mode-specific runtime objects
are still constructed by the host. The owner claim binds selected physical
runtime identities, not arbitrary trusted Python object graphs. The local
consumption ledger is fsynced and one-use within its independently pinned
directory, not an external monotonic service or protection against an
adversarial root/owner restoring/deleting it. Do not copy, reset or rearm it.
The test signing identity is disposable, not the user's real operator.
The existing CI-only runtime API remains available for earlier proofs;
this activation gate is not a production bypass.

Six mandatory actual source-built OCI tests: fresh and full original v9
upgrade native TLS/MCP with genuine compiled Runner and real OS signals,
wrong signer/changed intent, publisher key/ledger substitution,
consumed approval tamper before TLS, and constructor failure with durable
non-rearm. The old 8-case offline CLI and six both-mode process tests
remain mandatory and unchanged in scope.

The production entrypoint, persistent Portainer deployment, owner auth
provisioning, trusted external monotonic authority, global writer/restart
fence and effectful reconciliation remain blocked. All evidence retains
production_ready=false and live_cutover_authorized=false.
