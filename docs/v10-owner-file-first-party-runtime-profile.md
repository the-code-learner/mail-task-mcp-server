# Owner-approved first-party runtime identity profile (v10 CI)

This follows the one-use owner-file activation of #527. It removes the
caller-provided SystemSettingsV10, CoreAccessSessionBridge, public host and
signed gateway factory dependencies in both fresh and original v9 upgrade
when the explicit file-profile mode is selected. It is not a production CLI
or a Portainer deployment.

## Input and authority

The trusted host supplies three owner-private paths (separate from
installation intent/state, publisher and operator trust, and consumption ledger):

- A 0600 canonical JSON profile with exact schema
  `postmaster.v10.preproduction.first-party-runtime-profile.v1`, public_host,
  issuer, audience, pinned local RS256 JWKS, subjects (each exact subject maps
  to tenant and explicit admin boolean), and optional four FileStore quota
  settings. No plugin imports, executable names, credentials, arbitrary
  environment overrides or remote JWKS downloads.
- A 0700 key directory containing exactly six independent 32-byte 0600
  files: wit-policy.key, owner-review.key, admin-csrf.key, owner-csrf.key,
  settings-csrf.key, upload-csrf.key.
- A separate 0700 empty state directory: for fresh, outside the install workspace; for upgrade, exactly the direct private workspace child `v10-first-party-profile-state-<job_id>`, disjoint from original backup, staged data, candidate environments, sealed derivative DB/blob roots and generation journals. This preserves the original FileStore Settings admission.

The independent operator's canonical signed activation claim binds the
profile bytes, key-set digest, directory dev/inode identities, public host,
and extensions-disabled state in addition to #527's original installation,
OCI, Compose, Runner and TLS evidence. No settings/Access/gateway/plugin
catalog objects can override the file-profile. An old typed-wiring test path
remains for earlier preproduction proofs.

Before approval, parsing creates no databases. After the durable original
install-HMAC consumption, the new state directory gets an O_EXCL/fsynced
bootstrap marker bound to the approved claim, then the original Core
settings, authority and reviewed WIT SQLite stores are constructed. The
existing Core file-store factory receives the actual original gateway,
signed JWT verifier and explicitly mapped tenant/admin identities. Unknown
subjects remain denied even with a valid signature. No v9 owner is
implicitly adopted. Only the approved first-party tools are exposed;
publisher trust, WIT service inventory, resource selection and plugin
catalog remain empty. The reviewed-WIT ledger has an explicit no-extensions
mode (never an implicit weakening of existing plugin-bearing profiles).

Approval/profile/keys and consumption markers are rechecked before TLS
and after orderly Core+Rust shutdown. Nine mandatory original source-built
OCI tests cover the six prior activation cases and three new cases:
fresh/upgrade real HTTPS/MCP with file-built identity and real Rust,
unmapped valid JWT refused, changed profile/key and typed override refused
before authority DB creation. The original source physical/rollback
checks remain unchanged.

## Limits

First boot only. The identity/settings state is new isolated host-owned
state, not yet integrated with the remote monotonic recovery HEAD or
production persistent-volume lifecycle. The profile does not construct
all remaining native mode-specific migration/generation/Runner arguments,
is not a standalone executable, and does not prove real operator
provisioning. Production runtime entrypoint and live Portainer are still
denied. No provider egress, live user v9 data, main or release touched.
`production_ready=false`, `live_cutover_authorized=false`.

## Upgrade integration correction

The initial nine-test OCI suite failed only its upgrade profile case. The original FileStore requires the settings DB below the derivative workspace, not in an unrelated temporary directory. The dedicated upgrade layout now preserves that invariant without relaxing source/backup/derivative exclusions or admitting arbitrary database paths. The original fresh external state layout is unchanged. The mandatory test also rejects an external upgrade state root before consumption; CI failure reporting now uses existing synthetic-only redacted exception frames. Exact-head full OCI must pass before promotion.
