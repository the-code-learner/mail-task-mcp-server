# Deployment YAML split — v9 legacy and v10 primary (planned)

**Status: development draft. Nothing in this document authorizes applying a new YAML to the installed latest beta.**

## Filename policy — required in the eventual v10 merge

| Path | Purpose | Stage today |
|---|---|---|
| `postmaster-mcp-v9-legacy.yml` | Deprecated, preserved v9.x single-YAML source bootstrap. **Valid only for Postmaster 9.x** and legacy migrations/rollback. | Present in draft PR, exact existing v9 bootstrap content after comments |
| `postmaster-mcp.yml` | Canonical primary deployment. **Must support Postmaster 10.0.0+ only after v10 cutover**. | Until v10 is actually releasable, MUST keep the unchanged v9 content to protect existing users |
| `postmaster-mcp-v10.candidate.yml` | Explicitly **not deployable** design draft for the new image-based deployment. | Present in draft PR; requires actual OCI digest, exact mounts, environment, controller, isolation and data migration |
| `docs/examples/postmaster-v10.compose.example.yml` | Design documentation, not installation instructions. | Draft only |

### The release transition is explicitly gated

Do **not** make the old YAML into the new main YAML just because the v10 migration code starts development. In the **single final versioned release commit for 10.0.0-beta.1**, after the actual working OCI image and runner/controller exist, move a complete, validated new Compose definition into `postmaster-mcp.yml` and leave the legacy file intact.

Before that final handoff, the main YAML remains the v9 bootstrap and the new deployment lives in the clearly named `postmaster-mcp-v10.candidate.yml` draft. The repo's VERSION is currently v9; the version-gated test `tests/test_v10_compose_transition_contract.py` enforces that the v9 primary and legacy payloads are exactly equal.

At the v10 transition, CI must flip:
- `v9-runtime-tests.yml` must **validate `postmaster-mcp-v9-legacy.yml`** for its historical bootstrap guarantees, not interpret the new v10 primary as v9.
- A new v10 deployment CI must validate `postmaster-mcp.yml`: real OCI image digest, required configuration, plugin isolation model, security boundaries, migrations, legacy volume binding and approved rollback flow.
- Release workflows and documentation must explicitly select v9 legacy vs v10 primary by major version. No v10 release may use synthetic numeric-beta transport aliases. No v9 release should silently resolve v10 as its `latest` — freeze version resolver or pin existing v9 instances to v9 stable/beta family before publishing the first v10 release.

## Critical release-feed isolation: the v9 `latest` bootstrap does not understand v10

The current v9 YAML calls `https://api.github.com/repos/the-code-learner/mail-task-mcp-server/releases?per_page=100` and resolves the **highest non-prerelease numeric `vX.Y.Z` tag without a major-version ceiling**. The stable/beta v9 runtime selection also scans the same repository's release feed. Consequently **a stable `v10.0.0` GitHub Release in that same repository could be fetched by an unchanged deployed v9 bootstrap using `latest`**, even if the repository contains a separate `postmaster-mcp-v9-legacy.yml`. This is a **hard release blocker** and cannot be fixed merely by renaming files in GitHub.

**Safe distribution strategy to validate before publishing v10:**

1. Keep the existing v9 GitHub Release feed serving v9.x updates/maintenance only. Publish v10 OCI images and their update metadata from an **independent v10-specific release feed / repository / registry namespace** that v9 resolvers never query. A GHCR package alone does not appear in the GitHub Releases REST feed; a separate authenticated v10 metadata endpoint can describe valid image digests, release notes and stable/beta channels.
2. Do not publish a `v10.0.0` **non-prerelease GitHub Release in the existing v9 feed** unless and until the old deployed v9 bootstrap's ability to select it is provably addressed for **all** existing installations. A v9 source update alone cannot rewrite already-running Portainer Compose YAML.
3. Do not assume v10 prerelease objects are safe either: v9 beta-enabled clients can discover higher-major prereleases. Separate release metadata is preferable.
4. v10 migration remains an explicit, maintainer-approved replacement of the YAML/container with the safe v10 image, with exact live-volume mapping, data/secret backups and rollback.
5. CI/release publishing workflow must include a negative test: old v9 stable and beta release resolvers **must not** select a v10 artifact from the proposed real release feeds. If the feed remains shared, block v10 publishing until a compatibility-safe guard exists.
6. If adopting a separate v10 repository/registry source, document migration of watchers, issue links and download metadata. Keep application source repository strategy separate from the distribution **feed** strategy: code may remain together while release metadata stays distinct.

**This issue cannot be solved solely by promoting the candidate YAML or documenting deprecation.**

## User-facing messaging at cutover

Display clearly in README, release notes, WebGUI settings and MCP version tools:

> **Postmaster v9 (deprecated):** deploy using `postmaster-mcp-v9-legacy.yml`. Supported only for existing 9.x installations, maintenance, safe backup and rollback. It is not a valid way to deploy Postmaster 10.
>
> **Postmaster 10.0.0 and newer:** deploy using the canonical `postmaster-mcp.yml`. Do not replace an existing v9 stack in Portainer until the guided migration has verified all databases, encryption keys, Stored Files, accounts, scheduler state and runtime settings.

### Installed latest-beta data preservation is a release blocker

The existing v9 volumes contain state in BOTH `mcp_data:/data` and `mcp_code:/opt/postmaster` (including release-selection settings); their real Docker names can contain stack name prefixes. The migration must discover and verify actual mounts, take independent offline snapshots and prove restore and application-level invariants before any replacement. A healthy but empty new instance is a failed migration, **not success**.

Do not drop named volumes, clear existing Docker data, mount raw live v9 SQLite for concurrent v10 writes, or assume a rollback can reverse schema migrations. The current draft includes `scripts/v10_discover_volumes.py` and `scripts/v10_migration_safety.py` for starting an inventory/backup (no live operation performed).

## Source and compatibility notes

The original v9 `postmaster-mcp.yml` is preserved under `postmaster-mcp-v9-legacy.yml` without altering its Compose payload: the only difference is a deprecation comment banner. Existing v9 behavior is intentionally unchanged. The new primary YAML is **not yet installed, published, or merge-ready**. WhatsApp v9.9 RC is separately tracked for plugin extraction in issue #132 and source PR #48.

Implementation issue: #130. Plugin architecture: #128. Safety draft PR: #131.


## Enforced legacy GitHub Release publisher quarantine (development branch)

The existing v9 stable and manual beta publisher workflows now **fail closed**
when `VERSION` or the explicit beta input starts with a non-v9 major. This
protects deployed old v9 containers whose `latest` resolver lacks a
major-version ceiling and could otherwise select a future v10 release.
The current v9 tags, bootstrap, Portainer YAML and update semantics remain
untouched. This gate alone cannot create a valid v10 image or independent
release feed: use a verified separate v10 release channel with immutable OCI
digests and safe cutover; do not turn off this v9 gate for convenience.


## Exact writable v10 target /data identity

The read-only original Docker `.Mounts`-only discovery now rejects
noncanonical/empty/path-like named volumes and nonboolean RW fields. For a
real *new* v10 Core `/data`, merely having a different Docker volume name
is insufficient: the proposed mount must be an **independently named,
writable (`RW:true`)** Docker volume with zero additional application
mounts, never the existing original v9 `mcp_data` or `mcp_code` volume.
An original v9 volume may have been remounted read-only for inspection, but
this cannot produce approval for migration or live cutover. No private bind
source paths are printed. This is still only offline candidate comparison,
not authority to invoke Portainer or to recreate an existing Docker volume.


## Candidate artefacts added without changing existing v9 YAML

The development chain now contains a byte-for-byte identical copy of the
original main `postmaster-mcp.yml` at `postmaster-mcp-v9-legacy.yml`, with
only two leading deprecation comments, plus an intentionally **non-deployable**
`postmaster-mcp-v10.candidate.yml` containing schema 2 migration/security
requirements and literal unresolved placeholders. The candidate contains **no
services**. It cannot replace Portainer's current v9 installation, and it
MUST NOT be used as an image version/digest or installed in production.

A read-only CI test exercises the existing version-gated v9-to-v10 Compose
transition contract, validates that the v9 YAML copy has not changed one
byte and verifies no v10 candidate deployment services are present. Only
a subsequent independently audited and approved v10 release with a truly
immutable OCI image, complete original volumes and signed runner isolation
may publish a new primary Compose. The original v9 YAML and its volumes stay
untouched during development.

## Stacked branch ancestry must preserve both releases and Compose gates

GitHub PR base retargeting is NOT equivalent to a Git merge: it can leave a
later feature branch missing the legacy v9 YAML snapshot, the inert v10
candidate and their corresponding CI. The integrated acceptance branch
restores the original transition artefacts byte-for-byte, preserves later
hardening of writable new v10 mounts, and explicitly verifies the original
v9 publication guard before declaring any development CI green. A merge
commit with the genuine preserved-Compose parent records the actual history
instead of merely changing a PR's displayed base branch.

**No tag, image, old YAML, Portainer stack or live volume is changed.**
This is a repository-chain source integration, not a cutover approval.
