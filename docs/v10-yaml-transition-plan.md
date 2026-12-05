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
