# v9 legacy GitHub Releases feed must NEVER publish v10

This is a release blocker for Postmaster MCP v10 issue #133, independent
of the v10 source-migrated Core/Runner implementation.

## Existing installations cannot be retroactively patched

An already installed v9 Portainer stack can have a **copied old**
`postmaster-mcp.yml` or `POSTMASTER_VERSION=latest` bootstrap script.
The original legacy version resolver queries
`https://api.github.com/repos/the-code-learner/mail-task-mcp-server/releases`
and chooses the highest numeric SemVer candidate. The installed YAML
may have **no upper-bound on major version**, and no change to the
source repository can rewrite the user's original Portainer stack.

A published `v10.0.0` stable or `v10.0.0-beta.1` prerelease in the
SAME legacy GitHub Releases feed can therefore cause a **previously
installed v9** source bootstrap to install or try to run the wrong
major version without an approved migration.

### Publisher-level hard guard

Until the explicit v10 cutover, the public GitHub Releases feed of this
repository is therefore **permanently reserved for major 9**:

- `.github/workflows/stable-release.yml` accepts stable versions
  matching only `9.X.Y`. Any v10 or malformed stable/beta VERSION
  fails before GH release tag creation.
- `.github/workflows/beta-release.yml` accepts only
  `9.X.Y-beta.N`. Explicit v10 manual workflow_dispatch versions
  fail before GH API release creation.
- `.github/workflows/beta-trunk-dispatch.yml` accepts only
  `9.X.Y` (skip beta dispatch) or `9.X.Y-beta.N` (dispatch).
  A v10 VERSION fails closed rather than silently triggering
  the legacy workflow.
- Every release path re-runs the offline
  `scripts/v9_legacy_release_feed_major_guard.py` against the
  checked-out `VERSION`, in addition to independent anchored
  workflow regexes. It is not a publish tool and has no GitHub token.
- Dedicated
  `.github/workflows/v9-v10-release-feed-compatibility-ci.yml`
  runs Python 3.12 unit tests for precise allowed 9.x tags,
  denied v10/beta/malformed tags, version mismatch, **all three
  publisher wiring contracts** and negative attempts. It never
  publishes or updates anything.

This protects subsequent publisher jobs in this repository; it **does
not** guarantee that an administrator cannot manually publish a
v10 GitHub Release outside the workflow. That remains an operational
repository permissions/branch protection control.

### Separate v10 distribution

v10 has a host-owned
`postmaster.v10.independent-signed-release-feed.v1` manifest
verification using Ed25519 signatures, explicit immutable OCI digests,
monotonic sequence and operator migration opt-in. The v10 publisher and
storage location must remain **physically distinct** from GitHub
Releases scanned by any legacy v9 bootstrap. Only deliberately
approved operator installation/migration can select that v10 feed.

This change does **not** retarget existing v9 installs, change their
MAIL/IMAP/SMTP config, migrate data, touch their backup or start
Portainer. It belongs on a reviewed preproduction branch until the
v9 publisher compatibility CI and release management policies are
verified.

## Still open before first production v10 release

- A real separate v10 signed OCI distribution, immutable digest
  publication, revocation and host signer/metadata sequence policy.
- Approvals, release provenance and exact operator-selected v10 YAML
  with no implicit major update from v9.
- A tested fresh install and complete lossless v9→v10 migration
  including all legacy secrets, service state and manual rollback.
- Full original first-party Core/Runner/plugin and no-repeat SMTP
  lifecycle, not only isolated source-migrated CI.
- GitHub repository rule or approver review explicitly forbidding
  manual v10 tags/releases in the legacy repository.

**Do not publish v10 on this repository's legacy Releases feed.**
