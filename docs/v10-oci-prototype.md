# v10 OCI core image — development prototype only

Issue: #130. YAML transition and beta data protection: draft PR #131. Legacy release-feed safety: #133.

## What this proves

The candidate in `docker/Dockerfile.v10.candidate` builds an application image containing source and dependencies **at image build time**, unlike v9's runtime GitHub download/virtualenv bootstrap. A distinct non-publishing GitHub Actions workflow `v10-oci-candidate.yml` builds the image and smoke-tests Python imports, startup metadata, nonroot execution and absence of the Docker socket. This makes source immutability **possible** once the build is reproducible and pinned, but the prototype itself is not a trusted/immutable release.

**Not ready for actual use:** it embeds the current v9 runtime solely for packaging validation. There is no v10 Plugin API, no permission broker, no v10 migration code, no approved deployment controller, and the base image/dependencies are not yet fully digest/hash pinned.

## Planned release-hardening gates

1. Pin Python base image `FROM ...@sha256:<verified digest>`; lock all transitive Python dependencies and verify hashes; no runtime installation/download of application source.
2. Build in GitHub Actions with minimal `contents: read`, reproducible inputs, SBOM, source provenance and signed attestation; publish an immutable OCI digest to a separate v10 distribution feed (NOT the existing v9 GitHub Releases feed).
3. Validate image against complete runtime tests, v10 broker/plugin isolation, network controls, security scans and protected capabilities before release.
4. Keep separate independent v10 versions for core image, deployment YAML schema, plugin API, plugin ZIP packages and data schema.
5. The `postmaster-mcp.yml` for v10 should reference a **verified digest**. Never use floating `latest` to silently change a running v9 image.
6. Persistent data must use the explicitly verified legacy `mcp_data` volume or tested migrated copy. Old volume may have root ownership. Nonroot image UID=10001 requires a **copy/migration of ACL/ownership** after backup, not a recursive live `chown` performed at container startup.
7. Portainer image switching is an **orchestrator operation**. WebGUI/MCP may preview and approve, but plugin/core workers must not access the Docker socket or admin Portainer tokens. The approved deployment-controller design is a separate blocker.
8. Require full data-preservation acceptance (accounts, key decryption, memos/skills, FileStore, tracking, structured SQLite, schedules, runtime settings and mail state) before installation on the current beta.

## Future repository YAML arrangement

During v10 development, `postmaster-mcp.yml` remains the unchanged v9 primary and PR #131 stages the deprecated v9 YAML as `postmaster-mcp-v9-legacy.yml`. Only the actual v10 cutover replaces `postmaster-mcp.yml` with the final image-based version. The development `postmaster-mcp-v10.candidate.yml` remains **not deployable**.

No images are pushed by this prototype workflow and nothing changes on the maintainer's live Portainer stack.
