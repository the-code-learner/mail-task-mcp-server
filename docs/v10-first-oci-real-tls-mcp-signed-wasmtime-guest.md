# v10 — verified real loopback TLS MCP JWT → signed four-slot Rust/Wasmtime guest (CI only)

**Stacked OSS-only draft:** this follows #338, which first joined a genuine official MCP SDK `tools/call`, RS256-signed authenticated Core JWT principal, original Core authority and five independent browser owner consents with the original externally signed four-WIT Rust/Wasmtime guest **over an in-process ASGI transport**. Earlier isolated #336 demonstrated real network HTTPS/TLS Core requests but used the first-party FileStore MCP, not an actual signed third-party guest.

This change closes that remaining *network-transport composition* gap: **the signed guest now executes behind an actual Uvicorn HTTPS/TCP listener**, with independently generated and trusted ephemeral x509 root, hostname-checked certificate, verified TCP loopback socket and actual original ASGI/MCP lifespan. Every test starts a new original Core actor, authority, selected-resource grant ledger, browser owner flow and new signed Rust Wasmtime guest. All artifacts run in a disposable nonroot Linux OCI with Docker `--network=none` and only interface `lo`, no published ports, no host mounts, no account secrets and no access to the user's v9 installation.

## Three explicit original-source integration cases

1. **Network TLS positive and consent-fence:** genuine `POST https://127.0.0.1:<ephemeral>/mcp` to official SDK `postmaster_tool_invoke` denies before all five owner browser consents, then accepts original signed JWT, discovers/describes reviewed contract and invokes the real Ed25519-signed external four-import Rust/Wasmtime guest over authenticated Unix IPC. Structured SDK result returns original Core-validated score **2297**, revision, signed contract digest and installation generation. It returns no JWT, raw provider token or hidden selected resource data.
2. **Original browser owner ACL revocation over the same TLS path:** a successful signed MCP tool execution is followed by real original owner revocation. A cached signed descriptor cannot authorize a second tool execution. Exactly one provider fixture send is recorded and no in-flight Core service leases remain.
3. **Transport/auth negative checks:** a client **without** the temporary trusted CA rejects the server certificate. With full CA/hostname validation, absent JWT and wrong HTTP Host are HTTP403. The second independent signed owner JWT cannot adopt the administrator's original actor rights; an incorrect signed schema digest is refused before a guest/provider request. A valid original signed guest then executes once; original Core session logout subsequently rejects even the cached MCP invocation by HTTP403.

The three selected test methods are individually pinned by exact names in `ci/v10_container_real_tls_mcp_signed_wasmtime_probe.py`; any missing, skipped, failing or unexpected-success test fails the CI probe. The previous #338 six real SDK/Wasmtime composed tests, #337 twelve original SDK JWT tests, original 125 signed Rust/Wasmtime cases, prior real HTTPS eight-service Core tests and five-container v9 compatibility/rollback rehearsal remain unchanged and continue to run. Nine new independent source admission tests ensure that replacing certificate-verified TCP with `ASGITransport`, disabling TLS certificate checks, weakening the Docker isolation or promoting the probe to production is rejected.

## Exact isolated developer command in CI

The original `.github/workflows/v10-candidate-python-offline-container-ci.yml` builds the original pinned Python 3.12.16/66-hash-locked-wheel + compiled Rust Wasmtime OCI and runs the new **additional** command:

```sh
docker create --init --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges:true --pids-limit=256 \
  --memory=3g --cpus=2 \
  --tmpfs /tmp:rw,nosuid,nodev,size=768m,mode=1777 \
  -e POSTMASTER_V10_DEV_ONLY=1 \
  postmaster-v10-local-ci-only:smoke --ci-real-tls-mcp-signed-wasmtime
```

This command is **only a CI test mode**, not an operational server. The workflow rejects nonempty host binds/mounts and checks the exact JSON proof including all three tests, verified x509, 2297 guest score, owner revocation and JWT logout. The test-specific HTTPS certificate and key exist only under private temporary paths, never in the Git repository or reusable deploy secrets.

## Boundaries deliberately not claimed

The external typed provider HTTPS **response remains a test-only in-process fixture**; no external provider TLS, real mail/IMAP/SMTP, real customer v9 data, external Cloudflare ingress, published listener, production-signed OCI provenance or persistent long-lived service is enabled. These tests are genuine local network+MCP+JWT+browser owner grants+Rust Wasmtime integration, **not** a production deployment test or permission to merge a stacked draft to `main`.

As before, `production_ready=false`, `live_cutover_authorized=false`. The user-requested v9 no-loss safety guarantee is not established by synthetic data alone; no user-machine rollout or migration is initiated.
