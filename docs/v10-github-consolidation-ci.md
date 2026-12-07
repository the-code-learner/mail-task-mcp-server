# Postmaster v10 consolidated GitHub Actions validation

CI workflow `.github/workflows/v10-consolidation-ci.yml` runs only on push to
`ci/v10-oci-alpha-consolidation-no-actions` with relevant v10 files changed.
All jobs use public standard `ubuntu-latest`, no larger billed runner, no
GitHub token beyond `contents:read`, no cloud secrets, image publication,
packages, workflow artifacts or production data.

1. Python source and provenance suites, static strict Linux security checks
   and explicit `--require-release` denial.
2. A single Wasmtime Rust build and unit test suite, then real Linux seccomp
   / signed WASM / Unix IPC integration. Separate nonroot namespace and
   Landlock tests are enabled ONLY after the disposable process reports
   actual kernel enforcement. Delegated cgroup tests skip if not configured.
3. Disposable OCI candidate built with Docker, nonroot source-only image,
   opt-in Compose with no production volumes, synthetic .invalid SMTP/IMAP,
   and real read-only MCP initialize/tools/list/build_status. Always tears down.

**No production attestation:** pass on a public hosted runner does not prove
the final Portainer v10 host enforces real kernel cgroup, seccomp, namespace
and Landlock boundaries. Issue #136 remains blocked until that acceptance.

4. Independent Core Permission Broker regression on the standard public GitHub runner: durable owner/tenant authorization, atomic effect fences, plugin lifecycle, dynamically scoped MCP catalogs and extension hooks. Any failed suite fails the job; no guest plugin ZIP is activated.
