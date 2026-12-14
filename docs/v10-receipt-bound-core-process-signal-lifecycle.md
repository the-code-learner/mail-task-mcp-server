# Signed v10 fresh/upgrade Core process lifecycle

**Preproduction only. No live v9 machine, data, mail, arbitrary plugins,
Portainer deployment, OCI publication or production `--core` authorization.**

The already admitted `OriginalV10BothModesReceiptBoundHost` now has
`serve_with_process_signals_by_host()`, a single host-owned lifecycle
adapter for fresh and original v9 upgrade. The original signed OCI, complete
offline installation, exact single YAML and owner HMAC remain mandatory
before any TLS service starts. No new installer or arbitrary HTTP/MCP
control route is introduced.

- Only the original host PID on its main thread can own the process
  SIGTERM/SIGINT handlers. The existing upgrade signal owner cannot be
  active simultaneously. The two private Uvicorn instances explicitly
  delegate signal handling only in this mode; their ordinary behavior
  remains unchanged.
- The adapter waits for the genuine TLS readiness and compiled Rust child,
  not merely a Python task. Early signals, startup faults, simultaneous
  service completion, cancellation or an unsuccessful bounded drain refuse
  a clean receipt. No automatic replay or restart.
- After a valid operator OS signal, the existing service handles ordered
  drain, native child cleanup, signed generation and independent host HEAD.
  The original full HMAC/OCI/install verification remains mandatory after
  stop. The original held-mail count is independently pinned at construction
  and compared again; the final generation must be a positive integer and
  independent HEAD a SHA256. These are defense-in-depth checks, not a
  provider-delivery proof. The previous upgrade held-count expression was
  tautological, although the full signed receipt already binds that count.
- The original process signal handlers are restored. An interrupted or
  unsealed lifetime remains a manual recovery problem.

The existing six-case real original OCI suite now uses actual SIGTERM for
fresh and SIGINT for the original upgrade, after authenticated MCP over
real loopback HTTPS and the actual Rust process. It also checks a real
SIGTERM before readiness (must refuse a clean receipt), wrong signed
authority, tampered Compose and one-use/source-mode rejection. The fast
source gate is mandatory, but is not a substitute for real OCI execution.

Still absent: executable file-backed production service admission for both
modes; production signer custody and remote monotonic authority; globally
enforced v9 writer/restart freeze; actual Portainer activation using
verified isolated persistent state; effectful mail and extension
reconciliation. Do not treat this host-only adapter as a deployable service.
`production_ready=false`, `live_cutover_authorized=false`.
