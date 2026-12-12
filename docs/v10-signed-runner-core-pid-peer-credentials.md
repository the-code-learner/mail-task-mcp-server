# v10 OSS — Runner IPC bound to the exact original Core parent PID

Development-only stacked hardening following the inherited descriptor and
AF_UNIX egress controls in PR #214. This is not a production-ready sandbox.

## Boundary

The original authenticated Rust Runner IPC previously checked Linux
`SO_PEERCRED.uid`, but a different local process running under the *same*
numeric UID could open the private socket if it learned the path. UID is not
a sufficient peer identity when multiple plugin Runners or other same-user
processes coexist. Permission checks on the Core side remain necessary but
do not replace authenticating the origin of a Runner invocation.

Both the legacy two-slot/smoke path and signed bounded flexible WIT IPC now:

1. Pin the **actual original `getppid()`** when the per-Runner private listener
   is started, rejecting an orphaned parent PID <= 1.
2. On each accepted connection, obtain kernel `SO_PEERCRED` **PID and UID**
   before reading any JSON or WIT callback frames.
3. Reject unless both equal the pinned single Core parent identity and the
   current `getppid()` still equals that *original* parent PID, preventing
   reparenting to a new process or opportunistic PID reuse from silently
   substituting the approved Core.
4. Preserve the existing allowed Core tenant/session/actor/resource permission
   fences. The PID does not grant capabilities on its own.

The kernel handles the PID comparison in the Runner's own PID namespace; the
existing network-namespace opt-in does not create a new PID namespace.

## Regression

- Rust unit test verifies kernel-derived `SO_PEERCRED` returns the real
  process PID and UID and that a self-created socket is not the Core parent.
- Existing cross-language actual Rust IPC integration test now creates a
  **separate Python attacker process with the same UID**, expecting a stable
  `unauthorized_peer` reply without sending any JSON.
- The original Python Core launcher then opens the next permitted connection,
  which must still successfully invoke the previously loaded Rust fixture.
- Both IPC variants use the exact same shared predicate.

## Limitations

This pins a *single supervised Core process*. A future multi-worker Core
cannot reuse another process's Runner socket under this same rule; that
requires an independently authenticated, scoped multi-process channel design.
PID+UID is not a security-domain boundary against a compromised original
Core, kernel privileges or arbitrary same-UID `ptrace` if the host allows
it. A dedicated OS principal per guest, mandatory namespaces/cgroups and
hostile-plugin containment remain separate blockers in #136.

No changes to v9 production, Portainer YAML, Cloudflare/Kaggle deployment,
closed-source SaaS or public MCP endpoints; no automatic merge/release.
