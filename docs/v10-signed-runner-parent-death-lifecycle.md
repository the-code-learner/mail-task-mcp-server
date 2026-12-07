# v10 OSS — original Core parent-death lifecycle hardening

Stacked development-only work on the existing PR #215 PID+UID authenticated
signed Rust Wasmtime Runner. No production activation is implied.

## Kernel-enforced parent liveness

The original trusted Core launcher now passes **only its own numeric PID** as
`POSTMASTER_V10_CORE_PARENT_PID` in the already-sanitized Runner environment.
This is never exposed as a plugin manifest option, tool argument or WIT import.

Before reading signed guest WASM bytes, the original signed Worker:

1. Parses the exact canonical decimal marker, requiring PID >1.
2. Confirms Linux `getppid()` exactly equals that trusted original PID.
3. Arms `prctl(PR_SET_PDEATHSIG, SIGKILL)`.
4. Verifies both the kernel death-signal setting and the parent PID again,
   catching the parent-exited-before-arming/reparenting race.
5. After namespace/OS limits/Landlock setup, rechecks parent liveness and
   the kernel signal **again**, before stdin receives the signed WASM component.

If the Core dies, Linux kills its direct signed Runner. This prevents a live,
orphaned external WASM worker from surviving a normal Core process crash,
without waiting for a best-effort Python supervisor shutdown. The existing
Core process-group/cgroup cleanup remains independently required.

## Real Linux regression

The existing signed seccomp CI suite now runs a new subprocess proof:
the real compiled Rust worker reports an armed SIGKILL on the correct original
parent; missing, stale, malformed or noncanonical PID markers fail closed; an
isolated Python Core wrapper starts a Rust worker in bounded hold mode, exits,
and confirms the real kernel promptly killed the orphan child. No plugin WASM
or external network is involved. Static assertions ensure the supervised PID
policy is set before any external guest bytes are read.

## Limits

The original parent is the process which directly launched the Runner, not
an arbitrary authorized Core worker or a SaaS tenant. Linux PDEATHSIG can be
reset by certain credential transitions; the startup second check detects
loss before guest activation. A malicious/compromised original Core, a
process with effective kernel privileges or other same-UID attacks not yet
contained by dedicated principals remain out of scope. A full production
proof requires mandatory namespaces/cgroups, filesystem and network isolation,
complete anti-rollback and hostile-plugin tests (#136).

No v9/Portainer runtime modification, no merged release, no SaaS code or
automatic cloud GPU submission.
