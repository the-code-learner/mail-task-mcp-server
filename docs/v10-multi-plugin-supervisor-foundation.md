# Postmaster v10 — multi-plugin worker supervisor foundation

**Status: development experiment, NOT an installable or production-safe plugin runner.**

Parent: permission policy [PR #135](https://github.com/the-code-learner/mail-task-mcp-server/pull/135), real broker Unix IPC [PR #138](https://github.com/the-code-learner/mail-task-mcp-server/pull/138), isolation issue [#136](https://github.com/the-code-learner/mail-task-mcp-server/issues/136).

## Implemented

`plugin_supervisor_registry_v10.py` is a host-owned, thread-safe identity registry. It binds **exactly one plugin ID and artifact SHA-256** to **one distinct Linux worker UID** and tracks its generation and enabled/disabled state. A worker cannot self-register or change its identity through the plugin IPC API.

The host Unix socket gateway resolves the registry's **live** peer identity on each independent request. Disabling a worker prevents subsequent RPCs even if the request uses previously valid permissions. Disabled registrations cannot be silently re-enabled or replaced; a trusted controller must first confirm the old worker has actually exited and retire the registration before allocating its UID to a newly verified artifact.

`tests/test_v10_supervisor_registry.py` covers uniqueness, duplicate UID rejection, exact artifact identity, lifecycle/disable, idempotent disable, verified exit, generations and invalid UIDs.

## Docker end-to-end integration

A GitHub Actions workflow builds **one non-privileged test image** and starts independent worker processes as UID **10002 (alpha)** and **10003 (beta)**, one at a time, both with `--network none`, read-only rootfs, dropped capabilities, no Docker socket, and no Postmaster data mounted. A host-owned Unix socket and the **real** SQLite Permission Broker provide the only synthetic data interface.

- Worker alpha reads only `memory-alpha` and cannot read `memory-beta`.
- Worker beta reads only `memory-beta`; the host disables it immediately after that authorized operation. Beta cannot make subsequent calls.
- Alpha remains authorized to read `memory-alpha` even after beta is disabled.
- A different host process/UID is rejected.
- Privilege forgery and unauthorized edits are rejected.
- The two plugin identities have independent artifact digests, scopes and grant records.

All memory values and grants are CI fixtures; they are not user data. No mail is sent and no Modal tokens are used.

## Unresolved release blockers

**This is a lifecycle policy registry, NOT an OS process supervisor.** It does not launch/stop containers, verify process exit, ensure kernel namespace isolation or maintain per-container sockets automatically. `retire_after_exit_by_host(exit_confirmed=True)` is a trusted internal API assumption, **not proof** that a process is dead; a real controller must prove it. The simulation tests two containers sequentially, not simultaneous untrusted worker concurrency.

The CI socket uses 0666 permissions deliberately to demonstrate rejection by Linux peer credentials; never ship this configuration for production. The process UID must be unique and trusted; a real deployment needs restricted socket directories and parent process control, additional filesystem and Linux security profiles, robust concurrency/rate limiting and per-user/account ACLs.

Before community ZIP execution:
- Implement verified signed ZIP inspection/extraction, explicit install/update/permission approval and user trust decisions.
- Add a dedicated authenticating process manager able to launch/terminate workers with verified identity and resource controls.
- Bind resource grants to actual user/project/account permissions via production knowledge, Stored Files, scheduler and mail adapters.
- Introduce safe external HTTP/WebSocket egress brokers where needed, preventing SSRF, DNS rebinding and arbitrary secret exfiltration.
- Implement secure MCP dynamic tool registration and sandboxed WebGUI tabs.
- Complete v9→v10 data preservation and rollback tests under the final one-file Portainer Compose before changing the current beta.

No changes to the existing installed Postmaster v9 beta, Portainer YAML or data volumes. This experiment is a **stacked draft PR on top of #138**, rather than a direct v10 release.
