# Postmaster v10 plugin container isolation: OS boundary smoke

**Development proof only. Not a complete sandbox or a deployable plugin runner.** Issue [#136](https://github.com/the-code-learner/mail-task-mcp-server/issues/136).

The purpose is to experimentally verify that the actual Docker executor used by GitHub Actions can run a simulated plugin process with the basic restrictions required by Postmaster's internal permission model.

## Test architecture

- `docker/Dockerfile.plugin-isolation-probe` builds an intentionally tiny fake plugin container. It does **not** contain the core Postmaster source, SQLite files, credentials, PHP/WebGUI sessions or plugin runtime.
- `tests/v10_plugin_container_isolation_probe.py` performs **negative** tests in the container.
- `.github/workflows/v10-plugin-isolation-smoke.yml` builds without publishing and starts that image with Docker-enforced limitations: `--user 10002:10002`, `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, bounded RAM/CPU/process count and two restricted tmpfs mounts for private plugin state and Python temporary files.

The test verifies that plugin-private storage works and that **no** Postmaster `/data`, other-plugin files, Docker socket or production secrets are visible. It attempts and expects denial for arbitrary root filesystem writes, external TCP and loopback TCP connections.

This is a **positive baseline for offline plugins only**: `network none` also blocks any host RPC transport over TCP. A real v10 plugin runtime will need a separate, authenticated, narrowly scoped host↔runner transport (e.g. distinct Unix socket or brokered RPC with verified peer identity). Adding that channel and proving it cannot be used to call privileged APIs is the next major security gate.

## Minimal authenticated Unix-socket IPC experiment

The second GitHub Actions step launches a tiny **host-side synthetic broker** using a private Unix-domain socket from `tests/v10_plugin_ipc_host_probe.py`. Docker bind-mounts **only the socket directory** into the no-network, read-only plugin container. No core `/data`, SQLite or production credentials are mounted.

On Linux, the broker reads `SO_PEERCRED` to identify the peer's OS UID. In this test UID 10002 maps to a fixed plugin ID and artifact digest. The plugin deliberately claims a different privileged ID/digest in its JSON request: the broker ignores these fields and returns its **supervisor-derived** identity. A plugin-private ping succeeds, while a request for `knowledge.memories.read` is refused. The CI also connects from a *different Linux UID* on the GitHub runner and deliberately claims the approved plugin ID; the broker returns `unauthorized_peer` before considering the claimed identity.

This is still a **single-worker test**, not production authentication: UID alone cannot safely identify several plugin containers if they share the same UID, and a directory/socket mount is not sufficient access control if the host lets arbitrary code spawn processes with the expected UID. The eventual supervisor must allocate isolated identities/UIDs and sockets, bind them to immutable artifacts and authorized users, mediate the complete Permission Broker API and prevent other plugins from accessing that socket.

No internet, TCP connection or provider APIs are needed for this proof.

## What this does not prove

- Cryptographic identity/approval, client-side token secrecy, or isolation between two actively executing third-party plugins.
- Allowlisted per-domain Internet access (requires a separate egress proxy and DNS/IP/redirect defenses), WebSocket and inbound media.
- Access to approved memories/Files/account aliases/SQLite tables through actual Postmaster host API brokers.
- Preventing deliberate local-kernel/container escapes; further seccomp/AppArmor/runtime hardening is needed, especially for arbitrary untrusted Python ZIPs.
- Portainer/Compose deployment-specific security settings. GitHub Actions is a useful CI proof, **not** a substitute for testing the final deployment on the target engine.
- Plugin lifecycle, scheduler actions, quotas across containers, or any production approval UX.

The user currently has a live v9 latest beta. This prototype **never connects to it** and must not access the existing `mcp_data`/`mcp_code` volumes or credentials.

## Next steps

1. Define trusted supervisor/worker identity and dedicated RPC framing and authentication.
2. Add a real host RPC capability to the isolated container while keeping general egress off and privileges restricted.
3. Exercise the core Permission Broker with a malicious probe plugin trying disallowed data and actions.
4. Implement constrained outbound proxy for selected HTTPS/WebSocket hosts.
5. Validate isolation under the actual v10 single-file Portainer YAML before enabling community plugin ZIP installation.

**Note on CI Docker build context:** if the OCI packaging branch (#134) contributes a root `.dockerignore` excluding `tests`, whitelist this one probe script before combining the branches, or copy it to a dedicated build directory. This is intentionally a separate draft PR to avoid prematurely joining runtime, sandbox and deployment changes.
