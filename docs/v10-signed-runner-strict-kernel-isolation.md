# v10 original OSS — strict signed Runner isolation and kernel evidence

Development-only strict, fail-closed profile stacked on #216. NOT a production sandbox.

## Trusted Core host requirements

With require_strict_isolation=True the original Core launcher requires all:
- require_network_namespace=True (new Linux nonroot user/net/IPC/UTS namespaces),
- require_landlock=True (kernel Landlock ABI >= 3, filesystem deny by default),
- a real delegated CoreLinuxCgroupV2Admission root for memory, CPU and pids.

Missing prerequisites are fatal at construction; cgroup delegation is also
checked immediately before spawning the worker. There is NO fallback to the
legacy optional development mode and NO guest, MCP or WebUI override.

## Kernel evidence before plugin activation

After the verified signed-WASM IPC handshake, and before enabling a plugin,
the Core independently reads these Linux kernel interfaces:
1. /proc/PID/status: exact original Core PPid, all real/effective/saved/FS
   UID+GID values, Seccomp=2 and NoNewPrivs=1;
2. /proc/PID/ns/{user,net,ipc,uts}: all four must differ from the Core;
3. /proc/PID/cgroup: unified v2, exact randomized private group name;
4. cgroup.procs, memory.max, pids.max, cpu.max: PID and budgets must match;
5. /proc/PID/status again plus Popen live status to reject reparenting/races.

Any missing, partial or contradictory kernel evidence aborts installation,
terminates the Runner, and invokes the existing cgroup cleanup.

## Remaining constraints

Landlock does not provide a universal kernel ruleset inspection endpoint.
The original Rust Runner must install it successfully; the Core verifies
other kernel boundaries but cannot prove the full Landlock rule list.
Shared host UID, namespace/cgroup host delegation and actual Portainer
network/filesystem isolation remain release blockers in issue #136.
Routine CI checks configuration and malformed evidence without modifying
host namespaces; end-to-end strict mode needs a separately provisioned
nonroot Linux machine with safe cgroup delegation.

No v9, Portainer, release, proprietary SaaS or live worker deployment changes.