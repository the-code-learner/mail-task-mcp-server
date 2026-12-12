# v10 OSS — combined real-kernel hostile isolation probe

This is a development-only negative test stacked on signed Runner PR #219.
It exercises multiple kernel boundaries in ONE real Rust subprocess:
verified original Core parent and kernel PDEATHSIG, inherited FD audit,
separate nonroot user/network/IPC/UTS namespaces, no_new_privs and seccomp
BPF, Landlock filesystem policy, and authenticated private Unix IPC bind.

Direct reading of a synthetic Core secret must fail under Landlock.
Direct IPv4, IPv6 and connect syscalls must fail under seccomp.
Private Unix socket creation must still work; no guest WASM is executed.

Regular GitHub Actions always tests that missing, malformed or downgraded
host markers are rejected before namespace mutation. The actual combined
kernel proof is intentionally opt-in on a separately provisioned nonroot
Linux host, POSTMASTER_V10_TEST_COMBINED_KERNEL=1, because GitHub runner
restrictions on unprivileged user namespaces and Landlock vary.

IMPORTANT: This probe does NOT allocate or test cgroup v2 delegation.
That admission remains a separate original Core security boundary from
the strict profile in #217; full simultaneous sandbox proof requires both
and actual Portainer deployment evidence before issue #136 can close.

No v9, YAML production deployment, arbitrary community ZIPs, release or
proprietary SaaS modifications.