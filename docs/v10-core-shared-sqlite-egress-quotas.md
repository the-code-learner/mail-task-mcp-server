# Postmaster MCP v10 OSS — Cross-process shared SQLite HTTPS quota gate

**Development-only stacked draft after PR #176.** No production MCP, mail, WebGUI, Portainer Compose or deployed plugin changes.

## Purpose

The earlier `CoreEgressQuotaGate` independently limited each in-memory Core process, but two Core instances could share the same destination/tenant/installation while each maintained its own attempt counter. That cannot enforce a quota across a multi-process OSS installation.

`CoreSqliteSharedEgressQuotaGate` adds an **opt-in shared SQLite resource admission plane**. Every Core process that opens the same trusted database must use the exact same `CoreEgressQuotaPolicy` (max attempts, rolling wall-clock window, max concurrent effects) or the new process fails closed before it can reserve a permit. The Core still requires its separate signed installation, session, actor ACL, selected `network.http.request` grant and optional AES-GCM/Bearer credential. The quota gate alone does not grant network access.

## Shared transactional model

Each requested HTTPS effect is scoped by **tenant + plugin ID + installation ID + signed SHA256 + generation + host-approved destination ID**.

1. The caller redeems a one-time Core-approved plan and checks current selected grants and the associated Bearer secret if necessary.
2. Before DNS, the trusted HTTPS transport asks the shared gate to reserve one permit.
3. SQLite `BEGIN IMMEDIATE` serializes all Core workers sharing the same file. It checks the global rate window and outstanding reservations. If either is exhausted it returns an explicit Core quota denial without DNS/TCP. The attempt record is inserted transactionally.
4. The transport performs a single approved public-IP-pinned TLS effect, no automatic POST retries or redirects, then releases the exact permit in a `finally` block. Failed attempts remain in the rate window until expiry.
5. The ledger may discard **released** attempts after the sliding window; it never automatically expires an **unreleased** permit. A crashed worker therefore leaves its concurrency slot occupied rather than silently allowing a second remote effect.

The database must be an owner-only regular 0600 file in a canonical owned 0700 directory on a nonroot POSIX Core host. Symbolic links, hardlinks and insecure permissions are rejected. Only metadata and opaque 128-bit permit IDs are stored; no OAuth secrets, request body or HTTP headers are recorded. The quota table uses a conservative shared wall-clock check: if the observed clock moves backwards, an acquisition fails closed rather than treating an old window as new.

## Explicit operator reconciliation after a crash

A trusted supervisor may call `retire_generation_by_host` with an **exact signed tenant, plugin, installation, SHA256 and generation**, and a confirmed host administrator, **only after the Core authority ledger marks that incarnation inactive**.

It removes only that generation's outstanding and historical permits, with a metadata-only retirement receipt; it cannot clear permits of another tenant, plugin, destination or generation. This does not rewind or cancel real HTTP bytes already sent. Restarting a Core process alone does not free any unconfirmed in-flight permit.

## Tests

`tests/test_v10_core_shared_egress_quota.py` opens independent Core gate objects pointed at the same real SQLite file and verifies that attempt counts and concurrency limits cannot be bypassed by opening more Core instances. It exercises 12 parallel admission attempts, **an independent second Python interpreter terminated by SIGKILL while holding a real SQLite permit (followed by authorized exact-generation reconciliation)**, attempted over-quota DNS denial, failed HTTP effect accounting, a simulated crash/large elapsed time that does not free in-flight permits, host-confirmed disabled-generation reconciliation and audit, mismatched quota policy rejection, clock regression refusal, exact scope separation, and filesystem symlink/hardlink/permissions refusal.

Dedicated CI reruns prior in-memory quota, scoped permissions, AES-GCM credential persistence and real loopback TLS/CA/SNI tests. There are no internet requests.

## Limitations and production prerequisites

- SQLite assumes all Core workers share the **same local POSIX filesystem**, and does not provide a multi-host distributed quota for separate machines. NFS and remote/shared volumes are **not supported** for the safety guarantees claimed here.
- The fail-closed crash model prioritizes duplicate-effect prevention over availability. A crashed generation may exhaust all its active slots until a trusted host explicitly disables/reconciles that exact installation. There is intentionally no time-to-live permit cleanup.
- Wall-clock changes can still produce inaccurate rate windows when the clock jumps **forward**. The host clock must be trusted and monitored. An expired rate record is only pruned if already released.
- This module does not turn local SQL into a remote transaction. Revocation during/after actual HTTP send and provider idempotency still require separately audited handling.
- A reliable **total monotonic HTTP deadline** is still required: an individual TCP/TLS socket timeout does not bound OS DNS or repeated slow-response reads.
- No SaaS or closed-source business logic is included. This is a dev-only Core primitive and is not automatically exposed as an MCP tool or guest WIT capability.

A real production rollout requires integrated host policy, supervised crash recovery, OS isolation, provider API contracts and security review.
