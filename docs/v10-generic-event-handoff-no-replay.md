# V10 Generic Core event handoff: crash-safe no-retry WAL attempt (OSS)

**Draft development-only state machine**. This is a Core-side generic
WIT attempt journal and NOT a plugin dispatcher, a worker, a release,
a provider transport, a migration cutover or a user machine change.

## Trust boundaries and one-way transitions

Source PR #393 created a Core-only, signed HMAC event outbox sharing the
SQLite transaction of a Core domain mutation, with on_failure explicitly
excluded. A post-commit dispatcher cannot safely rely on a "pending"
bit alone: a crash might occur after an irreversible effect but before
the host writes acknowledgement.

The new CoreGenericEventHandoffV10 uses the **same Core SQLite WAL file**.
It creates a separate host-only v10_event_handoff_transitions table with a
full HMAC append-only chain and a sealed count/tail root. All operations
verify the complete original Core source chain before considering an
action. No user/agent-provided event bytes can be treated as trusted
owner identity, plugin installation, Core resource grant or evidence.

Only these signed one-way states exist:

| Prior state | New state | Source of authority | Retry? |
|---|---|---|---|
| no target | prepared | original source event, owner, live installation, exact WIT surface | No |
| prepared | in_doubt | explicit host dispatch, all grants verified, durable WAL commit | No |
| in_doubt | accepted | explicit independently verified host receipt evidence | No |
| in_doubt | operator_review | explicit authenticated owner manual review | No |

A prepared attempt is never silently started after a crash. An in_doubt
attempt **may already have executed** in a guest, or may not have
reached the guest at all; the host never auto-requeues it. Accepted and
operator_review are terminal states. A plugin upgrade or replacement
does not create a second grant for the same source event + tenant +
plugin ID even if the artifact SHA, installation ID or generation changes.

The host binds a single target to a *current* Core trusted
SurfaceRegistry ActiveContribution, independently supplied trusted
Core caller, versioned event schema, original source tenant and
persisted installation/generation check. Core's scoped actor/permission
policy must approve the exact event. This uses trusted Core-injected
callbacks in a disposable nonroot test environment and is NOT yet
wired to an actual signed Wasmtime WIT dispatch.

## Real Linux evidence

Twelve mandatory tests with real SQLite FULL WAL and original Core
source-event mutation cover signed consent/pending, durable in_doubt,
two **real Linux fork/SIGKILL process deaths** after preparation and
after in_doubt WAL commit, failed repeated dispatch, external outcome
requiring independently acknowledged receipt, irreversible owner review,
revocation, installation disable/generation change, forged Core actor,
nonexistent source, replacement plugin with same ID, HMAC tampering,
and wrong private key even on an empty handoff journal.

The CI runner uses no real provider/network/account, live v9 directory,
MCP guest process, background worker, Portainer or release secret.
Source event and handoff tables share a single original private 0600
SQLite; source and attempt ledgers remain HMAC authenticated when
reopened after crash.

## Remaining work to close issue #394

- This class **does not call Wasmtime/WIT**, inspect signed Runner
  peer credentials or verify real broker-side provider acceptance.
- Real owner/actor authentication, scoped Permission Broker,
  tenant-generation authority and source-handle resolver must be wired
  to a supervised Core dispatcher with OS-enforced namespaces,
  Landlock, seccomp, cgroups, bounded execution and real independent
  audit.
- Safe integration of an event body/source-selected data must prevent
  tenant/resource leakage and uphold user approval in WebGUI/MCP.
- A signed, separately audited provider-side outcome receipt and
  authenticated owner remediation are required for an ambiguous
  in_doubt record. **No code should turn uncertain attempts back
  into queued work automatically.**
- Clean install and v9-to-v10 migration, full original DATA+CODE
  parity and rollback, signed independent OCI v10 publisher and
  release-feed anti-rollback remain blockers; no deployed v9 code
  has changed.

Core remains provider-neutral. WhatsApp and other integrations live
exclusively in independent plugin repositories.
