# v10 original signed Core: deny MCP before extension WAL recovery

**Development-only stacked integration.** No production release, v9 Portainer
change, live owner data, SMTP/IMAP/network or plugin code execution.

## Closed recovery gap

A signed original v9 DATA+CODE-derived Core can load a previously clean
generation whose independent HMAC-signed host HEAD binds the four native
extension chains (generic event, first-party link, owner subscription, and
irreversible `in_doubt` WIT attempt). The host can start the genuine signed
HTTPS and pinned Rust/Wasmtime child *before* attaching the separate persistent
extension WAL. Starting the listener is not proof of recovery.

Before this change an authenticated SDK/MCP request could write to the newly
recovered first-party Knowledge/Scheduler source **before** the old extension
consent and `in_doubt` state was authenticated. That risks accepting work in
a partially recovered generation.

## Enforced behavior

- When the prior independently signed original host HEAD carries an extension
  snapshot SHA, **all HTTP and WebSocket requests are refused** until the
  trusted host reattaches the existing (never recreated) Core-owned private
  extension WAL with all four independent keys and its exact expected snapshot.
- A direct original Core HTTPS host cannot be constructed for an
  extension-bound recovered generation without the supervisor's trusted
  request-only admission callback; otherwise this gate could be bypassed.
- HTTP returns generic **503**, WebSocket closes with code **1013**. A pending
  attach is **not** mistaken for source tamper: the TLS and original Rust child
  continue so the host can complete recovery. This check is not used as a
  circular startup, watchdog or clean-generation-seal prerequisite.
- On successful reattach, the Core-only callback becomes ready, and audits the
  source/consent/attempt ledgers before admitting requests. A corrupted
  attached ledger raises and still irrevocably revokes TLS.
- Clean shutdown checks this very same recovery prerequisite **before**
  creating any new Core-generation receipt; a pending signed extension
  never leaves an orphan clean-generation seal followed by a failed HEAD.
  The original last verified HEAD remains authoritative for operator review.
- Fresh original Core generations and older signed HEAD generations without
  any extension sidecar keep their existing admission behavior.
- No guest, plugin, MCP agent, request body, URL or untrusted environment
  variable can release this fence.

The mandatory real nonroot/offline OCI acceptance now sends two **valid**
signed Knowledge write calls before the second-generation extension reattach,
expects two 503 results, checks no signed native first-party event committed
and the actual TLS listener stays alive; verifies the clean-seal precondition
rejects pending recovery; attaches the signed old state, confirms the
precondition now succeeds, and then checks an authenticated source-event
read succeeds. The existing
`in_doubt` claim remains unrepeatable, and original v9 DATA+CODE/rollback
physical bytes remain unchanged.

## Still blocked

This narrows the boot window but does **not** implement external monotonic
operator checkpoint storage, independent four-key custody across OS restart,
power-loss/SIGKILL recovery, source-derived typed payload handles, effectful
WIT dispatch, plugin lifecycle, production TLS/release, or real migration
approval. Issues #130, #136, #394 and #405 remain open.
