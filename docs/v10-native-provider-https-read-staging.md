# Native OSS v10 — Core-permissioned HTTPS adapter suppression ingestion

**Development-only, nonroot original owner-only Core Python integration.**
This is **NOT** yet a production API connector for Hostinger, Brevo,
Mailchimp, SES, SendGrid or any other named SaaS. No real remote provider
credentials were used in CI, no installed v9/Portainer volumes were
mounted or changed, and no WIT plugin/MCP tool/SMTP sender is activated.

## Purpose

PR #274 implemented independently pinned signed source HEADs and safe
rollback recovery for previously admitted Ed25519 **offline adapter**
negative evidence. The v10 Core also already has the powerful
`CoreEgressPolicyPlanner`, authentic actor-session/source-installation
ACL + selected destination grants, DNS-public-IP pinned HTTPS, validated
TLS, strictly bounded JSON, non-exportable Core-only Bearer vault,
no redirects/proxy, per-request quotas, and short total deadlines.

This change *reuses those protections* for a **fixed HTTPS read-only
suppression adapter protocol**, stage-then-explicit-host-commit.
No arbitrary URL, query, header, credential, page count or POST may be
specified by a WIT guest, plugin, MCP agent or unauthenticated user.
A host administrator must separately approve every exact HTTPS
destination for the original actor/project and the matching signed
plugin installation/generation. The Core's trusted original owner
then calls the bridge directly, not through an MCP tool.

The entire bounded set of pages must be fetched and verified before
ANY denial is written into the native private Core registry.
If a page fails, a permission is missing/revoked, the Bearer token
rotates, a cursor is discontinuous, the original v9 sender is absent,
or the predetermined final cursor was not reached, **no partial
recipient opt-out is committed**. A later owner-confirmed commit
retains a single-use in-memory staged object for at most 60 seconds,
revalidates every original network session/ACL/grant and Bearer
credential revision with the original Core Broker fence, and appends
all negative evidence atomically through the existing
`NativeV10SuppressionRegistry.append_provider_export_by_host`
and original per-account generation compare-and-swap.

## Strict Core-only static input

A trusted host creates a
`NativeV10ProviderHttpsPagePlan` with:

- an existing, EXACT original v9 sender account ID;
- a fixed provider namespace and immutable feed identity;
- a tuple of 1–8 **distinct** already host-reviewed destination IDs;
- the intended starting cursor and a separately expected ending cursor.

Every destination must be a static `GET` endpoint on the **same**
approved public HTTPS origin with `auth_mode="bearer"`.
Each destination has its own `network.http.request` authorization;
the Core pre-authorizes **all page endpoints before any DNS or TCP**.
A permission to read page 1 NEVER implies permission to read page 2.
The Core-approved **volatile** `CoreBearerCredentialVault` must
supply every page's exact tenant/plugin/installation-generation/
destination-scoped token. This first adapter bridge deliberately
rejects the durable sealed credential store until its independent
cross-process credential revocation fence is audited. Rotating
the volatile token before final data admission invalidates staging.

The expected ending cursor must be supplied by an independently
reviewed operator policy. If absent or contradicted by the pages,
the source is refused; **a malicious or incomplete adapter can still
lie about its true SaaS upstream completeness**, so even a matching
cursor can never be treated as definitive provider history.

## HTTPS adapter response contract

Each source page is STRICT JSON with exactly:

```json
{
  "format": 1,
  "actor_id": "original-owner",
  "project_id": "original-project",
  "account_id": "migration-mail-account",
  "provider_id": "synthetic-provider",
  "feed_id": "synthetic-adapter-read-001",
  "page_index": 0,
  "cursor_before": "",
  "cursor_after": "cursor001",
  "has_more": true,
  "complete": false,
  "events": [
    {
      "event_id": "source-unsubscribe-0001",
      "recipient": "example1@example.test",
      "kind": "unsubscribe",
      "event_at": "2026-11-01T10:00:00Z"
    }
  ]
}
```

This format is an **adapter contract**, NOT any current named
provider API response schema. A separately implemented, permissioned
adapter must map a real upstream provider's independently authenticated
API to this exact schema and preserve its own upstream cursor evidence;
the bridge itself does not impersonate a provider API.

Every page must use exactly the original actor/project/account/
provider/feed, expected zero-based page index, exact preceding
cursor and new bounded cursor. All but the last page must report
`has_more=true,complete=false`; the last must report
`has_more=false,complete=true` and reach the predetermined final
cursor. Each page must contain 1–64 real deny-only events
(`unsubscribe`, `spam_complaint`, or `hard_bounce`);
event IDs must be unique ACROSS all pages. Timezone-aware instants
and strict normalized ASCII recipient addresses are required.
Refuse ambiguous duplicate JSON keys, excessive HTTP response
body/headers, non-JSON, redirections, non-200 status, control
characters, missing page, unknown extra fields and non-deny events.

The fixed maximum is 8 pages × 64 negative events = **512** per
one staged source, in addition to the existing native **2,000 total
independent proofs per original account** cap. Neither size bound
is silently truncated; a provider export over these limits requires
separately reviewed successive complete, independently witnessed
batches, never automatic retry or write.

## Permission and privacy boundaries

The path `src/postmaster/v10_core_provider_https_sync.py` is a
**Core-only development class**, not a new MCP tool, WIT import,
public API endpoint or production job. It accepts actual
`CoreEgressPolicyPlanner`, exact original `CoreAuthorityLedger`
instance, original actor/session, signed artifact and generation,
`CorePinnedHttpsTransport` with mandatory total deadline,
bounded `CoreEgressQuotaGate` and exact original Core Bearer vault.
The native `NativeV10SuppressionRegistry` MUST share the exact
original private Core permission broker and actor/project.
A newly invented account/provider cannot be introduced simply by
choosing a different From or page JSON value.

`stage_by_host` performs actual authorized HTTPS GET through the
existing transport when a host chooses to invoke it in a separately
provisioned environment; fake peers are used in automated CI.
It returns a single-use **private Python object** with only a
redacted host-preview method, never addresses, Bearer tokens,
event IDs, raw page JSON or provider cursor in its repr.
No data is written during staging.

`commit_by_host` requires the SAME original private staged object
and independently confirmed original host owner, exact native opt-out
generation and unexpired private staging window; it re-verifies the
ORIGINAL network-grant tickets and original credential revisions
under the matching broker/credential locks. Most importantly,
the original actor session, signed generation, exact network ACL and
original selected permission grants are revalidated **inside the very
same native `BEGIN IMMEDIATE` SQL transaction** that appends the
independent deny-only evidence. This prevents a different Core process
from revoking the grant between the last in-memory precheck and the
private recipient write.
This does not create SMTP authorization, new third-party proof of
consent or remote source completeness. Source event identities are
hashed together with the original actor/project/account,
provider/feed, full canonical page source SHA and raw event values;
only `provider-v1-` evidence commitments and ciphertext are stored,
along with the existing manual/v9/signed source kinds already present.

If provider pages were fetched and any later page or final CAS fails,
the remote GET side effects (access logs/rate use) cannot be rolled
back, but **no partial negative evidence is imported**. Existing
WIT guests cannot read these pages or mutate the native Core.
The successful private receipt contains counts, source digest
and generation only.

## Deliberate negative flags / remaining release work

```text
adapter_tls_and_bearer_do_not_verify_saas_log_completeness = true
external_provider_optouts_reconciled = false
authoritative_optout_ingestion_complete = false
recipient_authorization_complete = false
approved_to_send = false
smtp_send_possible = false
live_cutover_authorized = false
```

The previous #274 signed-source external HEAD checkpoint protects
SIGNED adapter batches, not yet these operator-attested HTTPS
`provider-v1` claims; a future production provider sync ledger
must authenticate the complete original HTTP capture, pin cursor
progress independently and include these sources in a fresh/full
backup witness. No formal source-completeness or SMTP grant can be
inferred merely because all configured HTTP pages were fetched.

A production provider module still needs the actual real service
schema, its contractual pagination and API permissions, onboarding,
source identity verification and documented compliance obligations.
No credential should ever be collected from a WIT guest.

## Integration acceptance

The test `tests/test_v10_core_provider_https_sync.py` uses:
- actual original v9 encrypted `MailAccountStore` and pinned
  lossless v9 DATA+CODE backup/rollback;
- real native Core permission Broker, authenticated actor session,
  signed installation generation, original actor ACL, selected
  separate `network.http.request` grants, approved fixed HTTPS
  page destinations, real volatile Core Bearer token scopes and
  quotas/deadline;
- ONLY network DNS/TLS/HTTP responses are mocked; 0 live TCP
  sockets or SMTP/IMAP sends occur;
- all-pages preauthorization before any DNS, 2-page continuous
  cursor and three To/Cc/Bcc deny evidence source kinds;
- wrong sender, mixed origins, revoked actor session after read,
  cross-process-style session revocation injected precisely between
  the outer preflight and the final SQLite BEGIN IMMEDIATE (denied by
  the inside-SQL original grant fence), changed volatile Bearer
  credential after read, missing permission/token,
  stale/missing/duplicate/malformed page, resubscribe/engagement,
  broken cursor/final upper bound and hard limit fail closed;
- original private local manual proofs preserved through
  source append and detached native Core private backup/restore;
- old review receipt becomes stale when source evidence changes;
  all original recipient addresses and tokens remain unreadable
  from raw Core SQLite bytes and host-preview receipts;
- NO ability to invoke the bridge through stdio MCP/guest plugin,
  and no historical v9 SMTP job is replayed.

Tests run in a dedicated no-network Python GitHub Actions workflow,
plus original v9→v10 lossless migration regression workflow.
No production deploy, release, merge, or Portainer alteration.


## Encrypted entire-source replay journal (additive development hardening)

The original trusted Core now retains **all accepted HTTPS adapter pages**
(including exact event ID, event timestamps, page cursors and original endpoint
identities) as a canonical Fernet-encrypted, HMAC-authenticated private source
record. Each record has an append-only per-account/provider/feed HMAC receipt
chain. Every prior page body is rechecked against its own source SHA256,
complete local cursor sequence, and the independently encrypted active
negative recipient evidence. A subsequent source must continue the same
original feed cursor; source replay, truncation, feed fork and missing independent
recipient proof fail closed.

The full source journal and the original recipient CAS are inserted in **the
same native SQLite transaction**. No recipient gets committed if the source
journal cannot commit, and vice versa. A new development-only table is created
additively in the native v10 private database; legacy original v9 files,
Portainer/YAML and external providers are never written.

**Important limitations:** this is NOT proof that the external provider itself
exported all events. The adapter may have lied or provided an incomplete
snapshot before its declared starting cursor. An independently externally
pinned, immutable witness of THIS unsigned HTTPS receipt head is still
required to detect a rollback of the complete private v10 database and key;
existing signed-provider Ed25519 witnesses are a separate trust chain.
Consequently all production source-completeness, provider-reconciliation,
consent, sending and cutover flags remain FALSE.


## Independently SHA-pinned unsigned HTTPS source witness

Unlike a single internal encrypted/HMAC chain (which cannot itself detect a
rollback of the entire private database and original key), the trusted host
can create a unique O_EXCL 0600 external immutable-head file in an explicitly
owned 0700 directory **outside** the original Core data. The file contains
ONLY keyed opaque actor/scope tags, source SHA, receipt HMAC and sequence,
plus an original Core-key HMAC. The exact file SHA-256 must be separately
retained by the owner (not merely copied into the same Core backup).

Before the FIRST HTTPS source append (including a genuine first-time
v10 installation), the original Core requires a separately pinned, HMAC-sealed
**ZERO-source genesis checkpoint**. This prevents a recovered empty old Core
from silently being accepted as an unverified new installation. Every later
append needs the latest independently pinned current head and its exact SHA.
The host reads/checks inode, ownership and canonical data safely; the actual
source head is revalidated **inside the same SQLite transaction** as the
recipient CAS. Pinned historic sequence+SHA+receipt must exist, not just a
claimed higher sequence. Stale checkpoint, missing independent pin, mismatched
head, old full Core rollback or source fork denies with ZERO new blocks.
A new unique checkpoint must be exported and independently retained after
each successful append before the next one.

This mechanism detects older rollback only if the owner truly retains a
**trusted immutable independent SHA-256** and supplies it to the host. It is
not a network service, real SaaS provider attestation, key management system,
complete provider export, consent or SMTP authorization. No automatic
provider API or production install was activated. All approval/send flags
remain FALSE.

This is a defensive *operator-supplied* floor, not a remote immutable store:
if an owner supplies an obsolete independent pin (or permanently loses the
latest external pin), the Core cannot infer that a newer pin exists. The
operator must independently retain the newest pin and verify it during
recovery; no Core-only checkpoint can prove its own latest version.

## Native Core first-boot/restart admission

The standalone v10 Core now opens and cryptographically checks the entire
original HTTPS adapter source journal, its receipt chain and independently
retained encrypted recipient blocks **before** exposing any MCP tool. A
corrupted, missing-proofs or noncanonical prior source fails the Core boot
instead of bypassing audit by never constructing the HTTPS bridge. This
adds two no-PII status flags: original journal checked at boot, and external
unsigned head **NOT independently verified at boot**. The latter remains
false until an explicit, externally pinned, original owner-supplied trusted
verification is integrated. Neither this startup check nor any source
journal authorizes provider completeness or SMTP sending.
