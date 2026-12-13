# v10 original signed upgrade to the SAME actual Core+Rust host (preproduction)

**NOT a production installer, image launcher, or operator cutover.** No new
v10 image is published or executed by this code. All tests are in disposable
networkless, UID 65532 OCI with synthetic v9 DATA+CODE, fake private account
credentials, fabricated Ed25519 developer signing and an intentionally inert
Compose profile. The installed v9/Portainer and its original live DATA,
SMTP/IMAP/network, plugins and real operator credentials remain untouched.

## What is connected now

The original v10 candidate already had each substantial stage:

1. One-shot **original v9 nine-service DATA+CODE** staging, encrypted keys,
   native eight SQLite databases, original FileStore blobs, independently
   rehearsed byte-exact rollback and native SQLite Core SMTP held WAL.
2. **Ed25519 release manifest and actual OCI archive byte verification** with
   independent source commit, inert Compose, original v9 Docker-volume
   ownership, distinct v10 data and plugin volumes.
3. **ONE real first-party Core** with private FileStore, Knowledge,
   Scheduler and optional host-approved read-only MailboxCacheStore; original
   signed JWT FastMCP/ASGI and progressive plugin metadata; one compiled
   Wasmtime Rust Runner child and source-bound signed two-key HOST HEAD,
   supervised TLS loopback service, clean stop and verified restart.

A gap remained at the *system boundary*: the signed release installer check
was not independently re-run **by the same host object** before launching its
single real Core+Runner. Separate successful tests did not prove the actual
Core's immutable source stage/rollback belonged to that exact signed upgrade.

The script v10_original_signed_install_live_host_admission.py adds a
**canonical constructor-first signed entrypoint**,
assemble_original_v10_signed_installed_live_host_by_host(...), and a
single-use OriginalV10SignedInstalledHost wrapper. The canonical factory
verifies the actual signed OCI archive, original v9 DATA+CODE stage, secrets,
mail hold and independent rollback **BEFORE invoking any private writable
FileStore/Knowledge/Scheduler Core/Runner constructor**. If the second signed
readback fails after constructing a host, it closes all never-started private
Core locks instead of leaving an ambiguous partial candidate. The lower-level
admit_original_v10_signed_installed_host_by_host(...) can also gate an
already-constructed host, but must not be used to circumvent the canonical
pre-construction operator integration. Its behavior:

- Requires the verified **original** stage and rollback inode roots to match
  host.source._mount exactly, not merely matching strings in a receipt.
  Fresh mode is explicitly unsupported by this source-migration host.
- Runs the existing actual Ed25519/OCI archive, exact v9 Compose volume,
  complete nine-service offline install/rollback/crypto and SMTP held WAL
  verifier again. No supplied trusted-bool shortcut is accepted.
- Binds the resulting source and archive HMAC witness in that process.
  Even a second valid signed archive with a different stage or HMAC cannot be
  silently substituted.
- Rechecks the signed original installation **immediately before**
  host.serve() and after a verified clean TLS/SDK/Runner shutdown, requiring
  both the independently signed mutable generation and host HEAD.
- Preserves single-use fail-closed behavior: an unsuccessful, cancelled or
  crashed service is never retried, requeued or treated as a clean generation.
  Only the Core host PID can request shutdown.
- Only forwards a real bound loopback port after the underlying Core
  advertises TLS-live readiness, not after a synthetic start boolean.
- Returns redacted booleans and known counts, never database paths, v9 account
  identities, mail content, JWTs, private signing keys or SMTP credentials.

## Mandatory true original nine-service OCI acceptance

The existing full-system mandatory original OCI test now includes the
**real signed developer OCI archive and original nine-service offline install**
from the same Core-migration fixture *before* opening its first TLS listener.
It proves wrong signed source commit is refused even BEFORE a writable
Core exists, and an unrelated installation job cannot authorize the
otherwise healthy Core. Then it uses this wrapper for two
distinct actual Core+Rust TLS lifetimes, authenticated MCP writes and queries,
same-WAL original Knowledge and Scheduler HMAC events, separate host-approved
read-only mailbox account ACL, and progressive plugin metadata with zero
guest invocation. After each full service drain it verifies signed original
archive + v9 rollback again, and requires exact signed HMAC HEAD generation
1 to 2. Original operator v9 and candidate source remain physically untouched.

No new synthetic standalone complete status can replace this test.
ci/v10_container_boot_probe.py emits the mandatory combined result and the
source manifest and workflow explicitly require this bridge source.

## Still unimplemented: production release/installer contract

This is **evidence** that the existing installation safety gate and one-host
service are wired, **not** a runnable v10 production image. Important hard
limitations:

- The test OCI archive and release signer are *disposable developer fixtures*;
  not a published, immutable, verifiably reproducible Core+Runner image.
  Neither the signed image's advertised Rust binary nor its rootfs is
  independently extracted and matched to the actual live source-built runner.
- There is **no** real production single-YAML, image publisher, rootless
  launcher/first-boot key delivery, trusted operator switch controller,
  external hardware/host-monotonic generation HEAD or public ingress.
- No host-global original v9 writer/restart freeze exists. Synthetic
  networkless staging does **not** prove actual live Portainer v9
  quiescence. SQLite original analytics.db physical drift incident #405
  remains release-blocking.
- Legacy sending or SMTP in_doubt jobs are held/quarantined, not
  automatically retried; no production provider acceptance reconciliation
  or new-send approval is allowed (#381).
- No arbitrary effectful signed plugin ZIP execution, Wasmtime kernel
  isolation+egress, live plugin permission dispatch or generic WIT ack
  recovery (#128/#136/#394).
- The **fresh** v10 installation has a separately proven safe offline
  transaction, but this particular original-source runtime constructor
  handles *upgrades only*. Fresh live Core runtime needs its own construction
  and tests; never fake a v9 history to boot.
- No operator cutover, deploy, v9 replacement, SMTP send, external plugin
  effect, or automatic postcrash restart is authorized.

production_ready=false, live_cutover_authorized=false. Do **not**
use these development methods against any actual user data or machine.
