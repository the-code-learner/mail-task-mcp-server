# Original v10: whole valid SQLite WAL rollback rejection

**Preproduction CI-only addition** to the real signed native Core/Rust
generation recovery test, stacked on #492 → #491 → #490.

The existing signed original host HEAD cryptographically binds all four
independently HMAC-audited extension WAL chains. A forged individual row
should be denied, but a more subtle attack is replacing the *entire*
extension SQLite database with an **older, internally authentic** copy
from before an owner subscription approval or a one-use in_doubt WIT claim.
All internal original HMAC chains would still verify in the restored
snapshot. A Core which trusts only internal HMAC would silently lose
revocations/attempts and potentially replay callbacks.

The mandatory real original nine-service v9→v10 same-Core and real
source-compiled Rust/Wasmtime test now:

1. Creates a real signed Knowledge event and forwards it into the original
   private generic+native HMAC SQLite WAL.
2. Uses SQLite's consistent Online Backup API to preserve a still-valid
   pre-consent state.
3. Approves selected owner consent and commits a distinct irreversible
   `in_doubt` handoff; cleanly stops original HTTPS/SDK/Rust and seals
   its independently HMAC-signed generation HEAD.
4. Captures the latest complete SQLite state, starts a **second** actual
   original signed Core/HTTPS/Wasmtime generation, and proves valid MCP
   writes are refused while recovery is pending.
5. Restores the **older HMAC-valid whole SQLite database**, explicitly
   checks its old signed chain snapshot differs from the independently
   witnessed latest digest, and asserts trusted host-side reattach is
   refused. Signed TLS remains fenced (503), and no WIT IPC/auto-retry
   can start from the old attempt ledger.
6. Restores only the exact latest complete state and then verifies the
   original host reattach, signed MCP reads, in_doubt no-rearm, and second
   clean signed HEAD work, with v9 DATA+CODE/rollback unmodified.

No operator DATA/CODE, personal credentials, real network egress, live
SMTP/IMAP, new production runner or release permissions are used.

This does not solve independently monotonic expected HEAD custody across
OS processes / power loss; #130, #136, #394 and #405 remain open.
