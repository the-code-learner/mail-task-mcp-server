# Postmaster v10 — original v9 binary tracking HMAC first-start/restart compatibility

**Development only.** No production v9 source, SMTP, Portainer, existing analytics key or user data is modified. This document records a genuine legacy incompatibility discovered by the real Core operational admission tests. It is not a new HMAC key rotation mechanism or live migration authorization.

## Exact v9 behavior and consequence

The original `EmailAnalyticsStore._load_key()` (`src/postmaster/email_analytics.py`) generates the first 32-byte random key and returns it **unchanged** to the first process. Subsequent processes read exactly that file but call `read_bytes().strip()`, which removes ASCII whitespace bytes from *both* ends. Random cryptographic key bytes may legitimately begin or end with ASCII `0x20` (space) or `0x09..0x0d` (TAB, LF, VT, FF, CR). A 32-byte key with one such byte becomes 31 bytes and the original v9 store may refuse to start after a restart. Manually injected longer byte strings with boundary whitespace may load a different effective key. In either case the original HMAC input for privacy fingerprinting could differ between runtimes. Existing tracking rows and their historical fingerprints alone cannot reliably determine the exact active key just before v9 shutdown.

**Never automatically `.strip()`, rotate, re-encrypt or silently rewrite a legitimate original binary HMAC secret.** That would obscure which key produced original `client_fingerprint` values and violate source-byte parity. A source containing an ambiguous original key requires an explicit reviewed, version-specific adapter with an independent, authentic original v9 in-memory effective-key witness. This is a conservative upgrade blocker, **not** an instruction to delete historical tracking data.

## Implemented code and source-pinned release gates

`src/postmaster/core_v10_tracking_hmac_restart_v10.py` exports `validate_original_tracking_hmac_v10(raw, independently_pinned_original_sha256=...)`. Its source key must be 32–4096 literal binary bytes, and its SHA-256 must match a separately authenticated original source pin (in the actual upgrade: the independently verified V3 backup manifest). It requires byte-for-byte equality `raw == raw.strip()` before returning a non-secret continuity receipt. The receipt contains only the original key hash and byte count; it can never authorize production. Because it uses the v9 existing-file semantics, it does not pretend that a random HMAC key with boundary whitespace was preserved merely because the same raw file was copied.

The verifier is applied **in both paths**:

- `prove_frozen_four_store_mail_identity_parity_v10()`, so every source-pinned strict four-, five- or eight-store upgrade preflight inherits the rejection when the original key is ambiguous. Source/staged files still must preserve exact original raw bytes, permissions and manifest pins; a matching wrong key or candidate self-pin is not accepted.
- `CoreV10LiveOperationalReadiness._verify_sources()`, so actual v9-compatible EmailAnalyticsStore instances and restored HMAC secret files fail startup/read-only ASGI admission when the original key was historically ambiguous, or when runtime memory no longer uses the exact original unambiguous secret. No SMTP, click, open, IMAP or plugin call is performed by this inspection.

## Fresh v10 key compatibility (disposable developer surface)

The new `create_disposable_fresh_tracking_key_v10` is for explicitly opted-in, **truly fresh** disposable tests only. It samples 32 cryptographically random bytes, rejects any candidate whose first/last bytes would be lost under the legacy `.strip()` rule, and creates a private owner-only 0600 file using `O_EXCL|O_NOFOLLOW` and fsync. It refuses to open, truncate, overwrite, rotate or re-home any existing v9 key, a linked path, non-private directory, nonabsolute path or path outside the disposable development root. Real original `EmailAnalyticsStore` constructor/reopen tests prove that the loaded key remains exactly equivalent across first start and a second process-like initialization.

Importantly, this fresh-only key routine **has no authority to initialize a production `/data` key** yet. Production fresh install needs an explicit OS-isolated and complete runtime bootstrap with durable secrets/config permission and signed image tests.

## Test guarantees and limitations

`tests/test_v10_tracking_hmac_restart_continuity.py` exercises every leading/trailing whitespace case, invalid SHA/type/length, internal non-boundary binary whitespace, potential secret leakage, no-overwrite private creation, random rejection/resampling, original `EmailAnalyticsStore` reopen and the real four-store/actual eight-service Core checks. It also constructs an independent original **complete V3 backup manifest** of all eight stores AFTER deliberately creating a valid 32-byte boundary-ambiguous original v9 key. All original and staged files have correct hashes; the HMAC incompatibility ALONE must still block cutover.

These are original Postmaster cryptographic compatibility checks, not a demonstration of physical network egress sandboxing, original v9 live effective key identity attestation, a proof of complete legacy account/secret inventory, plugin Runner production isolation or a safe actual machine upgrade. Every strict preflight still returns `live_cutover_authorized=false`. Current v9 remains untouched.
