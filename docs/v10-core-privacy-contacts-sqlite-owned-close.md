# v10 Core `PrivacyProxyStore` and `ContactBook` — preserved encrypted secrets, contacts and SQLite source bytes

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA+CODE, personal contacts, secrets, SMTP/IMAP/network, operator approval, release or change to `main`.

## Original source and privacy scope

The original v9 `PrivacyProxyStore` persists a local Fernet-encrypted proxy shared secret and a key file, worker URL, privacy/tracking obfuscation settings, user onboarding state, and private decoy/resource event metadata. `ContactBook` persists the instance-global contact list plus owner/project/account grouping and the `ignored`/saved state. **Saving or listing a contact never authorizes outbound SMTP to that recipient**, and metadata owner/project fields are organizational rather than a new access-control boundary.

Both legacy SQLite owners used ordinary `with sqlite3.Connection`. SQLite commits/rolls back but does not close that connection at context exit. A late GC last-owner WAL checkpoint can modify a physically pinned original DB after v10 believes the source immutable (#405/#414). This is especially dangerous if operator secrets, user privacy settings and recipient status are being moved into an exact, lossless upgrade.

## Minimal first-party Core correction

- Both stores use the shared `OwnedSQLiteConnection` factory, which guarantees `close()` in `finally` following ordinary SQLite commit/rollback or exceptions; failed connection setup also closes the FD.
- `PrivacyProxyStore` retains actual Fernet encryption/key persistence, HTTPS URL validation, authenticated proxy setup, stored test-result writes, private decoy event insertion and onboarding writes as original WAL transactions. Its `_secret`, `status`, `decoy_events`, and `onboarding` readers use real SQLite `file:...?mode=ro` and `PRAGMA query_only=ON`, without setting WAL journal mode in a reader. Public `status` cannot reveal the plaintext shared secret.
- `ContactBook` retains original saved/ignored state and never grants recipient authorization; its purely organizational `list` and `status_map` use query-only SQLite. All genuine contact save/ignore/unignore writer paths keep original transaction semantics.
- No changes to the proxy URL scanner, remote-resource fetch rules, tracking obfuscation policy, proxy worker API, browser UI, SMTP recipient permission contract, plugin boundary or any real account credential.

## Mandatory independent evidence

Twelve real Linux SQLite tests prove both source FDs retire on initialization, standard transaction exits close, query-only mutation denial, source never created by read when absent, contacts never grant sender permission, ignored status and account grouping survive, encrypted local proxy secret never appears in public status or raw database bytes, trusted internal secret decryption still works, decoy event metadata and onboarding remain scope-bound, strict original main DB SHA unchanged under repeated read-only queries while an independent SQLite connection holds committed uncheckpointed WAL, and no last-owner checkpoint deferred until `gc.collect()` after the apparent source freeze.

The same disposable networkless nonroot read-only OCI executes 4 original `test_contacts_v984` cases, 10 original high-noise proxy/privacy tests and 10 original proxy provisioning tests (36 mandatory, no skips). All previous first-party v10 source/pidfd/inotify/raw physical SQLite tests and original nine-service/eight-original-SQLite-store cross-OCI RO V3 DATA+CODE backup+upgrade remain required, as does real signed native Wasmtime/ELF/OCI packaging.

## Limits

This **does not** make an external Privacy Proxy worker safe to deploy or test a live Cloudflare endpoint; all URLs, accounts, shared secrets and contacts are synthetic and the CI explicitly runs without network. Original v9 secrets and key bytes require complete physical data migration and verified rollback. The original host-global writer stop/no-restart source fence, signed operator installer, actual Portainer lifecycle and exact TLS/fork root cause remain open. No v10 production activation is authorized. Keep #405/#130/#381 open.
