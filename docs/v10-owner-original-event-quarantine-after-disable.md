# Original v10 Core event owner quarantine after plugin removal

**Development-only OSS, opt-in. This is not a WebGUI route, a worker, a
plugin execution, a release, a migration or a production login adapter.**

## Why the previously safe no-replay ledger still needed this

The first Core generic WIT handoff (#395) commits the irreversible
`prepared → in_doubt` WAL state BEFORE any guest IPC. That correctly
prevents an automatic second call if Core or Wasmtime crashes. But
the original `CoreGenericEventHandoffV10.quarantine_uncertain_by_host`
checks whether the plugin installation is **still active**. Once the
operator disables or removes that plugin, the uncertain attempt cannot
be marked terminal using the normal path.

A retained, in_doubt record must be auditable even after a plugin is
uninstalled. Re-enabling a potentially unsafe plugin just to review it
is unacceptable.

## Actual independent original owner authority

`OriginalCoreDisabledEventOwnerReviewV10` is a host-only manual
quarantine adapter that does NOT require the original plugin to still
exist. It accepts a typed `TrustedCaller` from trusted Core middleware
(not an HTTP header or guest input) and checks the **real SQLite
CoreAuthorityLedger v10_core_sessions** for exact principal, tenant,
original host session ID, non-revoked status and future expiration.

The first explicit owner action creates a random HMAC-bound review
intent with no private key written to the database. The independent
review key must be at least 256 bits and different from both the
source event and handoff keys. The intent binds:

- original tenant and original authenticated source actor;
- original event ID and exact HMAC claim hash of the old installation;
- SHA-256 of the original Core login session, a random nonce and an
  expiry of at most 5 minutes.

A second explicit owner confirmation must provide that exact signed
intent and a still-live original Core session. Neither a forged session
ID, another tenant, a different actor in the same tenant, changed
nonce/claim, expired token nor a disabled plugin can bypass this.

The Core independently audits the **whole original event HMAC chain**
and **the whole handoff transition chain**. It finds the exact
`in_doubt` record and verifies the original event's source principal
HMAC, tenant and schema. Only then may it append a *terminal*
`operator_review` transition using original signed target fields,
same SQLite FULL-WAL transaction, monotonic HMAC sequence and final
root/tail seal. No new plugin install/permission, WIT guest, mail send
or external request occurs. The original source event is not removed.

Accepted or merely prepared attempts cannot be changed by this
review. A repeated intent cannot re-open a completed review. SIGKILL
after the terminal commit is preserved by the same WAL-aware restart
audit, and the original disabled plugin remains disabled.

## What CI proves

The workflow requires 15 real SQLite/Core session/HMAC integration
cases with zero skips, including two owner confirmations, sessions
revoked between confirmations, forged/expired session, foreign tenant
and other original principal, tampered signed review proof, review
after plugin disable, irreversible accepted/prepared exclusion, whole
source HMAC tampering and one actual Linux fork/SIGKILL immediately
after the terminal WAL commit. It also reruns the original 25
same-domain event and SIGKILL/no-replay cases.

## Important limits

- This class is not registered in production WSGI, FastMCP, HTTP,
  Portainer or any v9 runtime. A future owner review page needs
  verified JWT/Access session middleware, origin/fetch-metadata
  enforcement, session-bound anti-CSRF and rate limiting; no form
  input may directly authenticate an owner.
- The Core AuthorityLedger session database and the event WAL are
  **different SQLite databases**; concurrent session revocation
  between the last check and final quarantine cannot be prevented
  without an independently designed cross-DB session/consent
  transaction. This limited action only reduces execution authority,
  never authorizes or retries an external effect.
- A source actor who no longer has a valid Core login cannot use this
  path; delegated project administrator remediation requires a
  separate explicitly approved authority model, not a bypass.
- A stable publisher-signed v10 OCI, actual generic signed WIT worker,
  full Linux confinement and complete original v9 DATA+CODE migration
  are still mandatory release blockers.

Core remains completely provider-neutral; integrations belong in
independent plugin repositories.
