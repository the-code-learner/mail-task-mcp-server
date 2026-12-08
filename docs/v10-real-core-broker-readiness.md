# Postmaster v10 Core — fourth real service, authoritative broker runtime admission

**Development only.** This is an additional real in-process prerequisite for the actual first-party Core Access JWT + FastMCP SDK + original FileStore ASGI integration in PR #307. It is not a production Core, a complete migration guarantee or a substitute for kernel/OCI/Runner confinement. Keep v9, main, Portainer and real user data unchanged.

## Implemented

`src/postmaster/core_v10_live_broker_readiness.py` adds the host-only `CoreV10LiveBrokerReadiness` and `snapshot_actual_broker_policy_v10` for the *actual* original `PermissionBroker` and `CoreAuthorityLedger` used by the same locally verified `CoreAccessSessionBridge`.

The verifier never constructs a broker/authority object and never runs a migration. It directly opens the existing original broker SQLite WAL-aware in `mode=ro`, sets `PRAGMA query_only=ON`, `trusted_schema=OFF`, `foreign_keys=ON`, begins one explicit reader transaction, and runs full SQLite integrity and foreign-key validation. It requires the complete declared original broker grants/audit/scoped grants/consent/plugin installations/ACL/Core session/Access binding tables and bounded schema/row/value budgets.

All original broker policy table/schema/index/trigger/view definitions and all policy row values are type-tagged and canonically SHA-256 digested. Only the *row contents* of the two ephemeral tables `v10_core_sessions` and `v10_external_access_sessions` are excluded from the fixed policy root; their complete schemas and FKs remain hashed and checked. This permits unrelated legitimate new signed login sessions without falsely declaring that the **authorization policy** has changed. It does NOT silently skip or repair revoked grants, policy audit, lifecycle, owner consent, plugin installations or actor ACL changes: any such mutation changes the root and invalidates the candidate.

The Core host must supply a pre-pinned original policy root **and original policy record count** from a separate trusted offline snapshot/witness. The same candidate's current DB root is NOT a valid external pre-migration pin. Every admitted request also validates the signed Access assertion directly via the original RS256/JWKS verifier and tenant mapper, checks the exact authenticated principal/session and reads its `v10_external_access_sessions` → `v10_core_sessions` binding inside the same WAL-consistent broker transaction, including expiry, revision and revocation. A re-assigned fingerprint, tenant/principal, session revision or external token expiry fails closed without exposing the original JWT.

`CoreV10LiveFileMcpReadiness` now optionally composes this evidence via `verified_broker_by_host`; the policy must be bound to the exact original Core access bridge and signed host assertion. Passing a real broker proof yields a **four-service** internal readiness receipt (`Access`, `MCP`, `FileStore`, `Core Broker`) with both exact source policy SHA and original session binding SHA. Missing the broker keeps the existing **three-service** receipt, and no caller/plugin/MCP request can elevate the count or set production-ready.

## Continuous enforcement

The existing ASGI `CoreV10ReadOnlyIngress` rechecks the real broker root and signed Core session on every inbound HTTP/MCP request, as part of the original startup-lifespan guard. The first changed ACL/revoked grant/changed lifecycle/invalid JWT binding invalidates the whole candidate and returns private HTTP 503; no later MCP call can regain readiness in that lifespan. This is a conservative developer staging policy, not production live grant hot-reload: a real production Core must support transactional policy reload and remote witnessed anti-rollback.

### Coverage

`tests/test_v10_core_live_broker_readiness.py` runs actual `PermissionBroker`, `CoreAuthorityLedger`, Cloudflare Access RS256, Starlette lifespan, FastMCP SDK and original FileStore with real scoped owner ACL rows on disposable OS-temp SQLite. Positive tests prove legitimate unrelated sessions do not spuriously change the frozen policy root. Negative tests mutate grant/audit rows, actor ACL revision/allow values, installation/policy schema, original session revision, session binding principal/fingerprint/expiry, foreign-key constraints, JWT revocation, source pin, source row count, path/symlink and resource budgets. They also verify that original three-service tests remain independent, guest JSON cannot forge host evidence, and read-only routes continue to refuse all mutation requests.

CI executes the new suite, prior signed three-service live SDK tests, original real authority transaction fences and Access JWT regressions. All tests are isolated; there is no production SMTP, Portainer, existing v9 volume, outbound socket or live plugin invocation.

## What this specifically does NOT prove

- No signed independent remote policy-witness service, TPM, KMS or production anti-rollback anchor. The host-provided baseline itself must be independently attested before first deployment.
- The broker schema is still the existing development authority/permission store. Additional v9 legacy authorization data and configured SaaS concepts do not magically become covered.
- The SDK is still a files-only read-only candidate, not full Postmaster mail/knowledge/CRM/scheduler/Runner routing. Mail and scheduler side effects remain fenced by omission only, not by a proven production isolation kernel.
- No OS-enforced shared-file database fencing; concurrent host-side writes are detectable on recheck but cannot be prevented in the meantime. Multiservice production commit/revocation serialization remains a release requirement.
- This fourth service does not transform the already unsigned FileStore/Access receipt into a complete ten-service host-health or authorize a migration/upgrade/release.
