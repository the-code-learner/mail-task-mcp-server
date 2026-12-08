# Native v10 Core — durable signed plugin restart quarantine

**Development-only, without automatic signed package execution.**

The real native v10 Core now opens its own original SQLite Permission Broker
and `CoreAuthorityLedger` after authenticating the staged fresh/prior-v9
installation, and performs a **read-only, tenant-scoped signed plugin
recovery admission** before advertising MCP. An installation recorded as
`enabled=1` in persisted Core state was valid **when it was authorized**
but does not prove that the *current* process has reverified the publisher
signature, WIT contract, original Core-parent PID, Linux seccomp+Landlock,
namespaces, delegated per-plugin cgroup or the resource-owner grants.

## Data preservation and rejection contract

- Inspect the existing original Core `v10_plugin_installations` ledger.
  Require each record's exact latest `v10_plugin_lifecycle_audit` installation
  identity, tenant, plugin ID, SHA256, generation, revision and consistent
  activate/disable/remove event. Any mismatch fails closed before MCP boot,
  rather than silently accepting a forged or partially restored installation.
- Read a maximum of 1,024 installation rows for the configured original Core
  tenant; reject larger sets for explicit review rather than silently
  truncating. Do not query or expose other tenant identifiers.
- **Never** delete, disable, upgrade, sign, grant, revoke, reinterpret or
  replay original plugin records on restart. The operator must be able to
  reconstruct the original authorized state and audit. No database or
  credential locations or plugin IDs are returned by the MCP status.
- Expose only current-tenant counts and explicit status fields such as
  `signed_plugin_unattested_installations`,
  `signed_plugin_auto_restart_enabled=false` and
  `signed_plugin_running_kernel_workers=0`.
- Old installed permissions are not execution authority. The native
  `postmaster_tool_invoke` still rejects every plugin invocation, and
  original `untrusted_plugin_execution_enabled=false` and
  `mail_send_enabled=false` remain unchanged.

SQLite lifecycle rows are **internal consistency evidence only**, NOT
cryptographic external proofs. A trusted host write-capable attacker could
alter both the row and its audit. Production needs the previously developed
signed external witness/immutable image and a real isolated Runner policy.

## Verified integration path

The `NativeV10SignedPluginRecovery` module reuses the *exact existing*
`CoreAuthorityLedger` and `PermissionBroker` lock and opens the same
owner-private new Core SQLite. It is not a new account/project database.
The new isolated tests cover fresh installation, previously approved signed
plugin and real persisted audit surviving Core reboot unchanged, disabled
history preserving old generations, a second tenant invisible to the
current actor, mismatch and missing-audit fail closed, and no new child
process or SMTP. The actual native v10 Dockerfile includes this module
and the native-OCI+full-lossless-migration workflows run again.

This is the safe **first native startup bridge** for durable signed plugin
state. It is intentionally not an automatic Runner resurrection path and
does not close issue #136. The next release gate is an operator-approved
host-only verification protocol that rechecks original signed bytes,
explicit scoped grants, current owner consent and real per-plugin namespace
and cgroup kernel evidence before selectively admitting any signed WIT
service. No community ZIP package is enabled here.
