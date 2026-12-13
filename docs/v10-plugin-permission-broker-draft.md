# Postmaster Plugin API v1 — Permission Broker design/implementation foundation

Parent RFC: #128. v10 deployment and migration: #130. Independent WhatsApp extraction: #132.

## What this feature branch implements

Two new **core-only modules**, plus tests:

1. `plugin_manifest_v10.py`: strict metadata-only parser for an illustrative API v1 plugin descriptor. No ZIP extraction, installation, Python import, execution, network requests or dynamic tool registration. It validates plugin namespace, compatible API version, SemVer, requested capabilities with purpose/required flag, namespaced MCP tool names and left-sidebar WebGUI routes. `requested_permission_delta` previews added, changed, removed and unchanged permissions.
2. `plugin_permissions_v10.py`: a core-owned SQLite permission ledger with authenticated-host-only grant/revoke *contract*, exact artifact SHA-256 identity binding, per-resource selected scope, expiration, server-side deny by default, audit of grants/revocations, and synchronous authorization before service adapter execution. The only assumed default is plugin-owned private storage/database, and even there the host adapter must **independently verify ownership**. No core DB raw handles, environment/secret access, external network or unrelated plugin data are exposed by this API.
3. Tests verify isolation between plugins and artifact versions, read vs edit/delete, masked/opaque vs full identities, file read vs network upload, disabled grants, revoked access, invalid scope, tool collisions, unknown privileges, and permission changes at updates.

**Important:** this is a permission-policy implementation, NOT yet an end-to-end enforceable sandbox. The core cannot safely execute arbitrary ZIP Python code until an external process/container sandbox blocks raw host filesystem, network, SQLite, credentials and direct access to broker internals. A plugin that imports the broker class in the same process would undermine the security boundary. Do **not** make this runtime-accessible to arbitrary plugin code.

## Design rules

- An installation manifest lists **requested** capabilities, never grants. The installer/host must bind approval to the exact known artifact digest and authenticated human/approved policy. Plugins must not call `grant_by_host`, `revoke_by_host` or construct their own trusted `PluginIdentity`.
- A worker's authenticated transport identity, plugin digest, enabled state and user/owner/project ACLs must be attached by the **trusted supervisor**, not supplied in a plugin-authored JSON RPC body.
- Actual service adapters must use `PermissionDecision` to enforce account/project/resource ACLs before exposing data. A generic `all_authorized` grant does **not** override the caller's authority or permit unfiltered SQL/table reads.
- Metadata-only email identity grants do not permit full addresses; sending mail is a distinct capability that goes through the authorized mail service.
- Per-plugin file and DB access is by **host-verified ownership** only, never raw filesystem mounts. Future brokered Stored Files and SQLite adapters should issue scoped file/row handles.
- Network is off unless separately granted and enforced by a broker/firewall; merely consulting an in-process Python object cannot block arbitrary sockets.
- A plugin's WebGUI sidebar entry is UI contribution, not access to cookies/DOM/core pages. A tool name is a declaration, not permission to invoke the core's existing tool set.
- A plugin update is not automatically authorized. Added permission and changed descriptor need review; removed grants must be revoked. Existing rights can only be transferred to another digest by a **trusted update controller** after matching and human/policy approval, with no silent privilege expansion.
- No plugin ever receives normal "raw core SQLite" permission, master secrets, arbitrary host filesystem writes, Docker socket or right to approve its own permissions.

## Illustrative manifest document (parsed only)

```json
{
  "id": "com.postmaster.linkedin",
  "name": "LinkedIn publisher",
  "version": "1.0.0",
  "plugin_api": 1,
  "permissions": [
    {
      "service": "network.http",
      "operation": "request",
      "required": true,
      "purpose": "Publish an approved post through the external API"
    }
  ],
  "mcp_tools": [
    {
      "name": "com_postmaster_linkedin__preview",
      "description": "Preview a proposed post"
    }
  ],
  "webgui": [
    {
      "route": "/dashboard/plugins/com.postmaster.linkedin/home",
      "label": "LinkedIn"
    }
  ]
}
```

Actual `plugin.yaml` support is **future** work: parsing YAML safely, signed distribution, ZIP inspection, dynamic runtime lifecycle, MCP registry, executor and WebGUI route isolation are not included here.

## Missing security and architecture gates

- Genuine process/container isolation of untrusted ZIPs (especially with single-YAML Portainer deployment), including mandatory network and filesystem enforcement, resource quotas and no shared Unix sockets.
- Authenticated IPC/RPC supervisor; no untrusted access to host-side grant ledger, secret broker, data sources or arbitrary service handler invocation.
- Human-in-the-loop, non-forgeable single-use approval tokens for install/update/grant; a boolean API flag is a **host-internal precondition**, not sufficient confirmation by itself.
- Stable permission registry schemas and first-party adapters for knowledge, FileStore, mail, structured tables, tracking and tasks, including selectors and field-level redaction.
- Plugin-specific SQLite storage and file brokers with safe path canonicalization; sandbox and symlink protection.
- Permission-change diff for *scope expansion*, not merely added operation names, plus immutable artifact identity and publisher trust change detection.
- Audit with minimal sensitive details, expiration, revocation of active jobs, and retention.
- No runtime wiring, no installable ZIP or official marketplace yet; no live deployment changes.

This PR must stay **draft** until the policy contract is reviewed and tested. It may be safely developed separately from the other v10 draft PRs (#131 migration, #134 OCI prototype), while the current v9 beta remains untouched.
