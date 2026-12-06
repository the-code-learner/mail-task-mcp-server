# Postmaster MCP v10 OSS — Signed WIT grant review and progressive discovery

**Draft-only Core permission review model stacked on PR #183.** No production WebGUI or MCP route; no grant mutation, no automatic approval, no network requests and no plugin-accessible administrative API.

## Goal

The new bounded WIT v2 can combine up to eight declared Core service imports within one signed WASM invocation. A future human permission dialog must explain those imports **before installation**, give a comprehensible list of exact selected resources and separate external network destinations, and show how an upgrade changes requested privileges. The agent should discover *relevant service names* without receiving user resource IDs or being misled into thinking that discovery itself grants access.

`CoreSignedWitPermissionReviewer` creates an immutable, human-reviewable proposal from:

1. An **already Ed25519-verified** external package, including pinned publisher key and canonical WIT digest. The signer may request a service but cannot add it to the Core's approved capabilities.
2. An existing host-controlled service registry; each signed declaration must match the service, operation, capability and numeric bounds registered by trusted Core code.
3. One of the three **explicitly reviewed** signed development contracts: contacts-only v1, contacts+provider v1 or bounded 3-slot v2. Arbitrary manifest signing does not make an operation grantable.
4. An authenticated administrative Core principal and its tenant, an exact proposed installation generation, and **host-chosen** `selected_resources` matching every signed slot. Neither a plugin-supplied URL nor a wildcard scope is accepted.
5. The trusted Core HTTPS destination policy for a typed provider read. The separate `network.http.request` grant is always shown in addition to the WIT `provider.read_scalar` grant and is restricted to that selected reviewed destination, with visibility `none`.

A preview is **not** a new Android-style permissions broker and issues no `PermissionDecision`, user session, lease, token or grant. It is an approval **proposal** to be displayed by a future WebUI. Only the existing Core Permission Broker may record an actual user approval after independently verifying the user's authenticated action.

## Human review contract

Each required grant is represented as one explicit row with slot, service, operation, capability, `selected` scope, exact resource ID, visibility (`full` for scalar reads and `none` for network permission), and risk. The returned human view explicitly states `grants_issued=false`, `requires_explicit_approval=true`, and `requires_reapproval=true` on **all** selected grants.

For example, the reviewed three-slot WIT v2 manifest produces four separately approvable requirements:

| WIT slot | Capability | Visibility | Why |
|---|---|---|---|
| 0 | `contacts.list_full` | `full` | Read engagement from explicitly selected Core contact |
| 1 | `contacts.priority_view` | `full` | Read priority from explicitly selected Core contact |
| 2 | `provider.read_scalar` | `full` | Receive one bounded Boolean from approved provider service |
| 2, separate dependency | `network.http.request` | `none` | Core-only outbound HTTPS GET to the approved selected destination |

The preview uses actual reviewer-selected resource identifiers for **administrator display only**. It does not show URL paths, API token values, HTTP headers, provider JSON, privileged socket data or actor sessions. Those stay in trusted Core host internals.

## Signed upgrade permission diff

When an existing pinned, active signed WIT contract is provided, the reviewer verifies it belongs to the **same tenant, plugin ID and installation ID** and has a strictly earlier generation. The old selected resources must be supplied by the authenticated host; comparing capability strings without the resources would incorrectly treat different contacts or destinations as the same permission.

For each desired `(capability,resource,visibility)` triple, the reviewer classifies:

- `retained_needs_reapproval`: previously approved capability/resource shape is unchanged, but the **new signed generation still needs a fresh grant**.
- `new_needs_approval`: new capability, changed resource or changed visibility.
- Removed grants are shown separately and are never automatically carried into the new generation.

The preview SHA256 fingerprint is domain-separated and binds the tenant, administrator, plugin, installation, new WASM SHA, Ed25519 publisher key ID, new WIT manifest SHA, generation, old WIT digest/generation, each selected resource and the **exact approved HTTPS origin/path/method/authentication mode**. This fingerprint is an *integrity/UX comparison value*, not an approval token or password.

The reviewer retains a host-only pointer to the actual Core HTTPS destination object: replacing or retiring that destination invalidates the plan **even if a replacement uses the same destination resource ID**. Publisher key revocation, unregistered services or retirement of the original WIT contract also invalidates the review.

## Agent-facing progressive discovery

`agent_summary_by_host(...,may_discover=host_acl)` checks an independent caller/plugin discovery policy, then returns only the registered capability names, signed contract version and status `requires_explicit_user_approval`.

It never returns selected contact IDs, destination IDs, external URLs/paths, signer key fingerprints, token values, WIT invocation receipts or credential metadata. This is compatible with the earlier `ToolCatalog` search/describe/invoke architecture: a future MCP adapter can search concise capability names and describe details on demand, while retaining independent invocation-time ACL and Core permission checks. Discoverability cannot ever substitute for `grant_by_host`.

## Tests and operational boundaries

`test_v10_signed_wit_permission_review.py` generates real ephemeral Ed25519 publisher keys and verifies canonical signed v1/v2 metadata. It tests a four-row human preview, stable digest, independent network dependency, full reapproval after signed upgrade, resource-change diffs, refusal of unauthenticated/cross-tenant users, unapproved destinations, publisher revocation, changed Core HTTPS policy and safe agent discovery without IDs. It verifies that no Core scoped grants or WIT session leases are created by viewing a preview.

The module is **not wired into existing production authentication, MCP/WebGUI or Portainer**. Future integration must derive `host_authenticated`, `host_is_administrator` and `may_discover` from trusted Core auth state (never request JSON), and reconfirm a current signed package/selected scope at the *actual* permission approval transaction. A preview digest is never sufficient authorization.

No release, merge, database migration or deployment is included.
