# Postmaster MCP v10 OSS — Host-owned typed external API WIT service bridge

**Stacked development-only draft after PR #179.** This does not install a new WIT import in the Rust Runner, connect an actual third-party provider, modify an existing MCP tool or expose a generic HTTP API to guests.

## Purpose

The earlier Core HTTPS work provided:
- Host-approved exact HTTPS origins/paths/methods, public IP DNS pinning and verified TLS;
- A short-lived session/actor ACL and separately approved selected `network.http.request` grant for the signed plugin generation;
- Optional encrypted Bearer credentials, rate/concurrency gates and a strict total network deadline.

However, raw external JSON must **not** automatically cross the WIT boundary into an LLM/plugin. This change introduces a Core-only **typed provider read adapter** for the already-developed `CoreInvocationServiceRegistry` (which supports bounded integer `0..7` imports into the current fixed Component Model demo).

Host code registers a concrete `CoreTypedProviderDefinition` with:
- A `CoreServiceDefinition` using the single explicitly allowlisted `provider.read_scalar` WIT permission (one separately approved WIT service capability).
- A host-reviewed destination identifier, e.g. `linkedin_api`, resolved **per tenant** through the existing Core HTTPS destination registry. The destination must be a static `GET` endpoint (no POST or remote changes from a WIT read).
- A fixed `CoreJsonScalarProjection` mapping only a trusted JSON path to **boolean**, strict `0..7` integer, or an exact closed 1–8-value string enum. This map, field selection and numeric range are never guest-supplied.

The host registration cannot proceed without an explicitly chosen strict Core HTTP network deadline, an approved Core quota gate, and the same session/authority/scoped broker as the WIT service registry.

The Permission Broker deliberately recognizes **only** `provider.read_scalar` for this new Core surface, with a selected resource and `visibility=full`; it does not accept arbitrary provider operation strings, all-resource grants or plugin-selected network methods. This narrow first step preserves the deny-by-default capability catalog while leaving room for separately reviewed typed operations later.

## Independent permission approvals on every invocation

A typed external provider requires **both**:

1. The already-established Core WIT service permission, e.g. `provider.read_scalar`, with `selected` resource and `visibility=full`. The Core-issued `CoreInvocationContext` pins the actor's original session, exact signed artifact/generation, resource, ACL and original grant row. The guest sees only an opaque invocation ID and the resulting scalar.
2. An independently approved Core `network.http.request` grant with `selected` exact destination and `visibility=none`. Opening the second plan uses the *same trusted caller, same tenant, same signed artifact and generation, and the original Core-host session ID* from the first invocation's authority ticket. A plugin cannot construct a different session, destination, verb or Bearer credential.

The Core snapshots the **original** network grant (not a fresh one minted after revocation), then executes one authorized bounded GET with DNS pinning, TLS, optional Core credential, strict network deadline and reserved quota slot. Raw response JSON remains inside trusted Core Python. Only one scalar can be returned through `CoreServiceRead`; strings, JSON records, secrets, URLs and token/receipt objects are not serialized into the WIT reply.

On final Core proposal acceptance, the registry rechecks the **original WIT grant** and the bridge rechecks the **original HTTP grant** under their respective existing broker transactions. If either is revoked, the actor session expires, the signed generation is disabled or the HTTPS destination changes, finalization is denied. Retrying or replaying the guest import does not rerun HTTP: the existing invocation lease is single-use.

## Tests

`tests/test_v10_core_typed_provider_wit.py` checks:
- No external DNS/TCP when either WIT or network grant is missing;
- Successful two-grant Core invocation yields only boolean/int/enum scalar, not raw JSON/provider secrets;
- Original HTTP or WIT grant revocation **after the remote read but before final proposal** denies acceptance;
- Actor session revocation and retired destination denial;
- POST endpoint cannot masquerade as a read-only provider service, and a guest cannot submit a URL, method, headers or request body;
- Repeated guest import, invalid/unbounded JSON types, forbidden administrator registration, missing quota/deadline, and absence from the existing production entrypoints.

The dedicated CI also reruns the previous signed WIT registry, scoped permissions, strict DNS deadline and pinned-HTTPS security regressions. Provider responses are synthetic in these tests; actual TLS, certificate/SNI and withheld-header behavior are separately verified by PRs #175 and #179.

## Deliberate integration boundary

The current Rust Runner still implements a **fixed** small Component Model demo. It does **not** expose a dynamic `provider.read_scalar` WIT guest import or permit arbitrary external provider traffic. The new bridge is a **Core-side adapter** for host-owned typed service registrations, which can later be wired to the reviewed WIT host interface through a separate signed-component ABI change and permission approval.

Real provider integrations will require consent UX, OAuth/KMS, provider API contracts and sanitized business-domain output schemas. A read-only adapter does not authorize POST/message sending. The future WIT surface should be granular per operation; never add a generic `http.request(url,headers,body)` import or let a plugin choose its own network grant.

The full Core invocation context and HTTP response remain host-only, even though `CoreServiceRead` holds an internal receipt for exact original-grant revocation fencing. No closed-source product functionality is introduced.
