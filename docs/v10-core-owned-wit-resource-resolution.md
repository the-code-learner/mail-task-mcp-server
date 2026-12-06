# Postmaster MCP v10 OSS — Host-selected WIT resources grounded in REAL Core-owned catalogs

**Opt-in development-only Core resource resolver stacked on PR #200.** No production v9 MCP/mail/WebGUI/Portainer integration and no merge or release.

## From syntactic/host-allowlisted IDs to a real Core domain lookup

The HMAC signed selected-resource inventory in PR #199 accepts a host-owned `resource_may_be_selected(tenant,capability,resource_id)` callback. This is intentionally a Core *trust boundary*, not an untrusted plugin or browser callback. Earlier integration tests supplied an explicit bounded host allowlist, which was useful to exercise the permission lifecycle but did not check actual Core-owned contact rows.

`CoreWitHostResourceResolver` supplies a concrete **Core-only resource catalog resolver** whose bound method `may_select_by_host` can be injected directly as this callback. It accepts actual Core-owned dev `ContactStore`, original `CoreEgressPolicyPlanner` and the shared original Core `PermissionBroker`. All three must be paired to the **same broker** or construction fails.

For signed WIT scalar services:

- `contacts.list_full`, `contacts.priority_view` and `contacts.list_masked` resolve only through a parameterized, tenant-scoped **`SELECT 1` existence check** on the original Core development `ContactStore` SQLite table. Contact data, email, engagement, priority and message content are not read by this selector, only existence of the exact authorized Core resource.
- `provider.read_scalar` resolves only from the original **host-registered** tenant-specific `CoreEgressPolicyPlanner` destination registry, and only if a validated `CoreHttpsDestination` still allows **HTTPS GET**. No guest/browser URL parsing, arbitrary network access, DNS lookup, provider token or remote provider request.
- All unsupported capabilities, direct network writes, arbitrary paths/URLs, wildcard resource identifiers, malformed tenants, nonexistent contacts, resources from another tenant and unavailable SQLite sources deny. `network.http.request` is never directly grantable by this source resolver; it remains a **derived, separately approved** owner permission enforced by the existing signed WIT reviewer and the original broker.

This uses the **real Core-owned SQLite CRM test vertical slice** already in v10, not a string allowlist. It is still a development-only synthetic contact store rather than the deployed Postmaster address book. A production integration must use the authoritative Core contacts/files/provider catalogs, preserving the same tenant/resource/capability protocol and no-content-exposure policy.

## Live existence and owner consent

A host administrator can now confirm resource selections only if the selected contact actually exists in the tenant's Core-owned domain and the provider destination was approved by the host. A valid Ed25519 publisher signing key or a syntactically valid `contact_404` identifier is insufficient.

The persisted signed resource inventory additionally implements `assert_live_resources_by_host(plan)`. Reconstructing signed plans for the owner browser rechecks every signed WIT import against the **current original Core catalog**, so a previously selected contact that was deleted or transferred into another tenant stops appearing as grantable. The original owner consent flow checks this live source **before** its original broker `BEGIN IMMEDIATE` fence on staging, viewing a consent, final confirmation and listing owner-visible requirements. A previously staged request cannot grant access after the actual contact record is removed.

**Lock ordering matters:** real Core contact-domain mutations may themselves acquire the broker grant fence (`contact-domain -> broker`). To avoid an inversion/deadlock, these cross-resource presence checks run **outside the broker SQLite writer transaction**. This is a safe preflight, not a single atomic transaction across two separate Core databases. The domain service's actual Rust/Wasmtime WIT invocation and final authority/grant fence still perform their own live exact contact and revision checks. Already dispatched data cannot be clawed back.

A tenant-B contact row cannot be selected by a tenant-A admin even if its string is known, and an HTTPS destination approved for one tenant never becomes available to another tenant.

## Real acceptance tests

`tests/test_v10_core_wit_resource_resolver.py` combines genuine Ed25519 signed four-slot host-reviewed WIT, a verified RSA-signed Cloudflare Access JWT through both actual WSGI admin+owner pages, the real v10 Core `ContactStore` SQLite (actual rows for two tenant groups), the original `CoreEgressPolicyPlanner`, original session, admin-reviewed HMAC selection and actual scoped owner grant broker.

It verifies that:

- Three independent contact scalar capabilities select only an **existing contact in the correct tenant**, not a contact from another project group.
- Provider scalar GET resolves only from the registered tenant-scoped Core egress destination; unsupported network operations, wildcard/URL and unknown resources deny.
- Host admin WebUI preview and separately confirmed persisted selection plus five owner WebUI consents succeed **using actual Core contact rows**, with no automatic grants from publisher or host selection.
- An absent or cross-tenant contact cannot be selected via the signed admin HTML form.
- Deletion/transfer of the real contact row after admin approval invalidates later owner listing and prevents a pending owner approval from committing.
- Retirement of a previously approved HTTPS provider destination prevents fresh selected-resource reviews.
- Mismatched original Core broker, missing underlying contact database table and non-available resource resolver fail closed.
- The source selector returns only true/false, creates no network connections and exposes neither contact engagement data nor provider bearer credentials.

The dedicated CI reruns earlier JWT signed admin/owner WebUI, HMAC selected-inventory and original owner-grant regressions.

## Remaining production work

This PR is an **actual source-backed development slice**; it does not pretend the synthetic `crm_fixture_contacts` table is the actual deployed Postmaster directory. Production needs a host-only adapter to the real Postmaster contact, files and external provider catalogs with independently audited ownership policy. No plugin receives a direct SQL handle, bearer secret, raw URL or arbitrary outbound HTTP permission by virtue of the resource check.

The separate Core broker DB still lacks an independently durable remote monotonic anti-rollback witness. The publisher review database can use the #193 external witness interface, but that does not automatically protect this separate selected-resource inventory. Never treat a local HMAC alone as proof against a complete authenticated snapshot rollback.

No merge, release or Portainer rollout occurs.
