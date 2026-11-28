# External Access security audit (issue #101)

Postmaster is **provider-neutral**. Cloudflare Access is one possible external protection layer. These instructions also apply to identity-aware reverse proxies, tunnels and gateways. The public repository must not contain domain names, account identifiers, policy IDs or private deployment details.

## Settings UI and limits

The **Settings → Access audit** page provides two deliberately distinct operations, independent of the chosen provider:

1. **Preview access matrix** remains a network-free planning form: operators enter an optional hostname, select a provider and declare intended public callbacks. It does not save settings, change policy or fetch URLs.
2. **Run audit (GET checks)**, activated **only by an explicit button click**, makes bounded browser-origin GET requests on the **current HTTPS WebUI hostname only**. The optional hostname must match the browser's actual hostname; an arbitrary entered hostname is never fetched. A blank hostname defaults to the current hostname.

The browser checks each of nine fixed route families twice: **without credentials** (`fetch(credentials: "omit")`, excluding Cloudflare Access cookies and auth headers) and **with the browser's existing same-origin session** (`fetch(credentials: "same-origin")`). All requests use a 4-second limit, `redirect: "manual"`, `cache: "no-store"`, and `referrerPolicy: "no-referrer"`. No login redirects are followed or body bytes read. The `/t/c/*` family uses a **cryptographically random, installation-generated 256-bit `/t/c/{private-audit-token}` capability** that returns HTTP `204` plus `X-Postmaster-Audit-Probe: tc-v1`. It is created on the installation, stored privately on the persistent volume with owner-only file permissions, and reused across restarts. The token is not hardcoded in GitHub, YAML, environment variables, globally served JavaScript or downloaded reports, and is disclosed only inside the protected Settings fragment. It does not read tracking databases, update click/open statistics, reference recipients or access files; it does not redirect. All *other* tokenized endpoints use deliberately invalid placeholders, never recipient tokens, signed file URLs or real tracking capabilities. This can create ordinary gateway/origin HTTP access logs, but does not intentionally generate recipient open/click events. No POST, email send, file download or state-changing request is performed. The server does not become an SSRF-capable scanner and the feature needs no Cloudflare tokens, server-side HTTP client, new YAML settings or network allowlist.

Every row shows **Anonymous** and **With session** evidence. A strong origin marker on an anonymous successful protected-route response indicates **origin reached without Access credentials** and must be investigated. If the anonymous request redirects or is denied and the authenticated counterpart reaches Postmaster, the page reports **Likely authentication gate**, never an independently confirmed Cloudflare policy. A browser `opaqueredirect` response does not expose the redirect destination or status. HTTP 401/403 can come from the origin as well as the edge, and HTTP 404/405/410 with an invalid bearer token cannot prove that valid public traffic works. A 200 without an origin marker might be a login page. For `/t/c/*` specifically, an anonymous `204` with the exact synthetic marker confirms that the dedicated non-tracking probe handler is publicly reachable through this hostname; this does **not** assert that arbitrary real tracked links or files work, nor that the origin cannot be reached elsewhere. Thus a browser-only audit **cannot claim a universal pass**. It does not test logged-out sessions on different devices or networks, direct origin bypass, Cloudflare account policy configuration, genuine valid tracked file deliveries, authorized MCP service-token behavior or safe mutating operations.

Use **Download JSON report** to save a local, client-side report with fixed probe paths, status/kind, expected policy and cautious assessment. It contains no cookies, Access tokens, signed URLs, redirect targets or response bodies. The hostname may still identify your deployment; inspect it before sharing publicly. Results are ephemeral, are not stored by Postmaster, and never change Cloudflare policies.

The panel also displays a bounded **Runtime HTTP route inventory** collected from the registered app routes (including mounted subroutes when inspectable). This is an inventory, not a proof of coverage or access enforcement. New external integrations and alternate hostnames still need separate inspection.

An Access application screenshot or a green browser probe does **not** establish that the origin is inaccessible directly. A complete issue #101 audit still requires independent anonymous, authorized, safe-mutating and origin-reachability checks on the operator's own deployment.

## Recommended route matrix

| Route family | Function | Recommendation |
| --- | --- | --- |
| / and /dashboard/* | WebGUI, Mail, Files, previews, uploads, downloads, settings and diagnostics | Access required |
| /mcp* and actual MCP/SSE/stream paths | MCP control plane | Access required, with legitimate MCP identity/service token supported |
| /health* if exposed | Health and diagnostics | Access required by issue #101; preserve internal monitoring |
| /files/{file_id} | Legacy signed file handoff | Access required; **modern tracked file downloads do not depend on it** |
| /t/c/{token} | Tracked links, tracked Stored File downloads and public ResourceLinks | Public **when intentionally enabled** |
| /t/c/{private-audit-token} | Per-installation private synthetic 204 response (GET/HEAD) | Public only when the random capability is known; no tracking event |
| /track/open/{token}.gif | Pixel-based open tracking | Optional public exception; blocking can disable recipient open tracking |
| /t/i/{token} and /t/i/{token}/{delivery_token} | Hosted email images/open beacon | Optional public exception; blocking can disable external images and affect open tracking |
| /api/amp/* | AMP-for-Email callbacks | Optional public exception; blocking may break AMP functionality |
| Other routes, static assets, internal webhooks and provider extensions | Runtime-specific | Require Access unless explicitly reviewed |

**Issue #101 originally requested only /t/c/* as an Access exception.** This posture can be adopted, but it conflicts with publicly usable open pixels, hosted email images and AMP callbacks unless another authorized delivery mechanism exists. Postmaster does **not** silently widen the exception. Operators make an informed decision for each optional feature. Public bearer URLs must continue to enforce token validation, access scope and safe response policies.

### Why /files/* can stay protected

FileStore bytes and metadata are managed through authenticated WebGUI/MCP interfaces. The historical signed /files/{file_id} endpoint is maintained for backward compatibility, but current tracked-file handoffs under /t/c/* resolve opaque capabilities in the database and deliver canonical bytes **directly**, with no redirect to /files/*. Stored File delivery validates exact file incarnation (file_id, SHA-256, created_at), expiry and revocation before serving bytes. Generic tracked Stored File links use the same terminal-download behavior.

See [FILE_HANDOFF](FILE_HANDOFF.md), [STORED_FILE_DELIVERY](STORED_FILE_DELIVERY.md) and [GENERIC_TRACKED_LINKS](GENERIC_TRACKED_LINKS.md).

## Cloudflare Access example (manual configuration only)

1. Create a protected self-hosted Access application for the public hostname, without a restrictive path. Limit the **Allow** policy to legitimate administrators, and plan for properly scoped MCP service-token access where used.
2. Create a separate narrowly path-scoped application or equivalent rule for /t/c/* if external tracked recipients need public access. Use an intentional **Bypass** only for that route family.
3. Decide separately whether to expose /track/open/*, /t/i/* and /api/amp/*. Never expand bypasses automatically or to resolve an unrelated error.
4. Check Cloudflare application hostname/path precedence and overlapping scopes. Shared Access policies can affect other applications, so do not change a shared policy without examining its full impact.
5. Audit the complete ingress chain: public hostname → Tunnel → reverse proxy → Postmaster. Access protecting an external hostname does not protect a bypass via a second hostname, origin IP, local proxy or published port.
6. Keep credentials, signed URLs, live tracking tokens, file capabilities and Access AUD JWTs out of public issue comments and screenshots.

## Using the browser-run audit

1. Open Postmaster through its **public HTTPS hostname**, with your normal authorized administrative browser session.
2. Navigate to **Settings → Access audit**. If you enter a hostname, use exactly the hostname in the address bar (no scheme, port or path); or leave the field blank.
3. Select the access provider and mark any deliberate public exceptions. Initially only `/t/c/*` is selected. For open tracking pixels, hosted email images and AMP callbacks, mark exceptions **only if that is the actual intended policy**, not merely to silence an audit warning.
4. Click **Run audit (GET checks)**. The browser makes up to 18 bounded safe GET requests against this exact origin. If the hostname differs, if the page is not HTTPS, or if another run is already active, no audit starts.
5. Compare **Anonymous** and **With session** in the Result column. Investigate `Origin exposed without credentials` immediately for expected protected routes; `Likely authentication gate` is a useful hint but not final certification. For `/t/c/*`, the explicit **Synthetic public link probe confirmed** verdict is based on a `204` plus the dedicated Postmaster response header, never a tracked click. Other public callbacks with invalid bearer tokens may still report `Public access not established`.
6. Click **Download JSON report** and review the result locally; share only sanitized results.
7. Perform the remaining manual checks below, including independent external anonymous requests. To verify *real* tracked-link delivery (separately from the synthetic no-tracking probe), use a disposable valid capability you own and have explicitly authorized; that real test can generate a legitimate tracking event and is **not** part of the automatic audit.

The same-domain browser strategy is intentional. It prevents a WebUI operator from triggering arbitrary outbound requests from the Postmaster server. Results may depend on browser networking, Cloudflare policies, logged-in state, or an intervening service worker; treat errors/timeouts as **inconclusive**, not evidence of protection.

## Acceptance checklist for an actual deployment

- Inventory the **runtime's effective** HTTP routes, not only a static list, and map each to host/path Access rules.
- For each path, record anonymously observed GET/HEAD and mutating POST behavior without Access cookies and tokens. A 404/405 returned by Postmaster itself does not prove that Access blocked the route.
- Verify authenticated browser behavior and authorized MCP clients (including service-token use where applicable).
- Probe deliberately configured alternate hostnames and direct origin paths **only in networks the operator controls**, and confirm the protected surfaces cannot be accessed by bypassing Access.
- Verify the installation-private `/t/c/{private-audit-token}` capability produces a `204` with `X-Postmaster-Audit-Probe: tc-v1` without credentials or changes to analytics counters. A separate operator-authorized disposable tracked link is needed only when testing actual tracking/file delivery. Never conflate the synthetic 204 with a real tracked click.
- Test optional mail callbacks with controlled email clients and record any functional limitations caused by Access policy.

**Issue #101 can be closed only with live access tests and origin evidence.** The WebUI checklist and this document are planning aids, not a passed security audit. No production Access policies, Cloudflare Workers, Portainer single-YAML or Python dependencies are changed by the feature.

## Active optional callbacks (v9.8.10)

These remain functional, not dead code:

- `/track/open/{token}.gif` serves the standard transparent GIF and records an open for a valid delivery token. It intentionally responds with a GIF `200` even for unknown tokens to avoid disclosing token validity.
- `/t/i/{token}` and `/t/i/{token}/{delivery_token}` serve Postmaster-hosted stored-file images, with valid per-recipient tokens allowing open tracking on GET. Protecting them behind Access can prevent recipients from seeing inline images even when tracking is disabled.
- `/api/amp/status?token=...` provides the AMP-for-Email status callback when a sender account has AMP enabled and a valid AMP delivery token is supplied. The generic `/api/amp/*` family has one registered status callback, not an unrestricted API; other `/api/amp/...` paths may 404 by design.

These are optional capabilities. Operators may protect their public paths at the cost of disabling external functionality. No beta release should silently change edge policies.

### Confidentiality of synthetic test capabilities

The synthetic capability is a **private URL**, not a link-tracking record. Every installation has an independently generated 256-bit random token. The regular `/t/c/{token}` route is reused without registering an additional fixed route, so the public repository and the runtime route inventory expose no fingerprintable test URL. The audit token appears only in the Access-protected Settings fragment, not the globally served script or exported JSON. Because reverse-proxy access logs can record the URL when an administrator runs an audit, protect those logs as confidential. If the token must be rotated, replace the private persistent token file during controlled maintenance and restart the instance; previous synthetic URLs cease to match. Disclosure of the test token alone cannot create tracking events or serve data: its handler only replies HTTP 204 with no body.
