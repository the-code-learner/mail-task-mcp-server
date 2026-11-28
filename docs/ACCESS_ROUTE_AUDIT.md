# External Access security audit (issue #101)

Postmaster is **provider-neutral**. Cloudflare Access is one possible external protection layer. These instructions also apply to identity-aware reverse proxies, tunnels and gateways. The public repository must not contain domain names, account identifiers, policy IDs or private deployment details.

## Settings UI and limits

The **Settings → Access audit** page is a read-only planning interface. Operators can enter an optional public hostname, select their access provider and declare which narrow routes they intend to expose publicly. The page generates a per-route checklist, but reports **Not tested** for every actual result. It performs **no DNS, HTTP, Cloudflare API or origin probes**, writes **no configuration**, stores **no credentials** and changes **no Access policies**. Inputs are temporary GET URL fields; do not enter secrets.

An Access application screenshot does not establish that an origin is inaccessible directly. A complete audit requires operator-run anonymous and authenticated requests on their own deployment, plus origin reachability verification.

## Recommended route matrix

| Route family | Function | Recommendation |
| --- | --- | --- |
| / and /dashboard/* | WebGUI, Mail, Files, previews, uploads, downloads, settings and diagnostics | Access required |
| /mcp* and actual MCP/SSE/stream paths | MCP control plane | Access required, with legitimate MCP identity/service token supported |
| /health* if exposed | Health and diagnostics | Access required by issue #101; preserve internal monitoring |
| /files/{file_id} | Legacy signed file handoff | Access required; **modern tracked file downloads do not depend on it** |
| /t/c/{token} | Tracked links, tracked Stored File downloads and public ResourceLinks | Public **when intentionally enabled** |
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

## Acceptance checklist for an actual deployment

- Inventory the **runtime's effective** HTTP routes, not only a static list, and map each to host/path Access rules.
- For each path, record anonymously observed GET/HEAD and mutating POST behavior without Access cookies and tokens. A 404/405 returned by Postmaster itself does not prove that Access blocked the route.
- Verify authenticated browser behavior and authorized MCP clients (including service-token use where applicable).
- Probe deliberately configured alternate hostnames and direct origin paths **only in networks the operator controls**, and confirm the protected surfaces cannot be accessed by bypassing Access.
- Use an operator-authorized disposable valid /t/c/* tracked link to verify real public delivery and tracking. An invalid token's 404 does not prove that legitimate downloads work.
- Test optional mail callbacks with controlled email clients and record any functional limitations caused by Access policy.

**Issue #101 can be closed only with live access tests and origin evidence.** The WebUI checklist and this document are planning aids, not a passed security audit. No production Access policies, Cloudflare Workers, Portainer single-YAML or Python dependencies are changed by the feature.
