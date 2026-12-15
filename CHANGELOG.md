# Changelog

Postmaster MCP follows Semantic Versioning for stable releases. Every stable release should update `VERSION`, this changelog, and publish an immutable Git tag/release named `vX.Y.Z`.

## 10.0.0-beta.1 — unreleased candidate

**Not a published release or a deployable service.** This section records
the intended beta version on the isolated v10 integration line. The v9
release feed and running installations must remain unchanged (#130, #133).
Legacy VERSION remains major 9 until the actual deployment transition.

- Separate V10_CANDIDATE_VERSION and actual OCI config version label are checked together
  with the original archive/source digest. The image remains explicitly
  PREPRODUCTION-NOT-DEPLOYABLE, network-disabled and cutover-denied.
- The canonical v10 work includes the original Python/Rust/WIT runtime,
  synthetic first-install/upgrade and rollback tests, signed private
  distribution and an isolated offline review lab.
- Release still requires a genuine operator-admitted deployment runtime,
  immutable signed distribution, and a reviewed usable single Portainer
  YAML with verified volume mapping and external deployment control.
- No v10 GitHub Release in the legacy v9 feed. No automatic v9 upgrade.

## 9.8.11-beta.2 - 2026-12-04

### Native email Stored File links (#120 / PR #121)
- `send_email`, `reply_email`, `follow_up_email` and their three draft variants accept `file_id` (original Stored File identifier) plus optional `link_text`. Agents do not need to construct a `postmaster-file:` HTML anchor manually; the original schema remains supported.
- When `link_text` is absent, Postmaster inserts the **actual recipient-specific HTTPS tracked download URL** as the clickable text only after generating that delivery's link. A custom label is HTML-escaped. The same correct per-recipient link and label is included in the sanitized archived Sent copy. Draft references are resolved at send time, not during draft creation.
- Outbound HTML validation returns a machine-readable correction code, concrete `file_id`/`link_text` examples and guidance when a generic `create_tracked_file_link` URL is mistakenly used as an email-native file link; it explicitly rejects plaintext/tracking-off workarounds as advice, without introducing a general ban on ordinary plaintext URLs.
- Native Stored File download links retain their existing per-recipient accounting. Every actual HTTP request is still recorded as an unfiltered raw tracking event; no synthetic downloads occur during composition.

### Additional query-time evidence for email opens (#119 / PR #122)
- Adds `open_origin_inference` to authenticated open-event queries and private tracking views. Separates fetch-origin hypotheses (Google image proxy, explicit Apple MPP candidate, enterprise proxy, scanner, rapid automated requests, direct client candidate or unknown) from evidence of human involvement.
- Uses locally available per-delivery timing, client/fingerprint, stored source IP/ASN/provider telemetry, cross-recipient bursts, repeated fetches and recorded click correlation; includes evidence/rule IDs, missing-data indicators and clear uncertainty. No external IP lookup is performed. A delayed Google proxy fetch is **not** by itself proof of a human open, and Private Relay/ordinary CDN ASN values are not treated as confirmed Apple Mail MPP.
- Existing MCP v1 event classes are retained for compatibility; the new interpretation is additive and query-time. Existing raw events, counters, retention, history and click data are not altered.
- This is an **initial technical increment**, not final acceptance of #119: calibrated precision/recall, refreshed authoritative provider CIDR evidence and labelled Apple MPP/Google/Outlook/controlled-recipient validation still require further work. Issue #119 remains open.

### Safety and release validation
- Feature PR #121 passed 804 tests; the combined #122 merge passed 813 regression tests, including no-request-until-real-click Stored File fixtures. Final release-commit CI is separately required before beta publication.
- No edits to the canonical Portainer YAML, Cloudflare Access rules, dependencies or running instances. Beta tags are immutable and existing stable v9.8.10 is unchanged. The separate investigation of unsolicited multi-link requests (#114) remains open.

## 9.8.11-beta.1 - 2026-12-01

### Safe email URL inspection, tracking privacy and Full HTML navigation (#116)
- Fix WebGUI message opening failures such as `ValueError: Invalid IPv6 URL` when an attachment label contains square brackets. Distinguish filenames from visible domains, preserve valid bracketed IPv6 addresses, and handle malformed URLs and redirect targets without aborting the message inventory. Invalid resources are excluded from passive fetches.
- If URL diagnostics fail unexpectedly, preserve the locally sanitized Safe Email reader without enabling Full HTML or URL reveal.
- Hide original URLs in the legacy Inbox Recent tracking activity overlay and Sent tracking details, including URL-bearing diagnostic text. This is additional preventive hardening for #114, not confirmation of the original unsolicited-request cause. Raw tracking records, request counting and KPIs remain unchanged.
- Open explicit external links from the Full HTML reader in separate ordinary browser tabs, with `noopener noreferrer` and no referrer. Preserve in-document fragment navigation and prevent sender-controlled target, ping, download and attribution attributes. The email iframe retains its restrictions on scripts, forms and top-level navigation. Explicit navigation contacts the destination directly in the browser, not through the passive-resource Privacy Proxy.
- Eleven new regression tests, including a real Chrome click against a local-only HTTP fixture, passed with all 790 tests on feature PR #116. Publication requires successful CI for the exact release commit.
- No changes to the canonical Portainer YAML, dependencies, Cloudflare configuration, persistent data or running installations.

## 9.8.10 - 2026-11-28

### Stable promotion of v9.8.10-beta.14
- Promotes the fully integrated v9.8.10-beta.14 mainline application to the official **stable** update channel. This is a release-metadata-only promotion: the application source code and deployment topology are unchanged from the tested beta.
- Includes the v9.8.10 beta-series WebGUI, Mail, Tracking, Files, Settings and release-management improvements, including the beta.14 safe-by-default hiding of tracked URLs and explicit CSRF-protected URL reveals.
- The beta.14 privacy hardening reduces exposure of tracked URLs to browser-side scanners, but the exact source of historical unsolicited multi-link requests **has not been established**. No definitive remediation claim is made. Continue monitoring; normal public link-request recording, tracking history and KPI definitions remain unchanged.
- Preserves one canonical Portainer `postmaster-mcp.yml` without edits, existing persistent data, prior immutable beta tags and the existing stable/beta update-selection and explicit runtime-activation workflow.
- Stable publication is gated on successful v9 runtime regression tests for the exact merged main commit and publishes immutable `v9.8.10` as a non-prerelease GitHub Release. Running installations are not switched automatically by this source promotion.

## 9.8.10-beta.14 - 2026-11-28

### WebGUI tracked-URL privacy hardening (P2, PR #112)
- The authenticated Mail WebGUI now **hides full HTTP(S), common schemeless and relative tracked URLs by default**, including ordinary Safe Email text/HTML, plain snippets in Inbox/Sent rows, email subjects and technical diagnostics (raw URL, source fragments, anchors, redirects, reasons and evidence). Existing Safe Email sanitization still removes navigable links and active resources.
- **Reveal original URLs (explicit)** in the selected email reader requires a fresh CSRF-verified POST for an existing, enabled account, exact cached mailbox and UID. The response is a separate no-cache/no-script, non-clickable plain-text URL list. No public tracking endpoint is fetched, no email is sent, no Stored File is downloaded, and the original MIME/metadata remains intact.
- Tracking event details no longer render outbound destinations as external anchors or literal URLs. The **Tracked URLs & files** manager masks destinations and removes real tracked-link URLs from HTML field values; an explicit CSRF-verified **Reveal URL** action provides a separate plain-text display for the exact selected owner/project/link ID. Tracked URLs are not fetched or clicked when merely visiting Tracking.
- These controls reduce accidental URL disclosure to DOM-reading browser extensions and background link scanners. **They do not establish the cause** of previously recorded multi-link bursts; user-agent/IP similarity alone cannot certify internal preview activity. Original analytics events and recipient engagement metrics are **not reclassified, removed or modified**.
- Historical forensic checks and regression tests cover redaction, never exposing tokens on default dashboard fragments, opt-in read-only reveal, CSRF/scope validation, and independent historical tracking preservation. **779 v9 tests passed** on feature PR #112; release PR and final main commit require separate full CI.
- The WebGUI email list remains **cache-first**; if an email is present on IMAP but not listed, operators must sync its actual provider folder before filtering. No silent IMAP download of unopened email bodies is introduced.
- No changes to Cloudflare Access/Workers, tracking link format, Stored File handoffs, Portainer YAML, running installations or provider account credentials. Updates still require explicit administrator approval.

## 9.8.10-beta.13 - 2026-11-28

### Short changelog preview in WebGUI update approval (#110)
- **Settings → Versions & updates** now displays a compact "What's new" section directly inside the existing version-change confirmation popup, before the explicit approval checkbox. The selected release's heading and up to three key changes are visible without leaving Postmaster.
- Release notes are retrieved only for the **exact published GitHub release tag** selected by the current authenticated preview, including stable/beta changes and manual exact-version pinning. A dedicated "Read full release notes on GitHub" link opens the official release page in a new tab. The snippet covers the selected release only, not every intermediate version when skipping updates.
- Notes are treated as untrusted plain text, safely escaped and length-bounded. GitHub requests use a validated repository/tag, a strict size and time limit, an in-process cache and a background worker thread so the WebGUI remains responsive. Missing or unavailable notes are clearly labeled rather than replaced with invented changes.
- The feature is presentation-only: server-side pending preview, expiration, CSRF, second-step explicit consent and matching execute action are unchanged. Full-page no-JavaScript confirmation also displays the same brief notes and maintains the previous confirmation controls.
- Adds regression tests for exact-tag release validation, Markdown extraction, HTML injection resistance, offline fallback, caching, nonblocking fetch and no changes to update authorization. **768 v9 tests passed** on feature PR #110; the release PR and final main commit require their own full CI.
- Public tracking endpoints, /t/c private test capabilities, Cloudflare policies, Portainer YAML, existing mail/file/task data, and running deployments are unchanged. Users must explicitly approve an update from the WebGUI.

## 9.8.10-beta.12 - 2026-11-28

### Installation-private non-tracking /t/c/* security audit probe (#101)
- Adds a **non-tracking test capability** to the existing `/t/c/{token}` route for Settings → Access audit. Unlike the first proposed implementation, there is **no publicly known fixed audit URL**. Every installation generates its own random **256-bit token** via `secrets.token_urlsafe(32)` on first startup and securely reuses it across restarts, storing it in a `0600` owner-only private file alongside the persistent email analytics database. Neither token nor URL is baked into source code, GitHub, YAML or environment settings.
- The original tracking route is wrapped **in place**, without registering a separate public/static route and without changing how legitimate links, clicks, and Stored File downloads work. Only the exact installation-secret token returns **HTTP 204 with X-Postmaster-Audit-Probe: tc-v1**, no content and no redirect, analytics store access, event, recipient, campaign or file. Arbitrary other tokens proceed to the original tracking handler unchanged.
- The secret test URL is supplied only to the authenticated Settings audit HTML fragment, **not** to the public/global JavaScript bundle or downloadable JSON report. Browser tests still use their current public HTTPS origin, credential-free and authenticated GET comparisons, no automatic scanning, no redirects, no real tokens for other callback families.
- Secure file handling refuses symlinks, wrong ownership, group/world-readable modes or malformed values. If a private audit token cannot be prepared, only the synthetic audit is disabled; the core Mail, MCP and live tracking routes remain available.
- Adds regression coverage for unique installation identities, token durability across restarts and shared-volume workers, exact existing route preservation, no tracking-side effects, token redaction and private file modes. **758 v9 tests passed** on functional PR #108; the release PR and exact main commit require separate green CI.
- Documents that `/api/amp/status`, `/track/open/{token}.gif`, and `/t/i/*` are still implemented, optional email callbacks, and that restricting Access exceptions can impact AMP, open tracking and hosted inline images. No Cloudflare Access/Worker, Portainer YAML or installed instance changes.
- The synthetic 204 proves public routing to a single non-tracking endpoint; it **does not certify** the entire Access policy, access via other hostnames/origin ports or the functionality of genuine tracked links. Issue #101 stays open pending live operator validation.

## 9.8.10-beta.11 - 2026-11-28

### Executable browser Access audit and runtime route inventory (issue #101)
- Extends **Settings → Access audit** with an explicit **Run audit (GET checks)** button. Nine fixed, non-mutating route-family probes are executed from the administrator's browser against the **current HTTPS origin only**. An optional hostname in the UI must equal the current hostname; arbitrary operator-supplied URLs are never fetched and the Postmaster backend does not become an SSRF scanner.
- Tests every route family twice: first without any cookies or authorization (`fetch(credentials: "omit")`), then with the current browser session (`fetch(credentials: "same-origin")`). A four-second timeout per request, concurrency limits, `redirect: "manual"`, cache bypass, referrer suppression and immediate response-stream cancellation prevent redirect chasing or downloading message/file content.
- Uses guaranteed invalid placeholder IDs in `/t/c/*`, `/track/open/*`, `/t/i/*`, `/api/amp/*` and the legacy `/files/*` probes. No genuine recipient open/click is intentionally recorded, no email is sent, and no state-changing HTTP method or Access policy update is issued. Ordinary origin/edge request logs can still record the audit probes.
- Displays **Anonymous** and **With session** statuses per route and conservative diagnostic summaries. An anonymous successful origin response carrying a Postmaster marker triggers an exposure warning. A redirect, HTTP 401/403 or invalid-token 404/405 **does not prove** that Cloudflare Access is correctly configured or that valid public downloads function. Real external Access policies, authorized MCP clients and direct origin/alternate host exposure still need deployment-owner checks.
- Adds a bounded inventory of actual Starlette/ASGI runtime routes and mounted paths with their registered methods, alongside a client-only **Download JSON report** control that never exports authentication cookies, real bearer links, response bodies or redirect destinations.
- Updates `docs/ACCESS_ROUTE_AUDIT.md` with a deployment-neutral setup and audit procedure, interpreting ambiguous results and requiring manual independent tests before issue #101 can be certified/closed. Provider, hostname and desired optional public callbacks remain operator-provided; no installation-specific data is embedded in the public repo.
- Adds eight regression tests covering fixed probe allowlists, browser credential boundaries, HTTPS/same-host checks, non-certification, JSON reporting, runtime route inventory, escaping and opt-in UI, plus existing preview tests. The functional PR #106 passed **752 v9 regression tests**; the release PR and final main commit require independent green CI.
- No changes to Cloudflare Access/Workers, tracking authorization, Portainer YAML, deployed instances, MCP tool count or external runtime dependencies. Installing the beta requires the normal explicit update confirmation.

## 9.8.10-beta.10 - 2026-11-28

### Mail folder sidebar and safe draft discard/delete corrections (#100 follow-up)
- Fixes the beta.9 discrepancy where provider IMAP folders were present in the hidden mailbox catalog but absent from the four-item hardcoded sidebar. The desktop navigation and mobile folder menu now synchronize against the authenticated cached IMAP LIST catalog, including real Trash/Deleted Items, provider-specific and custom folders. Escapes untrusted folder names and retains the existing lazy mailbox navigation and selected-folder highlighting. Nonexistent special folders are hidden after discovery.
- Explicit **Refresh folders** triggers an authenticated CSRF-protected IMAP LIST discovery for the selected account, updating the folder catalog without fetching message bodies or silently synchronizing all folders. It is especially useful when a new folder was created after the last IMAP sync.
- Recognizes common nested IMAP special folder names such as INBOX.Trash, INBOX.Drafts, and slash-separated provider folders even if SPECIAL-USE flags are absent. Existing configured account folder names and provider flags retain priority.
- Adds **Discard** to the shared HTML/AMP visual/code composer, alongside Send/Save draft. Discard requires browser confirmation and abandons the unsaved composition without SMTP delivery, IMAP APPEND, or deleting a previously saved draft.
- Adds **Delete saved draft** when viewing a selected cached Drafts message, with a separate confirmation and a CSRF-verified POST that moves only that message's IMAP UID into an existing discovered Trash folder. No arbitrary mailbox message or entire draft collection can be removed by this action. The source MIME and remote-resource cache entry are evicted only after the IMAP move succeeds; if the provider has no recognized Trash, deletion is blocked with an explanation rather than permanently expunging anything.
- Adds regression tests for desktop/mobile navigation, provider folder naming and HTML escaping, explicit folder discovery, sender/account and Drafts-role boundaries, deletion confirmation, IMAP move failure, targeted local cache eviction, and composer discard. All **744 v9 regression tests** passed in the functional PR; release commit requires its own green full CI.
- Preserves existing single-trunk release policy and Portainer YAML, email account data, Cloudflare Access/Worker settings, Privacy Proxy, 134 MCP commands, outgoing send/approval behavior and installed instances. Publication does not automatically restart Postmaster.

## 9.8.10-beta.9 - 2026-11-28

### WebGUI Mail thread unification, IMAP folders and read-only Access audit (#100 / #101)
- Forward, Reply and Reply All now open the same Compose visual/code HTML/AMP editor and Stored Files picker used by new messages; the source account is fixed to the selected message, with original subject and a readable quote prefilled. Forward subject stays editable, and the original MIME attachments can be included explicitly alongside selected Stored Files. Send and Save draft still use the existing CSRF-protected compose endpoint and outbound controls.
- Reply and Reply All are available from Sent. Sent actions use the existing threaded follow-up operation so replies target the original visible To/Cc participants instead of the account's own From, retaining Message-ID threading and filtering known sender identities. Bcc is never copied from a sent message. Inbox Reply All retains To/Cc recipient normalization.
- Mail folder navigation now includes every real IMAP mailbox returned by the provider rather than hiding unclassified folders. Junk/Spam and Trash/Deleted names remain distinguishable, including provider-specific names. In All accounts, arbitrary role=other folders are matched by their actual names instead of silently mixing different folders.
- Settings adds a provider-neutral **Access audit** tab. Operators can enter an optional hostname and declare intended public callback paths to preview a route/policy matrix, with guided verification instructions. No secrets, runtime access-policy mutations, Cloudflare API/DNS/HTTP probes, or saved deployment configuration are involved. Every actual access test remains explicitly marked **Not tested**.
- New docs/ACCESS_ROUTE_AUDIT.md documents the recommended protected control plane, /t/c/* as the required public tracked-file/click path, and optional open-pixel, hosted-image and AMP callback exceptions. Historical signed /files/* does **not** need a public Access bypass for current tracked downloads.
- Issue #101 is **not certified or closed** by this read-only planning UI: effective host/path Access policy, external unauthenticated access and direct-origin bypass checks require deployment-owner testing. All Cloudflare policies, Workers and Portainer YAML remain unchanged.
- Adds issue-specific regression tests and makes historical IMAP fixture tests independent of the current date. The functional PR passed all 735 v9 regression tests and mandatory CI controls. Publication does not restart or update running Postmaster installations.

## 9.8.10-beta.8 - 2026-11-20

### Full HTML remote content diagnostic fix (issue #97)
- Fixes the uninformative `MailBridgeError`/zero-network response when an explicitly authorized Full HTML fetch cannot prepare the message body. A confirmed pre-proxy failure is now `message_load_failed` with an actionable retry hint and a truthful zero-request count; an unexpected later pipeline error reports its request count as unknown rather than inventing zero.
- Exposes bounded, sanitized failure classifications for each passive resource by ordinal index (no original URLs, pixel tokens, credentials or mail contents), alongside counters for genuine fetches, cached failures, CSS nested resources and High Noise decoys. Separates origin HTTP statuses, timeouts/network errors, Worker failures, DNS/SSRF denials, MIME/size and policy restrictions.
- Detects how many requested passive resources are Postmaster's own tracking images without treating those origins as automatically blocked. Existing signed/public-DNS, anti-SSRF, action-link and redirect safety gates remain enforced; no bypass or automatic remote fetch is introduced.
- The Cloudflare Privacy Proxy Worker source now emits only allowlisted failure codes, distinguishing public origin transport failure from timeout and SSRF. An already-deployed Worker must be reconciled explicitly through its existing authenticated provisioning flow to receive this Worker-side improvement. A successful Worker `/health` response does not imply all `/fetch` requests succeed.
- Adds end-to-end regressions for a self-hosted `/track/open/*.gif` resource with High Noise enabled, negative cache/cache-only reads, explicit refresh and recovery, origin HTTP 403, Worker HTTP 422, and pre-proxy IMAP/cache errors. All 724 runtime tests passed on the feature PR.
- The observed external proxy/origin cause of issue #97 cannot be conclusively identified without running the updated diagnostics against the affected installation. This release makes blocked or failed fetches actionable; it does not claim that the live pixel will necessarily load.
- Existing MCP tool count, owner/account privacy boundaries, tracking permissions, mail sending, stored files, deployment YAML and Python dependencies are unchanged. Release publication does not restart or update running installations.

## 9.8.10-beta.7 - 2026-11-15

### Rich HTML/AMP compose editor and Postmaster-hosted tracked images
- Extends the Inbox compose toolbar with seven email-safe system font families (Arial, Verdana, Georgia, Tahoma, Trebuchet MS, Times New Roman and Courier New), fallback CSS, selectable 10–32 px sizes, headings, alignment, numbered lists, colors, highlighting, tables, links, undo/redo and formatting removal.
- Keeps a single Visual/Code composer and the original plain/HTML/AMP MIME inputs. Visual editing preserves strictly allowlisted inline CSS and protects complex HTML or interactive AMP source from destructive round trips. Advanced AMP code helpers add carousel, accordion, selector, form and basic structure checks; a successful structure check is **not** full AMP validation.
- HTML and AMP **Image** now upload PNG, JPEG, GIF and WebP raster files into Postmaster's existing owner/project-scoped Files store through CSRF-protected multipart POST. The same upload action remains available in both Visual and Code. AMP carousels use previously uploaded Postmaster images, not external demo URLs. Existing attachment selection remains explicit and off by default.
- Uploaded raster images are served over HTTPS by immutable exact-incarnation Stored File capability URLs. File deletion, invalid/forged tokens, non-raster media and replaced file incarnations fail closed. No external image retrieval, separate CDN, additional volume or new dependency is required.
- When **open tracking is enabled**, the first Postmaster image in each delivered HTML/AMP alternative is individualized for its recipient and becomes the open beacon **instead of** a redundant tracking pixel. Other images render untracked. HTML/AMP alternatives without a hosted image retain their existing pixel fallback; tracking-disabled images remain untracked. GET requests record `hosted_image` open events, while HEAD, untracked image fetches and inactive capabilities do not.
- Retains tracking consent, sent-copy sanitization, idempotency, recipient privacy and existing reporting semantics. Image requests may be performed by mail proxies, security scanners or prefetchers; they are **not proof of human reading**.
- New browser and end-to-end tests cover formatting, source preservation, file upload, MIME filtering, exact-file validity, tracking-on/off, AMP behavior, pixel fallback and existing attachment safeguards. The complete v9 runtime test workflow passed on the feature-PR head; release candidate still requires its own full CI on `main`.
- Uses the existing single `main` trunk, leaving `postmaster-mcp.yml`, `requirements.txt`, MCP command count and running production instances unchanged. Beta publication and runtime activation are separate, explicitly controlled steps.

## 9.8.10-beta.6 - 2026-11-15

### Safer, clearer update confirmation popup
- Replaces the browser-default standalone confirmation screen for Stable/Beta updates and exact-version pinning with an accessible **dark in-dashboard modal**. Current version and requested release are shown prominently with a clear warning that applying the selected version restarts Postmaster.
- The confirmation explicitly displays its server-side expiration and diagnostic build/selector information in an optional technical-details section; it offers a distinct Cancel link, close control, backdrop/Escape dismissal, tab-focus trapping and keyboard-accessible consent checkbox.
- The restart action remains an **independent, explicit, CSRF-verified form POST**. The pending preview ID is only correlation metadata; the existing backend consumes and checks the server-side pending preview before any restart. The submit button stays disabled in the popup until the user checks the explicit approval box. No update/restart is triggered by opening the popup.
- A direct HTTP POST without JavaScript remains a fully functional, styled confirmation page. Fixes its Content Security Policy to allow only page-local CSS while blocking inline scripts and cross-origin forms, removing the white, unstyled fallback displayed in previous versions.
- The runtime restart progress page and its exact-version health check, 15-second minimum delay and no-duplicate-update guarantees remain unchanged.
- New regression coverage validates modal fragment rendering, current/target display, no-JS fallback/CSP, escaping of metadata, cancellation controls and the separate approval boundary.
- Built and released exclusively through the single `main` trunk. Existing functionality, MCP tools, storage, tasks and Portainer YAML are unchanged.

## 9.8.10-beta.5 - 2026-11-15

### Files upload drawer and Chrome-compatible in-browser previews
- Fixes the Files **Upload file** action displaying only the translucent overlay: the legacy dashboard auto-collapsible wrapper no longer captures the modern upload panel. Upload now opens as an explicit standalone accessible sidebar with a close button, backdrop dismiss and Escape support. The multipart form retains file, owner/project, description, tags and CSRF fields.
- Restores **PDF previews in Chrome** with its built-in PDF viewer: only the PDF iframe and PDF response avoid the sandbox restrictions that block native PDF rendering. PDF remains served authenticated with inline Content-Disposition, same-origin frame-ancestors policy, no-store, nosniff and no-referrer headers.
- Replaces the white/blank text iframe with a dark-theme readable text viewer built using DOM textContent, not executable HTML. JSON is pretty-printed where valid. Text, CSS, HTML-as-inert-text and XML remain safe and never require downloading.
- Adds media-specific image, audio and video preview surfaces and a visible fallback for unsupported or failed previews. Opening another file cancels a pending text fetch and clears prior media; an explicit Download and open-in-new-tab alternative remain available.
- Adds **read-only DOCX text preview** by extracting plain paragraph text from bounded Office Open XML using the Python standard library, without executing macros, downloading files or calling external services. Invalid/oversized DOCX files remain download-only; full document pagination/layout is not reproduced.
- Prevents duplicate upload accordions and restores upload overlay positioning under both full-page and fragment routes. Adds regressions for upload wrapper, PDF security headers, text/XSS, DOCX extraction and zip-bomb bounds, file scope, controls and existing previews.
- Includes all `9.8.10-beta.4` and stable `9.8.9` functionality; ships through the same `main` trunk. No changes to MCP contracts, stored files or Portainer YAML.

## 9.8.10-beta.4 - 2026-11-15

### Files manager redesign: preview first, without downloading
- Replaces the older crowded Small-file store cards/table with a compact, responsive file-manager page inspired by mainstream cloud drives, with readable filenames, type icons, project scopes, human-readable sizes, local search across names/tags/descriptions, sorting and list/grid views.
- **Preview is the primary file action.** Clicking a filename or row opens an in-page details drawer with an inline authenticated preview for supported PDFs, images, text, JSON, XML and supported audio/video formats. The existing preview endpoint remains accessible in a separate tab, so the user does not need to download a file to inspect it. Unsupported/unsafe formats show metadata and an explicit preview-unavailable message rather than attempting to execute content.
- The download action is clearly separate and explicit. Other actions, including Copy file ID and CSRF-protected Delete with confirmation, are grouped into a secondary menu. Old v9.7 behavior that turned the entire file row into a download link no longer applies to the new manager.
- File upload is available in a focused, dismissible side drawer with bounded fields, preserving owner/project, description and tags, file-size limits and the original authenticated upload route.
- Keeps safe inline MIME allowlisting, inert text rendering of HTML/XML/JSON, CSP sandbox protection, no-store/no-sniff response headers, project filtering, legacy CRUD endpoints and all 134 existing MCP commands. File bytes never leave the existing file store pathways.
- Adds regression tests covering authenticated inline previews, separate download links, supported and unsupported MIME types, scoped file inventories, escaping of untrusted filenames and descriptions, upload/delete contracts and dynamic lazy-fragment UI controls.
- Integrated on the single `main` trunk after full runtime CI. No data migrations, changes to tracking/task behavior, or Portainer single-YAML modifications.

## 9.8.10-beta.3 - 2026-11-15

### Cleaner calendar outside-month backlog
- Calendar → **Tasks outside this month** lists only non-completed tasks; completed tasks in other months no longer repeat as a very long history below the calendar.
- Completed jobs remain visible, faded and selectable on their original scheduled month in the monthly calendar. The Calendar show/hide completed control, weekly view and all existing MCP job/history fields continue unchanged.
- The out-of-month section is hidden entirely when no unfinished jobs need listing. Tasks that are not completed, including undated jobs, remain accessible.
- Adds regression tests for excluding outside-month completions, preserving them within their original month, retaining unfinished jobs, and hiding an empty outside section.
- UI-only change on the single `main` trunk. No change to existing task data, scheduling, automatic email sends, or Portainer YAML.

## 9.8.10-beta.2 - 2026-11-15

### Retrocompatible task scheduling/completion timestamps
- Adds two **nullable** persistent scheduler fields: `scheduled_for_utc` (original planned execution) and `completed_at_utc` (recorded completion time). The existing `next_run_utc` remains unchanged, including `NULL` for finished one-time jobs.
- An additive SQLite migration automatically introduces the fields on existing `/data/scheduler.db` databases without deleting or rewriting job identities, statuses, payloads, last-run timestamps, or execution history. Migrates recoverable original one-shot due dates from first recorded scheduling events or legacy `schedule_value`; recovers actual completed timestamps only from explicit completion history. Unknown dates remain `NULL` rather than being fabricated.
- All newly created passive jobs and one-time autonomous email sends preserve their original scheduled UTC date; manual completions and successful scheduled-email sends record their actual completion time separately.
- The monthly and weekly calendars place completed events on the original scheduled day when known, retaining faded project colours and displaying the actual completion clock time when recorded. Legacy rows without a recoverable planned date retain the former last-run visual fallback.
- Changes are backward compatible with existing task MCP operations and UI; no existing field has been removed, and no extra autonomous task type is enabled.
- Regression suite covers migration from the original jobs table schema, migration reruns, real at-most-once simulated scheduled email transitions and prior calendar fallbacks.
- Builds entirely from merged `main` under the single-trunk beta release policy. No changes to the Portainer single-YAML deployment.

## 9.8.10-beta.1 - 2026-11-15

### Historical completed tasks visible in the calendar
- Monthly and weekly task calendars now show completed jobs by default, with faded/desaturated project colors, a checkmark, a Completed label and clickable task details.
- Completed one-time jobs are placed on the day/time of their recorded last execution (`last_run_utc`), not the cleared `next_run_utc`; when last-run data is unavailable, the last recorded update is used as an approximate fallback.
- The Calendar offers a show/hide completed toggle. The Agenda view preserves its existing hide-completed default.
- Changes are display-only: no scheduler data, existing task records, or historical execution dates are rewritten.
- Adds regression tests for monthly and weekly completed-task rendering, timezone conversion, visibility toggles and existing Agenda behavior.
- Aligns the release workflows with the single-trunk policy: betas are published only from a green `main` commit; Stable workflow skips beta VERSION values.
- All application features of v9.8.9 Stable remain present. Portainer YAML unchanged.

## 9.8.9 - 2026-11-15

### Stable release — consolidated and verified 9.8.9 beta series
- Promotes the validated `v9.8.9-beta.19` application code to the stable 9.8.9 channel, including fixes and features accumulated through beta.1–beta.19. This is a source release, not an automatic production deployment.
- **Autonomous scheduled email:** one-time email scheduling from the Inbox composer or existing MCP `send_email(send_at=..., schedule_timezone=...)`; persistent scheduler tasks and a lifecycle-managed worker. Only explicitly authorized `scheduled_email_send` executes autonomously, without a second confirmation at the due time. All other tasks remain passive.
- **Safety:** atomic claim and at-most-once SMTP attempt, idempotent scheduling, cancellation/pause while pending, recipient/suppression checks and sender identity pinning. An interrupted or ambiguous SMTP outcome is never retried automatically. Tracking-off consent, when required, is obtained when scheduling. Scheduled attachments require immutable snapshots and are not yet available; stored-file links can be included in email bodies.
- **Tracking Overview:** self-hosted interactive vector world map with zoom-adaptive, class-coloured markers, nearby-point selection, detailed classification reuse, and explicit country-level fallback for uncertain GeoIP coordinates. Period/account filtering and received-mail aggregate statistics fixes retained.
- **Settings:** exact Stable/Beta version pinning, channel controls, account administration and update flows. Additional tracking and GeoIP improvements from the beta series are retained.
- Tested: the full runtime regression suite passed for beta.19; a live scheduled email was successfully dispatched autonomously and observed in the recipient mailbox on 2026-11-15. Stable candidate requires its own CI before merge.
- Maintains the existing Portainer single-YAML deployment unchanged. No automatic update or restart of running instances is performed by publishing this release.

## 9.8.9-beta.19 - 2026-11-15

### Explicitly authorized autonomous one-time scheduled email sending
- Adds **Schedule send** with a local date/time to the Inbox compose editor; retains immediate Send and Save draft.
- The existing MCP **send_email** command accepts optional `send_at` and `schedule_timezone`; a scheduled call authorizes one exact future message and queues it without sending immediately or increasing the MCP tool count.
- Schedules are persisted as a dedicated `scheduled_email_send` action in the existing task manager's SQLite registry. An application-lifespan worker processes only this action; reminders, generic email metadata tasks and every other legacy task remain passive.
- A SQLite immediate transaction atomically claims each due send before SMTP. Duplicate compose submissions with the same key reuse the job; no automatic retries follow unknown SMTP outcomes or worker crashes (potentially interrupted sends stay marked `sending` for review).
- Source account, recipients, subject and body are frozen at schedule time. Suppressed recipients and sender policy are checked before queueing and before sending. The existing fresh tracking-OFF approval boundary applies when scheduling, not at dispatch.
- Jobs remain visible in Tasks and can be paused/resumed while unsent, or cancelled before claim. Authorized messages cannot be rewritten by the generic task editor or marked complete without SMTP.
- The beta release is gated on the complete runtime regression suite for the exact branch commit.
- Supports new-message scheduling only. Stored-file attachments are deliberately rejected until immutable attachment snapshotting is available; persistent file links in the body are supported. No Portainer YAML changes.

## 9.8.9-beta.18 - 2026-11-15

### Rich tracking classification and country-level map fallback
- Uses the tracking provider classification for clicks and the existing detailed open-classification rules for tracked opens. Google image-proxy requests more than 60 seconds after delivery remain identified as likely human via proxy, without presenting a proxy location as the recipient.
- Retrieves matching sent timestamps in one bounded local query when needed; no external API or location lookup is performed.
- Keeps coherent, valid observed GeoIP positions. If country coordinates are inconsistent or absent, uses a country-level representative position from a bundled Natural Earth public-domain dataset, with deterministic small category/event-type offsets.
- Preserves markers rather than discarding BE/NL proxy events because their provider coordinates appear in the United States. Discloses which points were approximately placed by country and counts truly unlocated records separately.
- Keeps the beta.17 zoom-scaled markers, overlaps chooser and all previous beta features, tests and guarded version pinning.
- Regression tests cover stable country placement, inconsistent BE/US coordinates, missing-country behavior and the detailed human-via-proxy timing classification.
- Portainer single-YAML deployment unchanged.

## 9.8.9-beta.17 - 2026-11-14

### Refinements to self-hosted geographical tracking map
- Compensates the SVG marker radii as the world viewBox zooms so that geographic points remain legible but no longer grow into oversized bubbles. Reset restores the original radii.
- Reduces marker stroke and opacity for dense activity regions; supplies explicit stable category colours to avoid unintended theme overrides.
- When markers overlap in the rendered viewport, shows an accessible selection list of nearby locations instead of losing the hidden markers to the one on top.
- Uses text-only DOM APIs for map details and overlap choices to avoid injecting tracking metadata as HTML.
- Preserves existing period, account, owner/project and event filters, privacy policy, self-hosted geography, exact-version pin selector and v9.8.9-beta.16 behaviour.
- Adds regression tests covering adaptive marker scaling, category styles and safe overlap selection.
- Adds locally bundled Natural Earth country bounding boxes for conservative GeoIP consistency checking: a `BE` record with coordinates in the United States is excluded from the map as unreliable, not moved to Belgium. Unknown/unresolved locations are counted separately.
- Adds explicit tests for plausible Belgium coordinates and contradictory Belgium/United States coordinates.
- No changes to the original Portainer single-YAML deployment.

## 9.8.9-beta.16 - 2026-11-14

### Restore exact Stable/Beta release pinning in Settings
- Restores an exact-version drop-down under Settings → Versions & updates, listing verified published Stable releases and eligible Beta releases in the chosen update channel.
- Supports explicit pinning and downgrades to any listed release via the existing CSRF-protected, server-side pending preview and second explicit confirmation before restart.
- The 30-second release catalog refresh retains a selected tag if it remains eligible; stale, missing, or channel-forbidden targets are rejected before preview.
- Retains the two latest-version update cards, the full v9.8.9-beta.15 world map and received-mail fixes, and the original single-YAML Portainer deployment unchanged.
- Adds regression tests for stable-only channel exclusion, available release selection, and live refresh preservation.

## 9.8.9-beta.15 - 2026-11-14

### Beta: self-hosted geographical tracking overview
- Adds a locally bundled Natural Earth vector world map to Tracking Overview, without third-party map tiles, geolocation lookups or external dependencies.
- Uses the existing persisted GeoIP latitude/longitude and conservative opening/click classifications, with four categories: likely human, proxy/provider, scanner/bot and unknown; no observed email fetch is asserted to prove human reading.
- Adds coloured location markers, approximate position grouping, category filters, zoom, pan and click/keyboard-accessible details compatible with dynamically loaded Tracking fragments.
- Reuses existing account, owner/project, event and statistics-period filters; the view is a bounded event sample and reports events without coordinates rather than inventing their location.
- Reduces displayed coordinates to approximately 0.1 degree; map marker data does not expose raw IP addresses, recipient email addresses or user agents.
- Preserves all v9.8.9-beta.14 received-mail cache and heatmap fixes, the stable Portainer YAML and the existing account policies.
- Adds privacy, classification, coordinate-validation and Overview regression tests.
- Beta publication is gated on successful v9 runtime tests for the exact candidate commit and uses the existing beta release workflow.

## 9.8.9-beta.14 - 2026-11-14

### Beta: restore received-mail heatmap and statistics for All accounts
- Fixes a regression in the Tracking Overview that showed **When emails are received** as a blank grid with **Select one email account** whenever the global filter was **All accounts**.
- Aggregates received-mail dates from the **existing synchronized mailbox caches** of all enabled email accounts. Mailboxes are identified by their actual **received** role, so differing provider Inbox names work; sent messages and disabled accounts are excluded.
- The combined received-mail metric and hourly/day heatmap now respect the selected statistics period, without starting IMAP sessions or silently choosing a default account.
- Explicit selection of a single email account preserves the existing per-account live Inbox sample behavior.
- Displays a clear cache-scoped note, and caps read-only sampled messages at 20,000 with a disclosure if exceeded. No unseen or uncached email is counted.
- Tests cover enabled/disabled accounts, different Inbox provider names, overlapping UIDs, exclusion of Sent, selected-account filtering, period windows and full Tracking rendering.
- Beta-only, Stable main v9.8.8, canonical Portainer YAML, persistent mail records and MCP tools unchanged.

## 9.8.9-beta.13 - 2026-11-14

### Beta: reliable Tracking period feedback and correct GeoIP availability
- Tracking statistics can take seconds to aggregate from multiple sources. Switching between 24 hours, 7 days, 28 days, 90 days or a custom date range now immediately displays a visible **Loading [period] statistics…** state, with a spinner, accessible status and clear pending period indicator.
- The previous report stays visible until the new fragment has loaded; rapid successive selections cancel outdated requests. Failed tracking loads preserve working controls and show a **Retry** button instead of replacing the dashboard with an error fragment.
- The global fragment loader retains explicit forced reloads for period links and custom-date GET submissions; selection becomes authoritative only when the requested report is returned.
- GeoIP availability messaging now distinguishes **required free City + ASN** databases from the separate **optional paid ISP** database. If City and ASN are working, it reports them as active and describes optional ISP as additional enrichment rather than falsely claiming all local databases are unavailable.
- Partial City/ASN installs receive a specific missing-required-database message; absent free databases retain a clear installation recommendation in Settings.
- Regression tests check period links preserve account/owner filters, async in-flight behavior, error retry, and all four local GeoIP availability combinations.
- Prerelease only; stable v9.8.8, existing Portainer YAML, user data and 134 MCP tools unchanged.

## 9.8.9-beta.12 - 2026-11-14

### Beta: health-aware return following version changes
- The branded update screen now waits at least **15 seconds** rather than redirecting unconditionally after ten seconds.
- Afterwards, it polls the authenticated, no-cache `GET /dashboard/versions/status` endpoint every three seconds and redirects to Dashboard Settings only when the **actual running version equals the approved target version**. HTTP availability from an old release does not count as success.
- During a container restart or slow download, the update screen remains visible and reports that Postmaster is restarting. A persistent manual Dashboard link remains available.
- Bounded per-request timeout, no-store credentials-aware GET, and no duplicate version-change POST. In the no-JavaScript case the user is offered a manual link rather than a premature timed meta refresh.
- Adds regression checks for 15-second minimum, exact build matching, no-cache polling, abort handling and removal of unconditional redirects.
- Beta-only changes, without modifying Stable v9.8.8, Portainer YAML, persistent volumes or MCP tools.

## 9.8.9-beta.11 - 2026-11-14

### Beta: MaxMind GeoLite2 download authentication and actionable error diagnostics
- Fixes the GeoIP database downloader's overzealous redirect handler: the MaxMind HTTP Basic authorization header is retained only for redirects between explicitly approved official MaxMind download hosts, while it is removed before following the signed Cloudflare R2 storage URL. Unauthorized hosts are still rejected.
- Download failures now distinguish GeoLite2-City vs GeoLite2-ASN and report the HTTP status with **the failing stage** (MaxMind account/database permissions versus Cloudflare R2 transfer), rather than incorrectly assuming all HTTP 401/403 responses mean a bad key.
- Safely extracts known machine-readable MaxMind error codes such as `PERMISSION_REQUIRED` when present. Never displays raw error bodies, signed redirect query strings, Account IDs, license keys, Authorization headers or remote responses in the UI.
- Messages distinguish authorization failures from database permission/subscription, rate limits, service interruptions and signed-link/network filtering.
- Regression tests cover preserving MaxMind auth over official HTTPS redirects, removing it on R2, rejecting unapproved redirects, 401/403/404/429/503 diagnostics and never exposing signed tokens or secrets.
- Account ID and license key are still supplied only in the explicitly confirmed Settings → GeoIP action, never persisted. Existing City/ASN databases are protected by atomic validation.
- Existing beta.10 single-account IMAP Refresh remains available. Beta only; Stable v9.8.8, Portainer YAML, persistent volumes and MCP tool schemas are unchanged.

## 9.8.9-beta.10 - 2026-11-14

### Beta: visible IMAP Refresh for a selected email account
- For a **specific email account** selected in the global header, the Inbox, Sent, Drafts, Spam and Trash message-list headers now expose a prominent **Refresh mail** button. This submits the existing server-side CSRF-verified `/dashboard/inbox/refresh` action to synchronize the requested mailbox from IMAP, then returns to its updated message list.
- The original sync form is moved from the legacy header into the message list toolbar, never duplicated; the account ID, exact provider mailbox and CSRF field stay intact.
- The button displays **Syncing…** and disables repeat submissions while the request is in progress. No background IMAP sync is initiated when navigating between folders.
- **All accounts** remains a read-only combined cached view with no implicit mass-IMAP sync. Selecting a particular account reveals the refresh action.
- Tests exercise the final two-pane renderer and the exact sync form for Inbox, Sent, Drafts, Spam and Trash, alongside unchanged All accounts behavior.
- Beta only. Stable main, canonical Portainer YAML, mail data and MCP tool schemas remain unchanged.

## 9.8.9-beta.9 - 2026-11-14

### Beta: install GeoLite2 City and ASN directly in WebUI Settings
- New **Settings → GeoIP databases** tab shows City, ASN and paid optional ISP availability and provides a protected **Download / update GeoIP databases** action.
- An administrator supplies their own MaxMind Account ID and license key after accepting the license terms. MaxMind requires credentials even for free GeoLite2; the license key is used for the explicit HTTPS request only and is never saved to local databases, the repository, log files or a URL.
- Installs free GeoLite2-City and GeoLite2-ASN into their fixed configured MMDB paths in the persistent /data volume without changing Portainer YAML, installing system packages or restarting the container.
- Secure downloader enforces fixed HTTPS MaxMind/official object-storage hosts, strips credentials on redirects, caps archive and MMDB sizes, checks exactly one expected member, validates MMDB integrity and atomically replaces valid databases. Parallel submissions are rejected.
- No automatic network download or periodic credential storage: to update, reopen Settings and enter license credentials again; this avoids retaining third-party secrets unnecessarily.
- GeoIP read service detects newly created databases, so historic tracking events can be enriched as soon as local MMDBs are available. GeoIP is only a network estimate and is unreliable for proxies.
- Paid GeoIP2-ISP is not downloaded without a separate subscription. ASN database can still provide autonomous-system organization details.
- Includes regressions for credential input validation, safe redirect rules, exact target configuration, Settings registration and no implicit installation on page render.
- Beta only, Stable main v9.8.8, canonical Portainer YAML, persistent mail data and MCP tool catalog unchanged.

## 9.8.9-beta.8 - 2026-11-14

### Beta: human-readable Tracking context and explicit GeoIP status
- Recent Activity and all tracking-event views now show meaningful **file names**, exact **destination URLs**, and, for tracked email opens/clicks, the **email subject, recipient and click destination** instead of relying only on opaque tracked-link and delivery IDs.
- When a tracked email Message-ID can be uniquely resolved to an existing cached Sent message, the event provides an **Open email in Sent** action. The account ID, provider-specific Sent mailbox and IMAP UID are verified from the local mailbox cache; ambiguous same-UID messages from other accounts are never linked.
- Technical identifiers remain available behind a collapsed disclosure; URL display escapes untrusted data and clickable destinations allow only HTTP(S) schemes.
- Tracking shows whether local City/ASN/ISP **MaxMind MMDB** resources exist and actionable configuration paths. Without them it explicitly reports country-only edge evidence instead of inventing a city or ISP.
- Existing events can be enriched on read when a local database becomes available, without contacting third-party IP lookup services or rewriting stored evidence. Proxy/network estimates never assert the recipient's location.
- Added SQL integration and presentation tests for file names, tracked email subjects, exact URLs, safe cached Sent deep links, and absent-source handling.
- Beta only, no modification to the original Portainer YAML or Stable v9.8.8. No automatic download of copyrighted/licensed GeoIP databases, no changes to tracking collection, secrets or MCP tool schemas.

## 9.8.9-beta.7 - 2026-11-14

### Beta: All accounts means a real combined mail client
- The global `All accounts` email selector now shows a **single combined view** of cached mail from every enabled account, instead of silently falling back to the default account. The selected mailbox (Inbox, Sent, Drafts, Spam) remains the current category across accounts.
- Accounts may call special folders differently (e.g. Sent, Sent Items, Junk). Their actual IMAP mailboxes are resolved using cached mailbox **roles**, without assuming the same provider folder name.
- Added globally ordered, safely parameterized SQL pagination for the aggregate cache; filters, unread status and infinite scrolling operate on the combined result.
- Every message preserves its account ID, original mailbox and UID in its authenticated reader URL. Identical UIDs in different accounts cannot collide, and safe reader/reply/forward/draft actions use the correct source account.
- Each combined-list card displays the source account label. Selecting an explicit account restricts the list to that account again.
- In All accounts mode, manual IMAP refresh is not misdirected to the default account. It instructs the user to select a specific account before refreshing; the combined view remains read-only and cache-backed.
- Added tests for two accounts sharing UIDs, different Sent/Spam provider folder names, global date sorting and pagination, and safe source-account reader routing.
- Beta-only source release: Stable `main` v9.8.8 and canonical Portainer YAML unchanged; no automatic IMAP polling, sends, account secrets or tool schema changes.

## 9.8.9-beta.6 - 2026-11-14

### Beta: readable email cards and ten-second update return
- Replaced fragile CSS grid positioning inside message table rows with **normal vertical flex flow**: sender, subject and snippet now occupy separate stacked lines regardless of old inherited table styling. Avatar, unread dot and date are independently positioned and do not push or overlap the text. Applies to Inbox, Sent, Drafts and Spam.
- Kept the existing protected two-pane safe mail reader, folder transitions and authenticated infinite-scroll loading from beta.5.
- After the explicitly approved update POST, return a fully styled **Postmaster update countdown page** (10 seconds) that automatically navigates back to the dashboard Settings/Versions view. Includes a no-JavaScript meta-refresh fallback and direct return link.
- Countdown never retries or repeats the version-change POST, and clearly explains that the installed build must be verified after the container comes back online.
- Added regression tests checking stacked mail card structure, countdown content, correct target and no duplicate execution.
- Prerelease only, Stable v9.8.8, canonical Portainer YAML, mailbox data and all 134 MCP tool schemas remain unchanged.

## 9.8.9-beta.5 - 2026-11-14

### Beta: correct visible Inbox, Sent, Spam and Drafts layout; more reliable page loading
- Fixed overlapping sender and subject lines in the message stream, caused by the old 25px first-row CSS grid conflicting with 32px avatars. Introduced explicit sender/subject/preview tracks and a minimum 105px card with no text collision.
- Rebalanced the desktop message-list and reading-pane split to approximately 38%/62%, with responsive behavior for narrower devices and contained scrolling.
- **Fixed folder navigation (Inbox → Sent → Drafts → Spam):** these sidebar links were incorrectly classified as ordinary `data-v962-nav` links, causing the lazy router to skip requests when the Inbox view was already loaded. Folder changes now always request the correct mailbox fragment, display a loading overlay over stale content, and update the visible folder only after a successful response.
- Infinite scrolling also exposes a persistent **Load more** button as an accessible fallback and retry path; cache-only authenticated fragments, deduplication, scroll preservation and privacy-safe reader behavior remain in place.
- Corrected the Versions & updates panel: while running a Beta, the previous Stable is offered as a **Switch to Stable** action rather than falsely declaring it already installed.
- Added regression checks for the nonoverlapping row/grid geometry and independent cached pagination controls.
- Release remains prerelease-only; Stable `main` and original canonical Portainer YAML are untouched. No change to mailbox schemas, customer data, account credentials or MCP tool schema.

## 9.8.9-beta.4 - 2026-11-14

### Beta: truthful update activation and Portainer bootstrap compatibility
- Distinguishes **persisted update intent** from the **version actually running** in `runtime_status`. The new `update_activation_status`, `update_activation_verified`, `bootstrap_control_supported` and `update_activation_warning` fields detect a selected Beta when a legacy container command is still running the Stable build.
- Both WebUI and MCP show an actionable warning rather than incorrectly implying an update finished when the actual process version differs from the selector.
- WebUI versions panel displays the selected target and running build mismatch and distinguishes an unverified legacy Portainer bootstrap from an installation still awaiting container activation.
- The runtime version-change execution response explicitly reports `installation_verified: false` at execution time. Only a subsequent runtime status check may confirm the new build.
- The Portainer migration is intentionally distributed **separately** as a redacted user-specific YAML preserving the volumes, account settings and secure download bootstrap. On bootstrap startup it reads the same persistent control file as WebUI/MCP, accepts immutable numeric Beta aliases and one-shot Stable refs, and preserves the original source-download safety checks.
- Once the updated Portainer stack has been redeployed (without removing named volumes), future version selections made via WebUI/MCP can activate during a full container restart; changing the deployed container command requires a one-time stack redeploy, not just a Restart.
- This Beta does not modify the public repository's canonical Portainer YAML, tracked links, message data, passwords or the 134 MCP tools. Stable main remains at v9.8.8.

## 9.8.9-beta.3 - 2026-11-14

### Beta: fix why the mail WebUI did not change after installation
- Fixed the **actual runtime composition boundary**: `runtime.py` installed the new Inbox renderer but subsequently overwrote `v960.render_inbox` with the original v9.6.3 renderer. All lazy WebUI mailbox requests then bypassed the Beta layout entirely, even though isolated HTML transformation tests were green.
- The final shared runtime renderer now calls the existing secure cache-backed v9.6.3 message reader and explicitly applies `modern_inbox_markup` before returning HTML. Inbox, Sent, Spam, Drafts and Trash use the same working list/reader/infinite-scroll Beta interface.
- Added regression tests against the **final runtime-installed renderer**, not only isolated formatting utilities; they check the actual `v960` and `v951` entry points and each folder. This prevents the exact overwrite regression from recurring.
- No remote message resources are loaded automatically, no email is sent or drafts auto-dispatched, and the unchanged original Portainer YAML is retained.
- This remains an opt-in prerelease with a separate immutable numeric transport alias. The Stable branch stays at 9.8.8.

## 9.8.9-beta.2 - 2026-11-14

### Beta: coherent mail client in every folder
- Fixed **Inbox, Sent, Spam, Drafts and Trash** to use the same two-column mail workspace inside the shared folder sidebar. The safe message reader now renders as a sibling of the message list instead of inside a table row, preventing the old full-width/full-screen message layout and excessive whitespace.
- Removed the duplicate account, mailbox, subject, keyword and day-range filter toolbar from the email workspace; global account selection, sidebar folders and the search bar remain in place. Kept contextual All and Unread filters.
- Added real infinite scrolling to the list pane: reaching the bottom fetches the next **same-origin authenticated cached mailbox page**, appends new message cards without duplicating UIDs, retains list position and preserves per-message navigation; no automatic IMAP sync or remote message content loads.
- Constrained message content, full text and technical evidence tables to the reading pane with wrapping and independently scrolling diagnostics; the evidence remains accessible and safe-mail blocking is unchanged.
- Mobile layouts show a focused list/reader view without the legacy fixed full-screen overlay; drafts remain non-sending until an authorized explicit draft/send action.
- Regression coverage for folder-independent layout, nested technical evidence, safe reader, filter scoping, pagination and infinite-scroll contracts.

### Prerelease boundaries
- Beta only; stable 9.8.8 and `main` remain unchanged. Installation requires Stable + Beta opt-in and explicit update approval.
- Existing 134 MCP tools and original Portainer `postmaster-mcp.yml` remain unchanged.

## 9.8.9-beta.1 - 2026-11-14

### Beta: familiar three-pane email client
- Introduced an experimental desktop layout modeled on established mail-client interaction patterns: folder sidebar, message-list cards and a persistent reading pane to the right. Narrow/mobile screens switch to a focused list-or-message mode.
- Message list presents sender initials, display name, subject, short text snippet from the **existing local mailbox cache** when available, readable local time/date and distinct unread/selected states.
- Selecting a message uses the existing authenticated lazy Inbox fragment and moves the **already-rendered safe reader** to the reading pane, preserving protected remote-image behavior, Reply/Reply all/Forward, source inventory and existing compose and draft actions.
- No remote image fetching, automatic message sending, synthetic previews, background MIME preloads, new IMAP synchronization, account permission bypass or changes to the 134 MCP tool schemas.
- The original Inbox cache remains the source of the list; link-based navigation, keyboard support, progressive loading, pagination, global account selector and provider mailbox navigation remain intact.
- New regression checks cover split-pane shell, cached snippets, message links and legacy fallbacks.

### Beta-only rollout
- The source version is explicitly 9.8.9-beta.1 and must be published as a **GitHub prerelease** with a paired immutable numeric transport alias using the gated Beta workflow. Stable v9.8.8 and its existing deployment remain unchanged.
- No change to `postmaster-mcp.yml` is necessary. Installing this Beta requires opting into Stable + Beta and an explicit update approval.

## 9.8.8 - 2026-11-14

### WebUI version update controls
- Replaced the technical Preview change and action selector in Settings → Versions & updates with clear latest Stable and latest Beta cards and corresponding Update buttons.
- Polls the published GitHub release catalogue every 30 seconds while Settings is visible; a shared 30-second server-side cache limits network requests. Shows both Stable and Beta, but Beta installation remains opt-in under the Stable + Beta preference.
- Update buttons are only enabled when an eligible newer release is verified. The browser rechecks the exact target and obtains a fresh same-origin CSRF token immediately before every update or channel preference submission.
- Fixed stale CSRF failures after a runtime restart while preserving CSRF enforcement and server-side exact version preview, separate explicit approval and restart. Expired sessions show a helpful return link instead of a raw error.
- Maintains the original single-YAML Portainer bootstrap, runtime version selector, 134 MCP tool definitions, and production data/credentials.

### Verification
- Full runtime and browser regression suite passed on PR #58 after rerunning a transient headless-Chrome startup failure; direct Python/application assertions were not implicated by the initial browser infrastructure timeout.
- Release source update alone does not restart an existing Postmaster instance.

## 9.8.7 - 2026-11-14

### Tracking period navigation
- Fixed Statistics period chips (24 hours, 7 days, 28 days, 90 days and Custom) to route explicitly through the authenticated live Tracking fragment loader, preserving the selected period in the URL and active state after refresh.
- Retained the independent owner, project and account filters, and the custom date range Apply form.

### Modern mailbox experience
- Changed the cached Inbox/Sent message listing from a dense table presentation into responsive mail-style rows with sender initials avatars, sender name and address, clear subject hierarchy, unread state and date.
- Preserved original mailbox cache queries, mailbox and account scopes, message UID navigation, safe message reader, draft/reply/SMTP authorization, and opt-in attachments.

### Faster, safer WebUI navigation
- Added bounded 12-second same-origin in-memory prefetch for dashboard navigation targets on hover/focus, with no persistent storage or third-party email resource requests.
- Added visibility-aware 90-second refresh of displayed Inbox and Tracking fragments, suspended while editing forms, composing drafts or viewing message details. No automatic email sends or mailbox mutations.
- Added regression checks for period URL values, transformed mail-message markup, unread indicators and preserved reader links.
- Full GitHub Actions runtime/browser regression suite passed for PR #56.

### Compatibility
- No changes to the original `postmaster-mcp.yml` Portainer bootstrap, MCP tool catalog (134 tools), persistent data, credentials or Cloudflare configuration.
- A published GitHub release does not itself restart an installed Postmaster instance.

## 9.8.6 - 2026-11-14

### Stable and Beta update channels
- Added persistent **Stable only** (default) / **Stable + Beta** preference in Settings → Versions & updates. Release discovery, update status, filtering and SemVer ordering respect the user's selection; drafts and mismatched GitHub prerelease flags are excluded.
- Retained preview and explicit confirmation for version changes. Beta installs use pinned immutable numeric transport tag aliases to remain compatible with the original Portainer bootstrap; stable `latest` behavior is unchanged.
- Added gated manual Beta publication workflow with matching source version, changelog, exact-commit CI checks and immutable tag validation. The single Portainer YAML remains byte-for-byte identical to v9.8.5.

### WebGUI improvements
- Updated responsive Inbox/Sent presentation and navigation while preserving mailbox filters and safe mail reading.
- Improved Compose with Plain/HTML/AMP selection, Visual/Code editing and optional Stored Files attachments, none selected by default.
- Added Settings tabs for Versions & updates, Email accounts, services and diagnostics; included the existing IMAP/SMTP account add/edit/test/default/delete workflows.
- Removed the duplicate Contacts email-account selector; corrected Tracking time-period buttons, custom date filtering and active selection behavior.
- Preserved the 134 MCP tools, persistent data and security and authorization controls.

### Verification and deployment
- **575 regression tests passed** in GitHub Actions run #521, including Python compilation, import, original single-YAML bootstrap validation and cached-source fallback checks.
- No changes to `postmaster-mcp.yml`, the production Portainer stack, Cloudflare settings or deployed credentials. Publishing does not directly restart an installation.
- v9.9.0 WhatsApp functionality remains separate and is not part of this release.

## 9.8.5 - 2026-11-14

### Corrected production WebUI
- Fixed the v9.8.4 release discrepancy: the approved fully English WebUI v5 is now the actual production shell and active live views, rather than only a saved nonfunctional HTML prototype.
- Replaced the old v970 operational navigation with the approved light/dark top-header design and Mail / Analytics / Organization / Administration sidebar. Owner, project and email-account selectors sit in the header and remain organizational filters, never MCP permissions.
- Mail navigation exposes Inbox, Sent, Drafts and Spam using existing provider-resolved special folder links; the Compose action opens the established Inbox composer instead of a duplicate email-sending system.
- Replaced the old diagnostic-heavy Overview with live installed/available stable version cards, time-scoped tracking event counts, unread email sample, stored files, tracked links and working quick-access navigation. No mock emails, owners, projects or tracking metrics are served by this production page.
- Replaced the v9.8.4 Tracking presentation with the approved Overview / All events / Email / URL links / File links tabs, shared 24-hour / 7-day / 28-day / 90-day / Custom range, recent activity, observed performance, three day/hour heatmaps, timeline, real URL/file link manager and expandable raw-IP/GeoIP/ASN/ISP event details.
- Fixed independent organizational tracking filters: selecting an email account together with an owner/project no longer accidentally excludes both email and generic URL/file events. Event data remains accessible through global authenticated MCP.
- Reorganized Settings so actual version preview/confirmation is primary; existing service diagnostics remain available under an expandable section. MCP Catalog now lists the live 134 registered tools with search, instead of relying on the legacy partial capability inventory.
- Kept the actual monthly/weekly Activities calendars, Contacts review and global recipient/domain authorizations, secure FileStore previews and explicit downloads, backward-compatible lazy fragments, CSRF and mail/tracking route handling.

### Validation and compatibility
- Added production-shell browser tests at desktop/tablet/mobile sizes, including a clean-process bootstrap with isolated, temporary SQLite/key storage and a check that the approved design response marker is unique. The tests verify all existing lazy view routes stay reachable.
- The runtime regression suite passes **542 tests**, including real composed-shell and responsive Chrome checks; no existing MCP commands are added, removed or changed (134 total).
- This is a **source/UI-only corrective release** on top of v9.8.4; no database migration, new public callback route, Portainer YAML or Cloudflare configuration changes. The existing `postmaster-mcp.yml` continues to use the selected stable source version; publishing alone does not restart or directly deploy an instance.
- v9.9.0 WhatsApp work remains separate and unshipped.

## 9.8.4 - 2026-11-14

### New / improved
- Ported four non-WhatsApp features from PR #48: email_search_status, search_emails_hybrid, get_email_calendar_invites and send_job_calendar_invite. Calendar invitation sending reuses the existing SMTP and recipient-policy pipeline.
- Added six MCP tools: list_tracking_network_events, get_tracking_network_event, list_contacts, list_incoming_contact_candidates, save_contact and set_contact_ignored. Total composed MCP surface: 134 tools (previously 124).
- Email open/click, generic URL-click and tracked Stored File request events now persist raw validated IPv4/IPv6 addresses, timestamps and client data. Optional locally provisioned GeoIP City/ASN/ISP MMDB files add estimated region, city, coordinates, network ASN, provider and confidence without remote lookup.
- Tracking histories have no automatic expiry. Explicit administrative erasure remains possible, and pre-upgrade IP/GeoIP information already discarded cannot be reconstructed.
- The authenticated MCP client has instance-global access to all network event details, with optional account/owner/project and event, recipient, country, city, ASN, provider, domain, time and chronology filters. Organizational scopes do not create MCP access boundaries.
- The English WebGUI adds 24 hours / 7 days / 28 days / 90 days / Custom tracking periods, sent/received/tracking-event hour heatmaps, an activity trend, raw IP/event detail views and tracked URL/file creation, listing and revocation using the existing MCP operations.
- Added persistent Contacts including Inbox and Sent suggestions, add/ignore/restore and global recipient/domain authorization under Contacts. Saving a contact never authorizes outbound sending.
- Added organization context selectors in the WebGUI header, safe inline Stored File previews with separate Download, navigable weekly and monthly Activities calendars and release status/preview/confirmation in Overview and Settings.
- Retained an approved English UI prototype as a design reference while live WebGUI pages use real stores and existing lazy-fragment compatibility contracts.

### Compatibility / privacy / deployment
- Email clean-Sent, BCC, idempotency, tracking tokens, confirmation and stored-file incarnation checks remain compatible with v9.8.3. WhatsApp functionality stays in the separate draft v9.9.0.
- GeoIP City/ASN/ISP requires optional MMDBs in /data and identifies the network requester, often a proxy or scanner, not necessarily the human recipient or exact recipient location. A file request is not proof of a human download.
- Inbox heatmaps are bounded IMAP samples and Tracking event previews are bounded to 500 events; full tracking history is available through paginated MCP queries.
- Public tracking callbacks never disclose raw IP. Raw IP plus indefinite retention requires appropriate privacy/security and erasure controls; see docs/V984_TRACKING_NETWORK_PRIVACY.md.
- postmaster-mcp.yml is unchanged. This is a source release only: publishing does not restart production, activate Portainer or change Cloudflare configuration.

## 9.8.3 - 2026-11-05

### Added / changed
- Added `create_tracked_file_link(owner_id, file_id, label, project_id=None, idempotency_key=None)`, the MCP equivalent of Postmaster's tracked Stored File links used in email. It creates a complete opaque `/t/c/glnk_...` URL directly from a private FileStore `file_id`; the public request serves the file bytes directly rather than redirecting through another public capability URL.
- Generic tracked-link records now support `target_type="stored_file"`. Existing `list_tracked_links`, `get_tracked_link`, `list_tracked_link_events` and `revoke_tracked_link` manage URL and Stored File targets through one MCP surface.
- Tracked file links are bound to the exact Stored File incarnation using private `file_id + SHA-256 + created_at` metadata. Deleting and recreating the same `file_id` does not resurrect an old tracked URL, matching the anti-resurrection guarantee already used by tracked Stored File links in email.
- Added owner/project FileStore authorization checks, required labels, exact-intent idempotency, direct filename/media-type delivery and click telemetry for tracked file downloads.
- The composed MCP surface increases from **123 to 124 commands**.

### Compatibility / privacy / deployment
- Existing v9.8.2 HTTP/HTTPS generic tracked links retain their historical `302` behavior. Existing email-tracking and Stored File capability tokens continue through their previous route implementations unchanged.
- Generic tracked files reuse the existing `GET /t/c/*` callback family and the existing local FileStore; there is no second public file URL, no internal HTTP/DNS hop and no public `file_id` in the tracked URL.
- Click requests are recorded with the existing privacy-preserving generic telemetry; raw source IP addresses are not persisted. A request is telemetry, not proof of a human download.
- The additive analytics migration only extends `generic_tracking_links` with target/file-incarnation metadata and an index; no destructive migration is introduced.
- `postmaster-mcp.yml` is unchanged. `requirements.txt` is unchanged. No new Python dependency, public endpoint or Cloudflare Worker change is introduced.
- This is a **source release** boundary only. Publishing v9.8.3 does not activate production, restart Postmaster, mutate Portainer or change Cloudflare configuration; runtime activation remains a separate owner-controlled action.

## 9.8.2 - 2026-11-05

### Added
- Added **generic MCP-managed tracked links** that are independent from email campaigns/deliveries. An MCP client can create a tracked HTTP/HTTPS URL, assign a required human/agent-readable label, receive the complete tracked URL and reuse it in any user-authorized workflow rather than only inside email.
- Added five owner/project-scoped MCP commands: `create_tracked_link`, `list_tracked_links`, `get_tracked_link`, `list_tracked_link_events` and `revoke_tracked_link`. The composed MCP surface increases from **118 to 123 commands**.
- Added optional exact-intent idempotency for generic link creation, aggregate click counters, privacy-preserving event listing and explicit `confirm=true` revocation that preserves history while disabling the public redirect.
- Added additive `generic_tracking_links` and `generic_tracking_clicks` tables in the existing analytics database. Generic records do not manufacture synthetic email campaigns, deliveries or recipients.

### Compatibility / privacy / deployment
- Generic links reuse the existing `GET /t/c/*` public callback family with a dedicated opaque `glnk_` token prefix. Non-generic tokens are delegated unchanged to the existing email / Stored File tracking implementation.
- The redirect destination is resolved only from server-side persistence; public query parameters cannot choose or override it. Revoked/unknown generic tokens fail closed with `404`.
- Generic click telemetry reuses the existing keyed client-fingerprint pipeline. Raw source IP addresses are not stored.
- Existing email tracking semantics, Sent-clean behavior, historical detracking, Stored File public capabilities, recipient privacy and existing analytics tables remain unchanged.
- `postmaster-mcp.yml` is unchanged. `requirements.txt` is unchanged. No new public endpoint, Python dependency or Cloudflare Worker change is introduced.
- This is a **source release** boundary only. Publishing v9.8.2 does not activate production, restart Postmaster, mutate Portainer or change Cloudflare configuration; runtime activation remains a separate owner-controlled action.

## 9.8.1 - 2026-09-06

### Fixed / changed
* Fixed the Structured Data WebGUI `#data` loading regression by removing the
  global body `MutationObserver` loop introduced in v9.8.0. Structured Data
  context synchronization is now event-driven and performs idempotent writes.
* Made the initial Structured Data workspace count-free: the WebGUI now reads
  only project table metadata and no longer calls `describe_project`,
  `status`, migration history, audit history, or per-table `COUNT(*)` queries
  on the critical rendering path.
* Added count-free table pagination with 10 rows by default, selectable
  10/20/50/100 rows per page, stable `_row_id` ordering, and previous/next
  navigation using `LIMIT page_size + 1` rather than a total-row count.
* Removed the eager 10,000-row JSON export from table Browse rendering.
* Preserved the public v9.8 structured-data MCP contract, including
  `db_describe_project` row counts and the exact 118-command surface.
* `postmaster-mcp.yml`, `requirements.txt`, Cloudflare Worker/configuration,
  mail semantics, persistent data schema, and secret/private-key handling are
  unchanged.

## 9.8.0 - 2026-09-05

### Added / changed
- Added the Project-Scoped Structured Data Layer as an authoritative operational-data complement to semantic Memory and Files, with every structured operation enforced inside an exact `owner_id + project_id` scope and physical storage namespaces kept internal.
- Added exactly 21 MCP tools for structured-data status/inspection, schema management, validated queries, CRUD/upsert/import/export, indexes/views, migrations, audit, authoritative overrides and structured-record-to-memory links, taking the composed MCP surface from 97 to 118 commands.
- Added a shared `StructuredDataService` used by both the MCP surface and the Structured Data WebGUI control plane so project isolation, validation, provenance/audit, idempotency, override/effective-value semantics, migrations and destructive-operation policy remain consistent across agent and human workflows.
- Added the WebGUI structured-data control plane for project overview, table/schema browsing, row operations, import/export, raw versus effective override state, memory links, migration history/planning, approval review and audit/provenance visibility.
- Added project-scoped read-only SQL supporting validated `SELECT`/read-only `WITH` access while rejecting mutating/destructive statements, system/admin escapes and dangerous SQLite operations.
- Added additive migration support and review-only destructive schema planning, plus real delete preview with matching-row counts/sample row IDs and explicit confirmation before mutation.
- Added CSV/JSON/JSONL import/export, idempotent write replay protection, auditable provenance, authoritative overrides with raw/effective values, and deterministic SQLite connection lifecycle handling.

### Storage / compatibility / safety / deployment
- The v9.8.0 V1 backend is self-contained SQLite on the existing durable data volume and introduces no new Python dependency. `requirements.txt` remains unchanged.
- `postmaster-mcp.yml` remains unchanged. The only workflow-specific environment delta is the CI-only writable `POSTMASTER_STRUCTURED_DATA_DB=/tmp/postmaster-ci-structured-data.db`; the production default under `/data` is unchanged.
- Existing outbound invariants remain preserved: persistent idempotency and no resend after `sent=true`, Sent-clean, private BCC with no historical BCC rediscovery, one logical Sent archive, historical detracking before current tracking, Safe Email zero-network defaults, and no secret/private-key exposure.
- This is a **source release only**. Production activation, runtime switching, Portainer activation/configuration and Cloudflare Worker/configuration changes are **not performed** by publishing v9.8.0 and remain separate owner-controlled operations.

## 9.7.2 - 2026-08-31

### Fixed / changed
- Fixed Stored File public downloads at the terminal `/t/c/<opaque-token>` boundary without weakening Cloudflare Access. New direct ResourceLinks use fresh random high-entropy `sfc1_` bearer capabilities whose public value contains no file ID, recipient, delivery ID or SHA and is not derived from Stored File identity.
- Added DB-first Stored File capability resolution in the existing analytics database. Unknown public tokens fail closed through indexed lookup with zero FileStore scan/enumeration and zero network; valid capabilities bind the exact private `file_id + sha256 + created_at` incarnation before reading canonical local FileStore bytes.
- Tracked Stored File links remain occurrence-specific per campaign/delivery/recipient, record click telemetry, and terminate by serving exact local bytes directly instead of redirecting to `/files/*`. Normal tracked web links retain their historical click-recording `302` behavior.
- Fixed forward already-sent v9.7.1 tracking rows whose target is a valid local signed `/files/<id>?expires=...&sig=...` capability: the route validates the historical capability locally, preserves its expiry semantics and serves bytes without an internal HTTP/DNS/reverse-proxy hop.
- Delete invalidates public and tracked Stored File capabilities; delete followed by recreation of the same file ID does not resurrect an old token because exact-incarnation `created_at` is verified together with SHA-256.
- Corrected the final composed `runtime_v960` mail-client factory to use the instance-scoped v9.7.2 client and the runtime-bound v9.7.2 tracking store, preserving canonical detracking-before-current-tracking behavior.

### Storage / compatibility / safety / deployment
- The persistent migration is additive and lazy in the existing analytics DB: private `stored_file_capabilities` plus Stored File capability/incarnation reference columns and supporting indexes on `tracking_links`; no destructive migration or eager installer initialization is introduced.
- The composed MCP surface remains exactly 97 command names. The complete v9 runtime workflow is green with 467 tests on the final fix PR head, including Stored File random bearer, recipient/delivery differentiation, DB-only unknown-token failure, exact-incarnation/delete-recreate semantics, final runtime composition, v9.7.1 compatibility, normal web `302`, Sent-clean/Bcc/idempotency/privacy and Safe Email zero-network regressions.
- `postmaster-mcp.yml` is unchanged; `requirements.txt` is unchanged; the canonical Cloudflare Worker source/configuration is unchanged. Cloudflare Access is not weakened and no internal HTTP reverse proxy to `/files` is introduced.
- The public tree remains provider-neutral and contains no new secret/private-key material. Stored File bytes continue to come from the canonical local File Store.
- This is a **source release** boundary only. Publishing v9.7.2 does not itself activate production, restart the runtime, mutate Portainer, change Cloudflare, deploy a Worker or authorize `update-latest`; production activation remains a separate preview + explicit owner-approval lifecycle.

## 9.7.1 - 2026-08-31

### Fixed / changed
- Shipped the complete post-v9.7.0 source backlog through PRs #36, #37, #38, #39, #40 and #41: durable stored-file share links; WebGUI interaction and Full HTML partial-success regressions; privacy-scoped tracking telemetry and contextual Inbox/Sent tracking; attachment metadata/download/cache-only previews plus the Inbox floating composer; project/resource UX improvements; and a consolidated Mail Safety / Reputation information architecture.
- Stored-file public share links now remain durable without weakening canonical File Store authorization or introducing a parallel public file identifier path.
- Full HTML rendering now isolates individual passive-resource failures from an otherwise usable document while preserving the existing explicit two-step consent boundary, Safe Email zero-network default, cache-first reopen behavior and prohibition on navigation/action/form/CTA auto-fetches.
- Added private account-scoped tracking enrichment for WebGUI telemetry while keeping public MCP tracking schemas unchanged. Source IP is validated/canonicalized and kept private; country-level geography uses only the already-supplied edge country signal with no external geolocation lookup; Sent correlation is exact Message-ID; human-vs-machine classification and geography remain estimates, never proof of a human read; WebGUI enrichment is read-only and fail-open.
- Inbox message detail now surfaces attachments with explicit download and best-effort cache-only preview for suitable PDF, text, image, video and audio types. Preview failure never blocks attachment metadata/download and performs no IMAP/HTTP/DNS fetch. The floating Inbox composer preserves To/Cc/Bcc, drafts, Stored File attachments, suppression confirmation and existing outbound safety semantics.
- Memories/Skills and Files now open directly from their rows/titles, editors remain contextual, active project scope is explicit, and project aggregates distinguish Memories, Skills, Tasks and Files while preserving existing CRUD/auth and project filtering.
- Consolidated Mail Health, Suppressions, Domain controls, Recipient controls and Security into one primary Mail Safety destination with clear safety, reputation/deliverability, authorization/policy and security sections. Existing compatibility views/routes and backend capabilities remain routable.

### Storage / compatibility / safety / deployment
- The composed MCP surface remains exactly 97 command names (`delta = 0` from v9.7.0) with no public MCP schema delta.
- Added one private, additive SQLite sidecar table, `tracking_sensitive_telemetry`, in the existing analytics database. Sensitive telemetry retention is 30 days; base tracking rows remain intact when sidecar retention expires. No destructive migration or separate analytics database is introduced.
- `requirements.txt` is unchanged. `postmaster-mcp.yml` remains byte-for-byte unchanged at Git blob `f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9`. The canonical Cloudflare Privacy Proxy Worker source and example configuration are unchanged.
- The public tree remains provider-neutral and contains no new secret material. HMAC secrets, Ed25519 private signing material and other Privacy Proxy secrets remain server-side/private.
- Existing outbound safety invariants remain in force: historical Postmaster tracking is normalized before current tracking; persistent idempotency is not bypassed by `force_send`; a successful send is not repeated because of later read-only failures; recipient and Sent MIME retain clean-MIME semantics; Bcc stays absent from recipient/received views while sender-side Bcc metadata remains private; reply/follow-up never rediscovers historical Bcc; one logical outbound operation creates one canonical Sent archive; synchronizer/cache paths remain read-oriented only.
- The composed acceptance suite contains 459 tests and the v9 runtime workflow is green at the pre-release composed-main boundary.
- This is a **source release** boundary only. Runtime activation, production deployment, Portainer mutation and Cloudflare Worker deployment are not performed or authorized by publishing v9.7.1 and remain separate owner-controlled actions.

## 9.7.0 - 2026-08-24

### WebGUI visual refresh — enterprise operational redesign

**PRESENTATION / RESPONSIVE / ACCESSIBILITY ONLY.**

### Material changes
- Complete WebGUI visual redesign.
- Dense operational + enterprise executive visual hierarchy.
- Desktop/tablet/mobile responsive redesign.
- Compact enterprise navigation and contextual shell.
- Improved Inbox/Sent/Compose presentation.
- Tasks list/calendar responsive presentation.
- Knowledge/Memories/Skills responsive drill-down presentation.
- Mobile full-screen readers/editors/sheets.
- Accessibility/focus/dialog/reduced-motion improvements.
- Visual state and table/layout improvements.

### Compatibility / functional freeze
- No functional behavior changes.
- MCP command-name delta: 0 (97 -> 97).
- MCP schema delta: 0.
- Backend/API semantics delta: 0.
- Mail behavior delta: 0.
- Tracking semantics delta: 0.
- Privacy Proxy / Full HTML / High-Noise semantics delta: 0.
- Lifecycle delta: 0.
- Scheduler semantics delta: 0.
- Knowledge/File Store semantics delta: 0.
- Persistent DB/schema/migration delta: 0.
- Cloudflare Worker delta: 0.
- `postmaster-mcp.yml` delta: 0.
- `requirements.txt` delta: 0.

## 9.6.9 - 2026-08-24

### Fixed / changed
- Added one shared passive-content service used by WebGUI and MCP. Safe Email and the first Full HTML intent remain zero-network; only an explicit authorized Full HTML fetch may request genuine passive rendering resources through the Privacy Proxy. Total fetch failure stays in Safe Email, action/navigation URLs are never auto-fetched, and browser/MCP diagnostics expose aggregate counts/state instead of raw proxy/Worker exception detail.
- Reused the persistent mailbox remote-resource cache for both positive content and negative tombstones, changed newly generated resource keys to opaque privacy-preserving hashes, and added explicit refresh semantics. Cache-only reopen performs no origin fetch.
- Closed the WebGUI all-failure negative-cache loop: a normal Safe Email reopen remains zero-network, while the failure state now exposes a distinct explicit retry action that sends `refresh_remote=1`, bypasses/replaces the tombstone only for that authorized network cycle, and never introduces automatic retries.
- Added bounded passive-resource resolution inside successfully fetched remote stylesheets. CSS `url(...)` targets are resolved relative to the stylesheet origin, reclassified through the existing passive-resource security classifier, fetched only through the authenticated Privacy Proxy, persisted in the same stable message cache and rewritten to local resource references. Bounds cover stylesheet/resource counts, bytes, MIME types, concurrency and execution time; recursive CSS crawling is not introduced and `@import` is explicitly sterilized at depth 0 for v9.6.9.
- Moved High-Noise decoy invocation behind the shared genuine-work boundary: decoys run only when an explicitly authorized request has real passive origin cache misses, remain bounded by the existing privacy controls, and do not repeat on cache-only reopen.
- Added explicit MCP command `fetch_email_remote_content`; normal `get_email` remains inspection/static and zero-network. The composed MCP command-name surface changes from 96 to 97 (`delta = +1`). The returned `rendered_html` is explicitly a Postmaster-local representation: passive references use local cache resource identifiers rather than arbitrary Base64 expansion.
- Corrected individualized outbound Sent archiving so a successful logical fanout creates exactly one canonical IMAP Sent APPEND while preserving distinct per-recipient delivery IDs and Message-IDs. Sender-side operation metadata maps To/Cc/Bcc and delivery IDs privately; Bcc remains absent from recipient MIME and is not rediscovered by reply/follow-up flows.
- Clarified normal group-send identity: one MIME/DATA submission may have multiple SMTP RCPT recipients sharing one Message-ID, but those To/Cc/Bcc rows are sender-private logical recipient mappings, not persisted tracking deliveries and not public `delivery_id` values. The normal send response therefore keeps its historical contract instead of manufacturing `delivery_<hash>` IDs; `deliveries` remains reserved for authoritative individualized/tracking rows.
- Corrected shared-Message-ID reply correlation. A unique individualized delivery Message-ID still resolves its exact real delivery; a normal group Message-ID identifies the logical `out_*` operation and the inbound `From` address disambiguates the matching To/Cc/Bcc mapping when unique. Unknown or ambiguous senders keep the logical-operation match without inventing an exact delivery/recipient match, and private Bcc role metadata is not exposed through the inbound/public correlation surface.
- Added canonical-Sent follow-up regression coverage: follow-up preserves threading and historical visible To/Cc semantics, never rediscovers historical Bcc, accepts new Bcc only from explicit follow-up input, creates a new `out_*` operation without overwriting the original one, archives one clean canonical Sent copy, and retains the existing outbound detracking invariant.
- Enriched Sent WebGUI detail with To/Cc/Bcc from sender-private metadata while preserving the original date. Received detail never exposes sender-side Bcc metadata. The existing successful-detail-only Seen boundary remains unchanged and covered by its v9.6.8 regression test.
- Replaced the ChatGPT/MCP-native preview-to-execute bearer confirmation-token lifecycle with persistent server-side pending approvals. Pending state uses exact binding digests, opaque preview IDs for correlation only, a hard maximum 300-second TTL, atomic one-shot consumption, replay/expiry/wrong-target/wrong-operation/stale-state rejection and restart-safe SQLite persistence; execute schemas no longer accept `confirmation_token`.

### Storage / compatibility / safety / deployment
- Added `/data/mcp_pending_approvals_v969.db` for pending approval state and reused the single `/data/outbound_operations_v969.db` for logical outbound operations, authoritative real-delivery mappings, and an additive logical-recipient-mapping table. Existing unreleased v9.6.9 synthetic `delivery_<24-hex>` rows are migrated forward into logical recipient mappings on store initialization; no additional outbound database is introduced. The existing `/data/mailbox_cache.db` remote-resource table is reused for top-level and nested passive positive/negative cache entries; no separate CSS store is introduced and newly generated cache keys are opaque hashes.
- `requirements.txt` is unchanged; `postmaster-mcp.yml` is unchanged; the canonical Cloudflare Privacy Proxy Worker source is unchanged. No analytics schema change or new dependency is introduced.
- This tranche prepares source/tests and release metadata only. No stable tag, GitHub release, merge, deployment, production runtime switch, Portainer change, Worker deployment or Cloudflare change is performed.

## 9.6.8 - 2026-08-23

### Fixed / changed
- Fixed the outbound detracking/Sent-clean regression at the final composed mail-client boundary. Historical Postmaster click wrappers and open pixels are now canonicalized locally before any current-delivery instrumentation even when higher newsletter/stored-file/threaded paths call the inherited individualized-send boundary directly; unresolved active-origin tokens continue to fail closed.
- Added final-composed-runtime/MCP regression coverage above the v9.6.4 helper tests for send, reply and follow-up, tracked and untracked delivery, recipient MIME, independently clean Sent MIME, repeated generations/no nesting and fail-closed unresolved tokens. The unchanged v9.6.4 detracking suite continues to verify zero HTTP/DNS/network requests and zero tracking events during historical normalization.
- Hardened the second explicit Full HTML confirmation so it performs genuine passive-resource fetches through the configured Privacy Proxy, classifies the aggregate result as `success`, `partial success` or `failure`, and renders only successfully cached resources. An all-failure result remains in Safe Email instead of falsely claiming Full HTML success.
- Made final high-noise wiring explicit at the route-composition boundary after the second Full HTML confirmation. Existing safety bounds remain unchanged: at most 4 decoys per message/load, 2 per domain and concurrency 2, with navigation/action links excluded and all existing Privacy Proxy SSRF, redirect, replay, content-type and size protections preserved.
- Successful received-message detail opens now set IMAP `Seen` through the existing mail abstraction, update cached flags and clear the selected unread indicator in the same WebGUI response. A failed detail load does not mark the message read.
- Full HTML diagnostics expose only safe aggregate state/counts; Privacy Proxy per-fetch exception text, HMAC material, Ed25519 private-key material, signatures and provisioning/confirmation tokens are not surfaced to the browser.

### Compatibility / safety / deployment
- The composed MCP command-name surface remains exactly 96 names (`delta = 0` from v9.6.7); no command is added or removed and no lifecycle command schema/classification is changed.
- `requirements.txt` is unchanged; `postmaster-mcp.yml` is unchanged; no persistent database/storage schema or migration is introduced; the canonical Worker source is unchanged.
- Existing persistent outbound idempotency, suppression semantics, preview-first one-time lifecycle confirmation, Ed25519 provisioning/no-TOFU, Safe Email zero-network default and provider-neutral public-tree boundaries remain intact.
- Stable source/release publication remains separate from production activation. Publishing v9.6.8 does not itself restart, deploy, switch the production runtime, mutate Portainer/Cloudflare, replace the Worker or reprovision/rotate the Privacy Proxy.

## 9.6.7 - 2026-08-23

### Fixed / changed
- Replaced lifecycle-sensitive use of polymorphic MCP commands with six stable command names split by nature: `runtime_status`, `runtime_version_change_preview`, `runtime_version_change_execute`, `privacy_proxy_status`, `privacy_proxy_provisioning_preview`, and `privacy_proxy_provisioning_execute`. The v9.6.7 layer never removes/re-adds a legacy command name and keeps each new command schema/annotation set stable across discovery, preview, reconnect, approval, and execute.
- Added truthful MCP annotations: status/preview commands are read-only and non-destructive; runtime status and Privacy Proxy status/preview are closed-world, runtime preview is open-world for stable GitHub release discovery, and execute commands are writes/open-world. Execute annotations conservatively set `destructiveHint=true` because the fixed command names include rollback/deprovision, while responses distinguish destructive rollback/deprovision from non-destructive update/pin/switch/prepare/provision/rotate/reconcile operations.
- Replaced process-local v9.6.4/v9.6.6 confirmation state in the final v9.6.7 MCP flows with stateless HMAC-authenticated 300-second tokens plus persistent one-time nonce consumption in SQLite. Token issuance is read-only after startup initialization; execute atomically consumes the nonce, mismatched attempts consume it, replay is rejected across reconnect/restart, and the token carries only scope/nonce/timestamps plus a binding digest rather than secret material.
- Runtime confirmations bind operation, exact verified stable `vX.Y.Z` target, current selector, current build and current local release identity. `update-latest` preview resolves an exact release and approved execute uses the existing one-shot `restart_ref_once` bootstrap control so the first restart cannot silently jump to a newer release discovered after approval.
- Privacy Proxy confirmations retain the v9.6.6 action/Worker-origin/key-id/fingerprint/generation/pending binding and add the current local proxy/provisioning state. The generated proxy HMAC secret and Ed25519 private signing key remain excluded from MCP/chat/log/audit/error output.
- Added MCP client lifecycle tests that perform separate connect/list/preview/disconnect/reconnect/list/execute/status sequences for runtime version control and Privacy Proxy provisioning, including stable schemas/annotations, read-only previews, controlled confirmation-backend restart, one-time replay rejection and current-state binding.

### Compatibility / safety / deployment
- The composed MCP command-name surface is 96 names (`delta = +6` from the historical 90 through v9.6.6). Six lifecycle commands are added; no command is removed. `build_status` and `set_amp_account_state` retain their v9.6.6-compatible schemas/behavior and are deprecated specifically for lifecycle-sensitive version-change/provisioning flows rather than being mutated again.
- Existing v9.6.6 Ed25519 provisioning, public-key pinning/no-TOFU, server-to-server secret transfer, `pending -> verify -> active`, monotonic generations, replay/timestamp/origin/key/generation checks, SSRF/redirect controls, bounded previous-secret grace, reconcile, deprovision and legacy Worker `POSTMASTER_PROXY_SECRET` fallback remain covered.
- New local confirmation persistence is additive: `/data/mcp_confirmation_v967.key` plus SQLite `/data/mcp_confirmation_v967.db` with `mcp_confirmation_consumed`. No new dependency is required and `requirements.txt` is unchanged.
- `postmaster-mcp.yml` remains byte-for-byte unchanged at Git blob `f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9`; no Portainer/bootstrap edit is required for this source release.
- Stable source/release publication remains separate from production activation. Publishing v9.6.7 does not itself restart, deploy, switch the production runtime, provision a production Worker, or enable the Privacy Proxy.

## 9.6.6 - 2026-08-23

### Added / changed
- Added MCP-native Privacy Proxy secret provisioning through the existing `set_amp_account_state` command with additive `status`, `prepare_provisioning`, `provision`, `rotate`, `reconcile`, and `deprovision` actions; no new MCP command name is introduced.
- Postmaster now generates an Ed25519 keypair internally for provisioning trust. The private signing key is encrypted at rest and never returned; MCP exposes only the public key, key-id, and SHA-256 fingerprint for explicit Worker pinning.
- Added preview-first, short-lived one-time confirmation tokens for every mutating provisioning action. Tokens are bound to the exact action, Worker origin, key fingerprint/key-id, generation, and current pending state and are consumed after one attempt.
- Postmaster now generates the proxy HMAC secret internally, persists it encrypted as pending, and sends it directly to the Worker over a server-to-server `/provision` request signed with Ed25519. The provisioning signature binds method, path, Worker origin, timestamp, nonce, body digest, monotonic generation, operation, and key-id.
- The example Worker now fails closed unless the Ed25519 public key/key-id is explicitly pinned, verifies signatures/timestamps/nonces/generations, rejects replay and rollback/out-of-order rotations, and stores active/previous HMAC state in the existing SQLite-backed `NONCE_GUARD` Durable Object. The previous secret is accepted only during a bounded rotation grace period (120 seconds requested by Postmaster, 300 seconds hard maximum).
- Provisioning promotion is `pending -> verify -> active`: Postmaster verifies `/health` with the pending HMAC secret before replacing the local active secret. Interrupted provision/rotation remains recoverable with `reconcile`, which reuses the same encrypted pending secret and generation with a fresh signed request.
- Added provider-neutral Worker deployment documentation and a complete MCP-client wizard covering status inspection, prepare/public-key pinning, provision preview/confirmation, server-to-server provisioning, health verification, enablement, rotation, reconcile, deprovision, and interruption recovery.

### Compatibility / safety / deployment
- The composed MCP command-name surface remains exactly 90 names (`delta = 0`); v9.6.6 extends existing schemas/status only.
- Normal `/health` and `/fetch` authentication remains HMAC-SHA256 with timestamp/nonce anti-replay. Legacy `privacy_proxy_secret` input and Worker `POSTMASTER_PROXY_SECRET` fallback remain supported for existing/manual deployments.
- The existing Durable Object binding is reused; no new Cloudflare binding, port, dependency, or `requirements.txt` change is required. Local provisioning metadata is an additive SQLite table protected by the existing persistent Fernet key.
- Generated HMAC secrets and Ed25519 private keys are excluded from MCP responses, bounded errors, documentation examples, and the public tree. Worker configuration contains public-key placeholders only.
- `postmaster-mcp.yml` remains byte-for-byte unchanged at Git blob `f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9`.
- Stable source/release publication remains separate from production activation. Publishing v9.6.6 does not itself deploy/update the Worker, pin a production key, create a production secret, restart Postmaster, switch the production runtime, or change Cloudflare/Portainer configuration.

## 9.6.5 - 2026-08-23

### Fixed / changed
- Restored the richer pre-v9.6.2 WebGUI presentation on top of the existing v9.6.2 lazy-fragment shell: grouped Operate / Organize / Control navigation, icons, Domain controls / Recipient controls footer, project color accents and the v9.5.3 account palette are restored without replacing routes, handlers, renderers or the lazy fragment script.
- Bridged the v9.6.3 visual-restoration token names (`--surface` / `--border`) to the v9.6.2 shell tokens (`--card` / `--line`) and neutralized the obsolete fixed-sidebar `main` offset inside the grid shell while preserving responsive/mobile behavior.
- Added release-identity correction for the reused lazy shell: WebGUI branding now derives from the checked-out local `VERSION`, and responses expose `X-Postmaster-WebGUI` for the actually loaded release instead of a hard-coded v9.6.2 identity.
- Added production-integration regression coverage for the final composed runtime, including overlay install order, WebGUI groups/icons/footer/colors, all 18 lazy navigation targets, unchanged lazy lifecycle/AbortController/generation guard, active-target preservation, v9.6.3/v9.6.4 routes and final renderer composition.
- Added real `MCPServer` registry/schema regression coverage for the composed application, including the modern `get_email` inspection/content-mode contract, Privacy Proxy arguments on `set_amp_account_state`, v9.6.4 version-control arguments on `build_status`, and per-send `confirm_suppressed_recipients` on send/reply/follow-up.

### Compatibility / safety / deployment
- Corrective patch release only: the MCP command-name surface remains exactly 90 names (`delta = 0`); schema corrections are additive/compatibility-restoring and add no new MCP command name.
- `postmaster-mcp.yml` is unchanged; `requirements.txt` is unchanged; no persistent database/storage migration or schema change is introduced.
- Stable source/release state remains separate from production runtime state. Publishing v9.6.5 does not itself deploy, restart, switch, or otherwise alter the live production runtime.
- The ChatGPT/client MCP discovery-cache mismatch remains classified separately. The release verifies the server-side composed registry/schema contract and does not claim that any stale client discovery cache has been physically invalidated.

## 9.6.4 - 2026-08-23

### Added / changed
- Added canonical outbound detracking before any new delivery tracking: historical Postmaster click wrappers are resolved locally from persisted tracking data to their authoritative original URLs, historical open pixels are removed, nested tracker generations are normalized with cycle/depth guards, unresolved active-origin tracker tokens fail closed, and no historical tracking URL is fetched over HTTP or recorded as a new analytics event during normalization.
- Applied the same canonical clean-input pipeline to sends, drafts, replies and follow-ups, tracked and untracked. Newly tracked recipient MIME receives at most the current generation of click/open instrumentation while archived Sent MIME is generated from the canonical clean body and remains free of current and historical recipient trackers.
- Made WebGUI manual recipient authorization channel-aware: syntactically valid manual recipients do not require the MCP/automated recipient allowlist, the bypass exists only inside the manual operation context, and the persistent allowlist is never mutated or widened.
- Made suppression confirmation channel-specific and per operation. WebGUI manual sends use a first-warning/no-send response followed by a second explicit confirmation for exactly the currently suppressed addresses; MCP/chat sends remain blocked before SMTP and require explicit user approval of the exact suppressed recipients before `confirm_suppressed_recipients` may be used for that single retry.
- Extended the existing `build_status` MCP command, without adding a command name, with read-only update checks/version listing and guarded runtime version-control requests. `update-latest`, explicit pin/switch and rollback requests are preview-only until the assistant shows current version/build, current selector, exact target and operation type and obtains explicit approval in the active chat.
- Added target/state-specific, process-local, short-lived one-time approval nonces for MCP version changes. A generic boolean is not sufficient; changing operation, target or current runtime state invalidates the confirmation, mismatched attempts consume it, and successful confirmations cannot be reused across later calls. `force_refresh` remains a separate read-only stable-release discovery action and never authorizes or triggers a version change.
- Reused the existing runtime-control intent, stable-release filtering, single-YAML bootstrap, atomic source staging and restart-policy path for approved MCP update/version requests rather than adding a second deployment system. Stable application selectors remain `latest` or verified stable `vX.Y.Z` releases through this runtime-control surface.

### Compatibility / safety / deployment
- MCP command surface remains exactly 90 names (`delta = 0`). Existing send/reply/follow-up idempotency keys, duplicate/`force_send` guards, recipient authorization, suppression persistence, delivery-uncertainty behavior and all existing mail safety boundaries remain in force; `confirm_suppressed_recipients` and version-change confirmation are distinct, operation-scoped controls and create no persistent bypass.
- Read-only `build_status`, update checks and stable-version listing require no version-change approval. A mutating version request never treats the tool call itself, a generic earlier instruction, or a target parameter alone as user approval; the tool description requires a new explicit active-chat approval before the exact one-time token may be retried.
- `postmaster-mcp.yml` remains byte-for-byte unchanged at Git blob `f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9`; `requirements.txt` is unchanged and no new dependency or deployment topology is introduced.
- Stable release publication and production runtime activation remain separate actions. Publishing v9.6.4 does not itself deploy, restart or version-switch production; any later real production update/version change must be separately approved and then verified from live `build_status` after bootstrap/restart completes.

## 9.6.3 - 2026-08-23

### Added / changed
- Added a persistent SQLite cache-first Inbox read model with read-only incremental IMAP synchronization based on UID/UIDVALIDITY, mailbox-level request coalescing, five-minute scheduling, explicit manual refresh, cached body-on-demand and persistent restart-safe state while keeping IMAP authoritative and the synchronizer outside every send boundary.
- Made Safe Email the zero-network default: message HTML/URLs are inventoried statically, remote/active content and navigable message URLs are suppressed, tracking evidence remains heuristic with observed evidence separated from inference, and the first **Visualizza HTML completo** action performs no message-target DNS/HTTP activity.
- Added the second explicit **Conferma e carica HTML completo** consent action. Only passive rendering resources are eligible, only through the configured Privacy Proxy, redirects remain inert status + `Location`, and successful genuine passive resources are served back to the browser from the durable local cache under restrictive CSP/sandbox rules. Navigation/action/unsubscribe/login/magic/reset/confirmation/approval/one-time-token URLs remain silent.
- Added an optional generic Cloudflare Privacy Proxy Worker template with HTTPS-only targets, shared-secret HMAC over timestamp/nonce/body digest, replay protection, canonical proxy User-Agent, header isolation, strict SSRF checks, public-DNS preflight, manual redirects, passive content-type allowlisting and bounded response handling. The browser never contacts message targets directly.
- Added explicit persisted **High-noise decoy traffic** configuration, semantically separate from tracking obfuscation and defaulting to Off for new and upgraded installations. The existing administrative MCP surface and WebGUI can independently configure proxy enablement, tracking obfuscation and high-noise without adding an MCP command name. High-noise requires tracking obfuscation and is never enabled by per-message Full HTML consent.
- High-noise runs only after the second Full HTML confirmation and only over structurally passive resource candidates. It is bounded to 4 decoy requests per message/load, 2 per domain, concurrency 2, 3-second client and Worker decoy timeouts, 64,000 bytes per decoy response, 256,000 aggregate decoy response bytes and a 7-second Postmaster execution budget. Decoys reuse the authenticated `/fetch` endpoint and the same SSRF/content/redirect protections; they never contact `<a href>` or navigation/action URLs and do not simulate human clicks.
- Decoy results are stored only as separate hashed audit metadata and never become durable render-cache entries or evidence that a resource was required for rendering. Genuine passive resources retain cache-first reuse so high-noise does not create an automatic refetch loop or invalidate the local privacy cache.
- Added Reply, Reply all and Forward Inbox UX that remains draft-oriented, preserves threading semantics, filters sender identities/aliases from Reply-all recipients, never rediscovers Bcc, and reuses existing attachment/draft paths rather than introducing an automatic-send route.
- Restored v9.6.0-inspired presentation hooks while preserving the v9.6.2 lazy-fragment cancellation/stale-response lifecycle, widened the Knowledge editor, and kept Projects CRUD/storage semantics unchanged.
- Added upgrade-safe onboarding semantics: any installation with at least one configured email account is established and never receives full first-run onboarding; established users can receive only an optional dismissible Privacy Proxy setup. Onboarding itself sends no mail, contacts no message URL and cannot enable high-noise without explicit configuration.

### Compatibility / safety / deployment
- MCP command surface remains exactly 90 names (`delta = 0`); Privacy Proxy/high-noise configuration extends the existing administrative command and existing status surfaces additively. The shared secret remains write-only/encrypted locally and is never returned in plaintext, committed to Git, placed in `postmaster-mcp.yml`, logged, or inserted into MCP initialize instructions.
- v9.6.3 introduces additive local storage for mailbox cache/resources plus Privacy Proxy configuration/decoy audit state. Existing Privacy Proxy databases migrate `high_noise_decoy_enabled` with `DEFAULT 0`; established installations therefore remain high-noise Off unless explicitly changed. No dependency or `requirements.txt` change is intended.
- Existing persistent idempotency-before-SMTP, duplicate fingerprint/`force_send` boundaries and conservative `delivery_uncertain` behavior remain unchanged; no v9.6.3 cache/proxy/onboarding path sends mail automatically.
- `postmaster-mcp.yml` remains do-not-touch and unchanged (expected Git blob `f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9`). The Worker template contains no personal URL, domain, account identifier, token or shared secret.
- Source/release work remains separate from production runtime state. v9.6.3 preparation/publication does not itself authorize or perform a production deploy/restart/update, Portainer change, Docker-topology change, Cloudflare Access/Tunnel/DNS/reverse-proxy change or real test email.

## 9.6.2 - 2026-08-23

### Added / changed
- Added full Projects WebGUI create/edit/delete over the existing persistent project registry. New Project accepts Name, an automatically suggested but pre-create editable validated project ID/slug, and an optional description; Edit changes only Name/Description and keeps `project_id` immutable.
- Project deletion is non-destructive to content: the deleted project scope is detached from Knowledge, remaining project scopes are preserved, sole-project Knowledge/File items become Unassigned, and no item is promoted to Global or moved to another project. Scheduler jobs or execution profiles that still reference the stable project ID block deletion before any detach occurs.
- Added a real two-step delete flow with impact counts for memories, skills, files, jobs and execution profiles, followed by exact `project_id` typing plus an explicit `Delete permanently` action and `Cancel`.
- Made occasional creation/edit/configuration/secondary forms collapsible across Accounts, AMP, Domains, Recipients, Projects, Knowledge, Files, Tasks and Suppressions while keeping search, filters, mailbox navigation, pagination and tab navigation continuously visible. Collapsible state is restored across fragment replacement where appropriate.
- Replaced eager all-tab dashboard rendering with a lightweight shell and per-tab lazy fragments: only the active tab is fetched initially, unopened tabs do not execute their data queries, fragment refreshes dispatch only their own view, and stale requests are aborted/generation-guarded before they can overwrite newer UI state.
- Added request coalescing and short-lived caching for structural project/owner/account reads with mutation invalidation, bounded source reads for large WebGUI inventories/event lists, batched Knowledge scope attachment to remove per-row scope lookups, and fragment `Server-Timing` observability without fragile CI timing thresholds.
- Preserved the v9.6.1 Inbox source-prefetch contract (26/51/76 rows for pages 1/2/3 with cap 100), active-fragment visibility fix, Safe Reader `inspection="full"` + `content_mode="safe"`, Sent `To`, mailbox logical roles, Knowledge multi-scope and deterministic project colors.

### Compatibility / safety / deployment
- Existing persistent idempotency-before-SMTP, duplicate heuristic/`force_send` boundaries, `delivery_uncertain` behavior, static zero-network inbound inspection and existing mail APIs are unchanged.
- MCP command surface remains exactly 90 names (`delta = 0`); no MCP command or public MCP schema is added/removed/renamed, no dependency or `requirements.txt` change is introduced, and no database/storage migration is required.
- `postmaster-mcp.yml` remains unchanged (Git blob `f250cc5c33cae66ffe6cd8eea8c30cb49e8203a9`). Source/stable release state remains separate from production runtime state.
- No deploy, restart, Portainer or Cloudflare action is part of v9.6.2 release preparation or publication.

## 9.6.1 - 2026-08-23

### Fixed
- Fixed WebGUI progressive-fragment replacements so Inbox message detail, mailbox navigation (including Sent/Trash) and Knowledge project filters preserve the active dashboard panel instead of rendering fetched content hidden.
- Restored Inbox inline safe-reader detail with Reader / Privacy / Links / Headers / MIME views and preserved Sent `To` presentation.
- Unified logical mailbox-role fallback for hierarchical/provider mailbox names, including `INBOX.Trash`, so `mailbox_status`, `search_emails`, `get_email` and WebGUI agree on received/sent/spam/drafts/trash roles.
- Restored deterministic visible project chips/colors for Knowledge single-scope, multi-scope and global items and project filters.
- Reduced WebGUI mail-list enrichment from an unconditional 100-message prefetch to the current 25-row page plus one next-page sentinel, without changing the MCP/IMAP `search_emails` contract.

### Compatibility / safety / deployment
- Existing persistent idempotency, duplicate heuristic/`force_send`, static zero-network inbound inspection, unsubscribe GET/POST and legacy `get_email.body_html` semantics are unchanged.
- MCP command surface remains 90 names (`delta = 0`); no dependency, `requirements.txt`, database schema/storage migration or MCP-schema change is introduced.
- `postmaster-mcp.yml` is unchanged. Release and production deployment remain separate; no deploy, restart, Portainer or Cloudflare action is part of v9.6.1 release preparation.

## 9.6.0 - 2026-08-23

### Added
- Persistent outbound safety reservations in `outbound_operations`, created atomically before the underlying SMTP/send backend. Caller-supplied idempotency keys replay the prior result for the same payload, reject key reuse with a different payload, and preserve conservative `delivery_uncertain` behavior without automatic resend.
- A short-window duplicate fingerprint guard for equivalent visible outbound messages plus explicit `force_send` override for that heuristic guard only.
- Static inbound privacy inspection for remote images, tracking pixels, remote CSS/backgrounds, links/domains, redirectors, tracking parameters, anchor-text/href mismatches, `cid:`/`data:` resources and MIME/header indicators. Inspection performs no URL GET/HEAD/DNS lookups and provides Bleach-sanitized HTML.
- IMAP Special-Use/logical mailbox roles, Seen/Unseen listing state and IMAP timing metadata while preserving legacy mailbox/list contracts by default.
- Automatic signed delivery-scoped unsubscribe URLs, non-destructive GET confirmation, suppression-list POST handling and RFC One-Click `List-Unsubscribe-Post` support. Public unsubscribe URLs reuse the canonical `PUBLIC_EMAIL_BASE_URL` with `PUBLIC_MCP_HOST` fallback; no parallel public-URL configuration is introduced.
- Real many-to-many Knowledge scopes through `knowledge_item_scopes` plus `knowledge_scope_audit`, automatic legacy-primary backfill, primary owner/project reassignment and OR multi-project filtering. The WebGUI can edit additional owner/project scope pairs while retaining the legacy primary scope.
- Server-rendered Inbox/Sent/Spam/Drafts/Trash role UX with full-row navigation, unread emphasis, safe inline Reader / Privacy / Links / Headers / MIME panes, Sent tracking detail, Inbox-integrated Compose and stable form idempotency keys for double-submit protection.
- Mail Health presentation as `Mail Health — DNS & Deliverability`, separating account connectivity/TLS from domain authentication/transport policy without synthesizing a single good/bad score.

### Changed
- `get_email(...)` without `inspection` preserves the v9.5.x original `body_html` contract and explicitly marks it as original/unsanitized. `inspection="summary|full"` is sanitized by default; original HTML in inspection mode requires explicit `content_mode="raw"` plus `acknowledge_unsanitized_content_risk=true`.
- Existing `send_email`, `reply_email` and `follow_up_email` gain additive `idempotency_key` / `force_send` controls and existing newsletter options gain automatic unsubscribe behavior without adding a parallel send path.
- Existing Knowledge MCP tools retain their names while gaining additive `scopes` and/or `project_ids` arguments where applicable. Legacy `owner_id` / `project_id` remain the primary scope fields.
- The v9.6 runtime installs as another composition layer above the existing runtime and WebGUI layers. Scheduler behavior remains registry-only; no autonomous task or mail worker is introduced.

### Schema / compatibility
- New additive tables are `outbound_operations`, `knowledge_item_scopes` and `knowledge_scope_audit`; legacy Knowledge primary owner/project columns remain authoritative compatibility fields and existing rows are backfilled idempotently.
- The composed MCP surface remains exactly the existing 90 command names (`delta = 0`); v9.6 extends arguments/structured responses additively rather than adding or renaming commands.
- Task and execution-profile ownership are not converted to the Knowledge many-to-many scope model; their existing project ownership remains unchanged to avoid cross-owner authorization risk.
- No dependency or `requirements.txt` change is required.

### Security / deployment
- Inbound inspection is static-only and the WebGUI Reader always requests the sanitized inspection-aware representation; remote automatic resources are stripped from Reader HTML.
- Automatic unsubscribe requires a canonical HTTPS public email base derived from `PUBLIC_EMAIL_BASE_URL` or `PUBLIC_MCP_HOST`; opening the signed GET URL alone never creates suppression.
- `postmaster-mcp.yml` is intentionally unchanged. No deployment, restart, tag, release or merge is performed by this source-change tranche; those remain separate owner-controlled steps.

## 9.5.4 - 2026-08-22

### Added
- Integrated existing outbound tracking into `Sent`, `INBOX.Sent` and each account's configured Sent mailbox in the WebGUI. Sent rows now show `Non tracciata`, `Nessuna attività`, `Apertura rilevata`, `Link cliccato`, or multi-recipient aggregates such as `Aperti 2/3 · Click 1/3`.
- Added a read-only Tracking section to Sent message detail, grouped by delivery/recipient and showing recipient role, delivery/conversation state, observed open counts and timestamps, total/unique click metrics, first/last click, and clicked links with anchor text and original destination.

### Tracking semantics / compatibility
- Sent correlation is strictly `account_id + Message-ID`; no heuristic matching by subject, recipients or timestamps is introduced. Campaign expansion is used only after an exact correlated delivery is found so multi-recipient sends retain per-delivery detail.
- Open telemetry remains observed activity rather than proof of human reading. Existing query-time provider/scanner interpretation remains separate from authoritative raw events, and the unique-click definition remains `delivery_id + link_id + client_fingerprint`.
- The sender clean Sent copy remains free of active recipient tracking pixels and tracking redirects; SMTP/IMAP behavior, tracking storage/schema, DSN, retry/backoff, throttling, suppression, MIME, scheduler, Knowledge, File Store and recipient policy are unchanged.
- No MCP command names are added, removed or renamed; the mapped MCP surface remains 90 functions and `new_mail_mcp_commands` remains `0`.
- No database migration, dependency/`requirements.txt` change or `postmaster-mcp.yml` change is required.
- Release and production deployment remain separate; this source release does not itself restart, deploy or switch production.

## 9.5.3 - 2026-08-21

### Fixed
- Replaced free-text account IDs in Inbox, Mail Health and Compose with enabled-account selectors backed by the existing account store. Selectors show human-readable labels/email addresses, submit canonical account IDs, select the configured default account, and never render credentials.
- Inbox now automatically loads the configured default account when the Inbox view is opened, reuses the existing `search_emails`/`get_email` paths, offers real mailbox choices from `list_mailboxes`, and keeps account/mailbox/filter/detail/back state coherent when accounts change.
- Removed decorative/stale WebGUI release labels from the sidebar and tracking presentation while preserving semantic query-time provider/scanner descriptions and the unchanged unique-click definition `delivery_id + link_id + client_fingerprint`.
- Added deterministic, dark-theme-safe account colors plus visible account text to Tracking account cards so multiple accounts are distinguishable without using color as the only signal.
- Redesigned System around a concise runtime summary, store/runtime health, collapsed advanced diagnostics and truthful configuration status instead of presenting structural capability flags as fake toggles.

### Runtime administration
- Added authenticated POST + CSRF System controls for restarting the currently running stable release, requesting the latest stable application release, or selecting a specific stable `vX.Y.Z` release. Drafts, prereleases and unrelated/model releases are excluded from the selectable stable-release set; explicit downgrades require an acknowledgement warning.
- Added a small persistent runtime-control intent under the existing `/opt/postmaster` volume. The existing single-YAML bootstrap consumes only `latest` or stable `vX.Y.Z` selectors plus one-shot restart/update flags. It does not expose the Docker socket, Portainer/Cloudflare credentials or host-level privilege.
- `Restart current` uses a one-shot concrete stable ref so the restart cannot accidentally become an update. `Update to latest` forces one stable-release check. The app sends the HTTP response before terminating its own process; the already-existing `restart: unless-stopped` policy performs the container restart.
- The bootstrap remains the sole source/version installer and retains stable-release filtering, immutable release downloads, cached current/last-known-good fallback, atomic staging and the existing requirements-hash virtualenv behavior. `build_status` keeps its existing MCP name and now reports the effective bootstrap-requested selector truthfully.

### Compatibility / security / deployment
- No new MCP command names are added, removed or renamed; the mapped MCP surface remains 90 functions and `new_mail_mcp_commands` remains `0`.
- SMTP/IMAP protocol implementation, DSN, retry/backoff, throttling, suppression, MIME parsing, tracking calculations/raw rows, scheduler, Knowledge, File Store, recipient policy and database schemas are unchanged. No dependency or `requirements.txt` change is required.
- `postmaster-mcp.yml` changes only to let the existing bootstrap read/clear the safe runtime-control intent before executing the same release selection/download/start path. No new port, volume, public callback endpoint or secret is introduced.
- Production release/deployment remain separate; this release work does not itself redeploy or restart production.

## 9.5.2 - 2026-08-21

### Fixed
- Fixed the Mail Health browser refresh flow by registering the authenticated dashboard route before the catch-all MCP mount. Refresh remains a CSRF-verified POST, reuses the existing `test_email_account` diagnostics with `refresh=True`, and returns to the structured Mail Health view; defensive GET navigation redirects without executing a refresh.
- Fixed Inbox search and message-detail browser navigation to reuse the existing `search_emails` and `get_email` paths with real message UIDs while preserving account, mailbox, subject, text, since-days and unread-only state across View and Back-to-results navigation.
- Fixed dashboard URL composition so empty query parameters are removed, query strings precede fragments, Inbox does not inherit project scope, and project-scoped Tasks / Knowledge / Files / Projects views retain their non-empty project filter.
- Added route-level browser regression coverage for Mail Health POST/GET behavior and CSRF, Inbox argument forwarding and UID/detail navigation, state preservation, URL canonicalization and route ordering before the catch-all mount.

### Compatibility / security / deployment
- **WebGUI-only patch:** no MCP command names are added, removed or renamed; SMTP/IMAP protocol, DSN, retry/backoff, throttling, suppression, tracking, MIME, scheduler, Knowledge, File Store, account-store and recipient-policy semantics are unchanged.
- No database schema or migration, dependency/`requirements.txt`, workflow, environment variable, port, volume, Cloudflare, Portainer/bootstrap or `postmaster-mcp.yml` change is introduced.
- No new public callback endpoint is added. The Inbox search helper is authenticated dashboard navigation only, and Mail Health continues through the existing CSRF verification path.

## 9.5.1 - 2026-08-21

### Added
- WebGUI-only navigation and information architecture aligned with the approved redesign: Dashboard, Accounts, Mail Health, Inbox, Compose, Tracking, Deliveries, Suppressions, Projects, Tasks, Knowledge, Files, Security, AMP, System and MCP Coverage, while keeping the pre-existing domain/recipient controls reachable.
- Tasks Agenda/Calendar presentation over the same real task-registry rows and persisted `next_run_utc`, with deterministic project colors shared across Tasks, Knowledge, Files and Projects. Calendar rendering does not synthesize recurring executions or imply an autonomous scheduler.
- Shared 1D / 7D / 30D / 90D / All time controls for genuinely chronological Dashboard, Tracking and Deliveries data. Filtering uses existing persisted campaign, delivery, open/link-event and retry-attempt timestamps; point-in-time inventories and runtime/store status remain unfiltered snapshots.
- Structured Mail Health cards with Raw / Details troubleshooting, Inbox search/message presentation, existing-send Compose UI, delivery/retry views, current suppressions, Security summary, System snapshots and an explicit MCP Coverage map of the existing 90-function surface.
- WebGUI regression coverage for navigation, chronological-window/All-time behavior, snapshot preservation, tracking truthfulness, CSRF-protected Compose reuse, deterministic project colors and provider-neutral presentation.

### Changed
- Tracking now surfaces range-filtered observed activity while keeping raw events authoritative, the unique-click definition `delivery_id + link_id + client_fingerprint` unchanged, provider/scanner classification query-time only, and pixel/open telemetry explicitly described as not proof of human reading.
- Mail Health presentation distinguishes capability/configuration observations from runtime failures and does not fabricate DKIM failures, optional-standard failures, pure TLS-handshake latency or historical health series.
- Suppressions remain a current inventory because the existing v9.5.0 service does not expose suppression-event history through a read API; the WebGUI does not reconstruct or invent that history.
- The v9.5.1 layer composes the existing server-rendered dashboard incrementally instead of replacing backend services or introducing a parallel runtime.

### Compatibility / security / deployment
- **WebGUI-only patch:** no MCP command names are added, removed or renamed; mail, tracking, suppression, scheduler, Knowledge, File Store, account-store and security-policy semantics are unchanged.
- The Compose presentation reuses the existing `send_email` path and existing recipient authorization/suppression/retry/DSN/newsletter semantics; the new WebGUI POST continues through `_verified_form` and carries the existing CSRF token.
- No database schema change, migration, new worker, new dependency, new public callback path, environment variable, deployment/bootstrap change or production update is introduced.
- The public tree remains provider-neutral and uses synthetic test data. `postmaster-mcp.yml` is intentionally byte-for-byte unchanged.

## 9.5.0 - 2026-08-21

### Added
- Provider-independent SMTP capability discovery for `SIZE`, `8BITMIME`, `SMTPUTF8`, `PIPELINING`, `DSN`, `STARTTLS`, advertised AUTH mechanisms and unknown extensions, plus IMAP capability discovery for `IDLE`, `MOVE`, `UIDPLUS`, `SPECIAL-USE`, `NAMESPACE`, `QUOTA`, `CONDSTORE`, `QRESYNC`, `SORT`, `THREAD` and unknown capabilities.
- RFC 3461 DSN support with xtext encoding, `ENVID`, per-recipient `ORCPT`, default `NOTIFY=FAILURE,DELAY`, explicit-only `SUCCESS`, graceful fallback when a server does not advertise DSN, multipart/report parsing and conservative textual bounce fallback.
- Provider-independent sender/mailbox health covering MX, SPF and recursive lookup count, DMARC, selector-explicit DKIM, MTA-STS, TLS-RPT, DANE TLSA, optional BIMI, IMAP quota, TLS socket/cipher/certificate metadata and cached account diagnostics. STARTTLS reports both pre-TLS and post-TLS SMTP capability snapshots.
- Delivery reliability state with bounded exponential retry/backoff, global/account/domain throttling, SMTP failure classification, post-DATA delivery-uncertainty protection, local idempotency guard, delivery-attempt history, recipient suppressions, DSN correlation, human-reply versus auto-reply state, delivery/reply/suppression/domain metrics and IMAP IDLE with reconnect/re-IDLE/poll fallback.
- MIME/header diagnostics for authentication results, List-* fields, observed spam/junk metadata and sent-versus-received comparison. The WebGUI adds authenticated mail-health and suppression controls using the existing CSRF verification pattern.
- Regression coverage for newsletter headers, tracking without newsletter semantics, DSN options/correlation/fallback, retry/permanent/uncertain failures, suppression policy, IMAP IDLE lifecycle/timing, UID range searches, SMTP/IMAP capabilities, STARTTLS pre/post observations, truthful latency semantics, CSRF and MCP surface preservation.

### Changed
- Existing `test_email_account` and `mailbox_status` diagnostics are extended with capability, quota, DNS and TLS health instead of adding parallel MCP commands.
- Existing `send_email`, `reply_email`, `follow_up_email`, `create_draft`, `create_reply_draft` and `create_follow_up_draft` accept additive explicit newsletter/unsubscribe options. Send/reply/follow-up also accept an additive explicit DSN-success request; default DSN notification remains failure/delay only.
- `List-Unsubscribe` and `List-Unsubscribe-Post` are emitted only from explicit newsletter context. **Tracking alone does not imply newsletter.** One-click unsubscribe requires an explicit HTTPS unsubscribe URL and explicit one-click configuration.
- Existing `list_tracking_deliveries`, `get_tracking_summary`, `tracking_status` and `build_status` are enriched with delivery/reliability state while preserving the existing open/click telemetry and query-time provider-classification model.
- SMTP/IMAP latency reporting distinguishes an observed TCP connection probe from protocol connection/auth/TLS aggregates. Pure TLS handshake latency is intentionally not fabricated; STARTTLS exposes the observed upgrade command-plus-handshake latency while the pure handshake field remains unavailable.

### Schema / compatibility
- `tracking_deliveries` receives additive idempotent fields when that table exists: `delivery_state`, `attempt_count`, `last_attempt_at`, `next_retry_at`, `last_error_classification`, `bounce_classification`, `bounce_status`, `bounce_diagnostic`, `conversation_state`, `replied_at`, `auto_reply_at` and `correlation_confidence`.
- New additive reliability tables are `delivery_attempts`, `recipient_suppressions`, `suppression_events` and `conversation_events`.
- Hard bounce/user-unknown may suppress a recipient. One soft bounce does not create permanent suppression; repeated soft bounces can suppress only after the configured threshold. `delivery_uncertain` is not automatically retried when duplicate delivery is possible.
- Observability keeps `observed`, `inferred` and `estimated` semantics distinct. Pixel opens remain telemetry rather than proof of human reading, provider inference remains query-time interpretation, and an absent DKIM selector is not represented as a DKIM failure.
- No MCP command names are added by v9.5.0; the tranche replaces/extends existing registrations and structured outputs/options additively.

### Security / deployment
- Dashboard POST forms added by v9.5.0 carry the existing CSRF token and continue through `_verified_form`; the security check is not weakened.
- The public tree remains provider-neutral and contains no deployment credentials or private recipient/domain configuration. Provider-specific spam headers are treated only as observed message metadata, not architecture or persisted provider truth.
- `dnspython>=2.6,<3` is added through `requirements.txt`; the existing requirements-hash persistent-venv rebuild installs it on source update.
- `postmaster-mcp.yml` is intentionally unchanged. No new port, volume, public callback path, Cloudflare rule or deployment procedure is required by this tranche.
- Known limits: DKIM DNS verification requires an explicitly supplied selector; pure TLS-handshake latency is not isolated from the standard library protocol setup; optional controlled seed-account inbox-placement testing is not implemented.

## 9.4.6 - 2026-08-21

### Added
- Persistent File Store attachments through the existing `attachments` structure using `{"file_id":"..."}` with optional MIME-only `filename` and `media_type` overrides. File bytes are resolved exclusively server-side from the canonical persistent blob and never require Base64, MCP resource handoff, or signed download URLs.
- Tracked Persistent File Store downloads through the existing `/t/c/<opaque-token>` public tracking infrastructure. Internal `postmaster-file:<file_id>` links in existing `body_html` are resolved before delivery and the recipient receives only a cryptographically random per-delivery tracking token.
- Lazy on-demand stable-release checks shared by `build_status` and the WebGUI footer with a 60-second process cache. `build_status` now adds `latest_version`, `update_available`, `update_checked_at`, `update_last_attempt_at`, `update_check_status` and the cache TTL without changing its name or inputs.
- WebGUI footer update status: `Postmaster vX.Y.Z · Up to date`, `Update available: vX.Y.Z`, or a non-false-negative unavailable/last-known state after remote failures.
- Regression coverage for all three attachment sources, metadata defaults/overrides, missing/unauthorized/corrupt stored files, size limits, mixed attachments, reply/follow-up drafts and sends, opaque tracked downloads, revocation/expiry/unavailable targets, tracking/provider classification, and the shared 60-second version cache.

### Changed
- The common v9.4.6 runtime mail client resolves Persistent File Store attachment records in the order record → owner/project authorization → canonical blob → validated filename/MIME → MIME attachment, so `create_draft`, `create_reply_draft`, `create_follow_up_draft`, `send_email`, `reply_email` and `follow_up_email` inherit the new source without parallel per-command implementations.
- `tracking_links` receives an automatic, idempotent additive migration for `target_type`, internal stored-file reference, download filename/media type, status, expiry and revocation timestamps. Existing URL rows default to `target_type='url'`; click rows, the historical `event_type='link'`, the unique-click key and query-time provider/scanner classification remain unchanged.
- Stored-file public download targets reuse the existing campaign/delivery/link association and `record_click` pipeline. Unknown, revoked, expired and unavailable tokens intentionally return the same non-descriptive public 404 response.
- The latest-version checker preserves the last known good remote version when a refresh fails. With no previous successful value, `update_available` is unknown (`null`) rather than falsely reporting `false`. Explicitly pinned deployments still report a newer stable release when one exists but never auto-upgrade at runtime.

### Security / deployment
- Public stored-file URLs never contain `file_id` in the path, query string or reversible encoding. There is no public `?file_id=` lookup and no new public File Store endpoint. Cloudflare Access continues to protect `/mcp`, dashboard/admin/private APIs and tracking analytics.
- File Store attachment source authorization is evaluated against the canonical persistent record before reading bytes; metadata overrides affect MIME presentation only and cannot select another file or bypass owner/project scope.
- Redirect targets for tracked stored-file downloads are resolved only from canonical server records and opaque tokens. The public endpoint never accepts an arbitrary target URL or file identifier from a query parameter.
- The existing `/t/c/*` Cloudflare exposure, public base URL, opaque token generator, event/fingerprint pipeline and provider classification are reused. No new port, domain, Cloudflare rule, mandatory environment variable or signed File Store URL is introduced.
- The pre-existing `/files/*` signed handoff remains a separate client-download feature and is not used by File Store → email attachment or tracked stored-file delivery.
- The Persistent File Store and analytics schema remain under the existing `/data` volumes. The migration is backward-compatible and idempotent for existing databases.
- `postmaster-mcp.yml` is unchanged. No new dependency is added; the existing hash-based persistent virtualenv/bootstrap behavior is unchanged.

### MCP compatibility
- **No MCP commands added, removed or renamed.**
- Existing email command names and signatures remain unchanged. The only backward-compatible structured input extension is that `attachments[]` may now use `{"file_id":"..."}` with optional `filename` / `media_type` MIME-only overrides; existing `content_base64` and `source_mailbox` + `source_uid` sources continue unchanged.
- The internal `postmaster-file:<file_id>` href is interpreted inside the already-existing `body_html` string and does not add a command or a new input parameter.
- `build_status` keeps the same name and zero-input signature; only informational output fields are added.

## 9.4.5 - 2026-08-21

### Added
- Query-time `multi-link burst` evidence for link telemetry: two or more distinct tracked links fetched with the same delivery/fingerprint within two seconds are now strong scanner/provider evidence, with sub-100 ms and sub-250 ms bursts weighted most strongly.
- WebGUI task editing for the fields already supported by `SchedulerEngine.update_job`: title, description, payload, schedule type/value, timezone and approval mode. Owner/project/action/profile identity remains read-only and completed tasks remain immutable.
- Read-only Knowledge `View` for memories and skills with sanitized Markdown rendering for headings, lists, emphasis, fenced code, links and tables. Raw source remains available through the existing Edit workflow.
- Project filters for Tasks, Knowledge and Files plus a Projects overview that combines one project's tasks, project-scoped knowledge and project-scoped files with counts and direct View/Edit/Open actions.
- Regression coverage for AMD/QNAP-style millisecond multi-link bursts, Libero-style separated manual clicks, Markdown sanitization, runtime-derived version titles, task editing and project-centric WebGUI filtering.

### Changed
- The WebGUI browser title and visible heading derive from the runtime `VERSION`/build identity instead of the historical static `v9.1` literal.
- Same-fingerprint cross-link consistency still lowers provider likelihood for separated/manual-looking clicks, but a cross-link burst within two seconds overrides that mitigation. The unique-click key remains `delivery_id + link_id + client_fingerprint`, raw rows remain unchanged and classification remains query-time.
- The v9.4.5 WebGUI layer is split into dedicated helper/task/knowledge/project modules so the MCP runtime composition stays isolated from presentation-only behavior.
- Safe Markdown rendering uses Mistune plus Bleach; this changes `requirements.txt` and therefore triggers the existing hash-based persistent-venv refresh on the next release start.

### Compatibility / deployment
- Public MCP tool names, registrations and input signatures are unchanged from v9.4.4. In particular the v9.4.2-compatible task MCP contract remains `list_jobs(owner_id=None, project_id=None, status=None, limit=200)` plus the existing single `get_job(job_id)` registration.
- Existing tracking MCP commands are unchanged; only the qualitative provider classification values/reasons returned by those existing read paths can differ because the query-time heuristic was refined.
- The new `/dashboard/job/update` route is authenticated WebGUI plumbing, not an MCP command or public callback endpoint.
- No database migration, environment variable, port, volume or Cloudflare rule is introduced. `postmaster-mcp.yml` remains unchanged.

## 9.4.4 - 2026-08-20

### Fixed
- Restored the public task MCP/API contract to v9.4.2 compatibility. `list_jobs(owner_id=None, project_id=None, status=None, limit=200)` again has no `include_completed` parameter, includes `status=completed` records by default, and uses the pre-v9.4.3 MCP serialization without the `{ok, count, jobs}` wrapper.
- Restored `SchedulerEngine.list_jobs` to the v9.4.2 signature and semantics. Completed-task visibility is no longer a scheduler/backend default and explicit owner/project/status filters behave as they did in v9.4.2.
- Removed the duplicate runtime `get_job` registration that could log `Tool already exists: get_job`. The original read-only `get_job(job_id)` tool from v9.4.2 remains the single canonical registration.
- Removed the v9.4.3 `build_status.task_detail_view` and `build_status.completed_tasks_hidden_by_default` capability flags, because completed visibility/detail is now strictly a WebGUI presentation concern.

### Added
- WebGUI-only Tasks filtering: completed tasks remain in the database and MCP results, but the Tasks page hides them by default and offers `Show completed (N)` / `Hide completed` controls.
- A `View` action for every displayed task and a read-only task-detail panel showing id, owner/project, title/description, action type, execution profile, schedule, timezone, approval mode, status, timestamps, last error and safely rendered payload.
- Dashboard-local `show_completed=1` and `view_job=<id>` navigation that preserves the Tasks tab. A completed task can be opened directly by ID even while completed rows remain hidden from the default list.
- Regression coverage for the v9.4.2 MCP schema/output contract, completed visibility in MCP versus WebGUI, single `get_job` registration, safe detail rendering, counts, Pause/Resume, scheduler status, due jobs, completion and recurring advancement.

### Compatibility / deployment
- `create_job`, `update_job`, `pause_job`, `resume_job`, `complete_job`, `delete_job`, `get_job_history`, `list_due_jobs`, `scheduler_status`, recurrence advancement, approval/security and persistent task storage are unchanged.
- No scheduler/database migration, environment variable, port, volume or Cloudflare rule is introduced.
- `postmaster-mcp.yml` remains byte-for-byte unchanged. Existing `POSTMASTER_VERSION=latest` deployments with update checks enabled can select v9.4.4 with the normal restart/redeploy after the stable release is published.

## 9.4.3 - 2026-08-20

### Added
- New read-only MCP tool `get_job(job_id)` as the task-detail equivalent of `get_memory` / `get_skill`, returning the complete stored task record including schedule, status, timestamps, errors, execution-profile reference and decoded payload.
- `list_jobs(..., include_completed=False)` visibility control. Completed tasks are hidden by default, while `include_completed=true` restores the combined active + completed view and an explicit `status="completed"` filter always returns completed tasks.
- Structured MCP list serialization for tasks as one `{ok, count, jobs}` result instead of a concatenation of individual JSON objects. Existing job record fields are preserved inside `jobs` for compatibility.
- `build_status.task_detail_view=true` and `build_status.completed_tasks_hidden_by_default=true` capability reporting.
- Regression coverage for default/explicit completed visibility, status and owner/project filters, post-filter limits, full task detail, not-found handling, persistence/counting of completed records, due-task behavior, create/complete behavior, recurring advancement and MCP serialization.

### Changed
- `list_jobs()` now treats `completed` as a read-time visibility filter only. The persisted status remains `completed`; completed records are not renamed, deleted, archived or migrated.
- The task-list `limit` is applied after completed-task visibility and all explicit owner/project/status filters, so hidden completed rows cannot consume the requested result limit.
- The dashboard's normal task listing inherits the same default completed-task hiding through the shared scheduler list implementation.

### Compatibility / deployment
- `create_job`, `complete_job`, recurring schedule advancement, `list_due_jobs`, approval/security behavior, task persistence and registry-only scheduler execution semantics are unchanged. `scheduler_status` continues to count completed records.
- No scheduler database migration is required and existing task records/payloads remain readable through `get_job`.
- `postmaster-mcp.yml` remains unchanged: no new environment variables, ports, volumes, bootstrap logic or Cloudflare changes are required.
- Deployments using `POSTMASTER_VERSION=latest` with update checks enabled can select v9.4.3 through the normal restart/redeploy after the stable release is published.

## 9.4.2 - 2026-08-20

### Added
- Explicit outbound follow-up tools `follow_up_email` and `create_follow_up_draft`, mirroring the existing reply APIs while keeping inbound replies and outbound follow-ups as separate safety semantics.
- Shared thread-recipient resolution for reply/follow-up mode. Inbound replies prefer a valid `Reply-To` and otherwise use `From`; outbound follow-ups reuse the original visible `To` and preserve the original visible `Cc` by default.
- Direction guards: `reply_email` rejects messages clearly sent by the selected sender account and tells callers to use `follow_up_email`; `follow_up_email` rejects inbound messages and points callers to `reply_email`.
- Regression coverage for recipient direction, sender/identity filtering, case-insensitive deduplication, Bcc non-disclosure, zero-recipient failures, threading headers, subject normalization, recipient authorization, drafts, tracked visible headers, clean Sent copies and attachment-byte identity.

### Changed
- Sender-owned identities are filtered from resolved `To`/`Cc` before authorization or delivery. The primary sender plus account-configured email identities are compared case-insensitively, and duplicate external recipients are removed while preserving a stable order.
- Thread subjects now normalize repeated leading `Re:` prefixes to one `Re:`. `In-Reply-To` targets the selected message's `Message-ID`, while `References` are preserved and extended without duplicating that selected ID.
- Follow-ups use the same existing outbound path as replies/sends. Tracked follow-ups therefore retain v9.4 individualized recipient MIME, visible `To`/`Cc`, clean archived Sent MIME, original URLs and identical attachment bytes without introducing a second tracking pipeline.

### Fixed
- Calling `reply_email` on an outbound/Sent message can no longer select the sender's own `From` address and create a self-reply.
- Outbound follow-ups no longer authorize or validate the sender address in place of the original external recipients.
- Original Bcc recipients are never rediscovered, inferred or re-exposed by follow-up resolution.
- A follow-up with no external recipient left after sender/identity filtering fails before any SMTP delivery.

### Compatibility / deployment
- Existing `reply_email` and `create_reply_draft` signatures remain compatible; their safe direction semantics are now explicit.
- No recipient-policy rule, tracking schema, environment variable, volume, port or public callback path changes are required.
- `postmaster-mcp.yml` remains unchanged. Deployments using `POSTMASTER_VERSION=latest` with update checks enabled can select v9.4.2 on the normal restart/redeploy after the stable release is published.
- No Cloudflare Access change is required for v9.4.2.

## 9.4.1 - 2026-08-20

### Added
- Query-time qualitative classification for link-click telemetry. Every returned `link` event can now include `provider_likelihood` (0-100), `provider_classification` (`likely_human`, `uncertain`, `likely_email_provider`, `known_email_proxy`), `provider_guess` (`google`, `microsoft`, `yahoo`, `other` or null) and human-readable `classification_reasons`.
- Combined-evidence heuristic model: explicit `GoogleImageProxy`/Gmail proxy signatures are treated as known proxy evidence; near-simultaneous second requests on the same `delivery_id + link_id`, changed fingerprints, country/browser/User-Agent changes and proxy source metadata increase provider likelihood, while a fingerprint seen consistently across multiple links in the same delivery lowers it.
- Qualitative unique-click summary fields including `likely_provider_unique_clicks`, `likely_human_or_unclassified_unique_clicks`, `uncertain_unique_clicks`, provider suspects and potential-provider share while preserving the original fingerprint unique count beside them.
- Tracking dashboard qualitative summary plus per-link-event provider score, classification, provider guess and reasons.
- `build_status.provider_qualitative_classification=true` and `tracking_status.link_tracking.provider_classification_query_time=true` capability reporting.
- Ground-truth regression fixtures for the observed Gmail duplicate-fetch pattern, stable human fingerprints across multiple links, same-fingerprint Libero-style clicks and explicit `GoogleImageProxy` traffic.

### Changed
- Provider classification is recalculated from stored click evidence on every query instead of being persisted as authoritative database state, so historical events automatically benefit from future heuristic refinements.
- `get_tracking_summary`, `get_tracking_campaign` and `list_tracking_events` expose the qualitative interpretation layer without removing or renaming the v9.4 analytics fields.

### Compatibility / deployment
- The v9.4 unique-click definition remains exactly `delivery_id + link_id + client_fingerprint`; suspicious events are never deleted, hidden or rewritten in `tracking_clicks`.
- No tracking schema migration is required and the v9.3/v9.4 single-YAML Portainer bootstrap remains unchanged.
- No new public HTTP endpoint is introduced. Cloudflare Access public bypass requirements remain `/track/open/*`, `/api/amp/*` and `/t/c/*` according to the features in use. `/files/*` remains the separate pre-existing signed file-handoff concern.

## 9.4.0 - 2026-08-19

### Added
- Per-link HTTP/HTTPS click tracking with random opaque per-delivery occurrence tokens and the public `GET /t/c/<token>` redirect endpoint. Redirect destinations are resolved only from server-side records, so query parameters cannot turn the endpoint into a generic open redirect.
- Additive `tracking_links` and `tracking_clicks` analytics tables with campaign/delivery/message correlation, recipient, original and normalized URL, destination host, anchor index/label, UTC timestamps and the existing country/source/browser/OS/User-Agent/fingerprint enrichment pipeline.
- Stable unique-click definition: `delivery_id + link_id + client_fingerprint`, with the existing keyed fingerprint fallback when network/User-Agent inputs are unavailable.
- Link analytics for total/unique clicks, unique recipients, first/last click, top links, campaign/delivery/link filtering and unified pixel/AMP/link event detail.
- MCP read tools `get_tracking_summary`, `list_tracking_links` and `list_tracking_events`; existing `tracking_status` and `get_tracking_campaign` are extended without removing legacy tools.
- Tracking dashboard `Top links` and unified `Tracking events` views while preserving the existing pixel/open dashboard sections.
- Clean Sent-copy generation for individualized tracked/AMP deliveries. Recipient MIME keeps tracking instrumentation; archived Sent MIME keeps original links and omits recipient pixel/click/AMP callback instrumentation.
- `build_status.link_tracking` and `build_status.sent_copy_tracking_sanitized` capability flags.
- `docs/LINK_TRACKING.md` covering architecture, schema, unique clicks, Sent-clean behavior, Cloudflare Access and live deployment preflight.
### Changed
- Link instrumentation is applied to the same existing tracking opt-in used by `track_opens`, preserving current per-send/account-default privacy semantics rather than adding another required send parameter.
- Tracked recipient and Sent MIME variants are built independently from the same canonical body/attachment inputs. `Message-ID`/`Date` are synchronized and normal threading headers are preserved; serialized MIME is not sanitized with fragile regex replacement.
- The v9.3 single-YAML Portainer bootstrap remains unchanged. With `POSTMASTER_VERSION=latest` and `POSTMASTER_CHECK_UPDATES_ON_START=true`, a stack restart is sufficient to select v9.4.0 after the stable release is published.

### Fixed
- Viewing a newly generated tracked message in the sender's Sent mailbox no longer loads the recipient tracking pixel.
- Clicking a link in a newly generated Sent copy no longer traverses the recipient `/t/c/<token>` URL, preventing sender self-clicks from being attributed to the recipient.

### Security / deployment
- Existing public pixel and AMP callback paths remain unchanged. v9.4 requires exactly one new anonymous Cloudflare Access bypass: `/t/c/*`.
- `/mcp`, dashboard/admin/private APIs, mail/task/memory/skill/file-management routes and tracking analytics remain protected.
- `/files/*` is a pre-existing v9.3 signed file-handoff concern and is not added to the v9.4 Cloudflare bypass policy.

## 9.3.0 - 2026-08-18

### Added
- Native Postmaster-to-client file handoff through `get_stored_file_resource(file_id, transport)` returning a real MCP `ResourceLink` content block with canonical FileStore metadata.
- `postmaster://files/{file_id}` MCP resource template; `resources/read` returns the original stored bytes and lets the MCP SDK handle `BlobResourceContents` protocol encoding.
- Signed HTTPS file handoff at `GET`/`HEAD /files/{file_id}` with HMAC-bound expiry, constant-time signature verification, direct blob streaming, byte ranges, `206 Partial Content` and `416 Range Not Satisfiable` handling.
- Optional `FILE_STORE_PUBLIC_BASE_URL`, `FILE_STORE_DOWNLOAD_SECRET` and `FILE_STORE_DOWNLOAD_URL_TTL_SECONDS` runtime overrides. The existing `PUBLIC_MCP_HOST` is reused as the normal public HTTPS host, and when no explicit secret is supplied a persistent random download secret is created under `/data`.
- `docs/FILE_HANDOFF.md` documenting the preferred transfer hierarchy and no-transcode rule.
- `build_status.native_file_resource_handoff` capability reporting.

### Changed
- The authenticated WebGUI download route now streams the canonical content-addressed blob and supports `HEAD`/ranges instead of materializing the complete file before responding.
- Runtime startup composes the existing v9.2 server with the v9.3 handoff layer while preserving all existing ChatGPT upload and generic FileStore tools.
- Version-sensitive regression tests read `VERSION` rather than embedding the current release number.
- The single-YAML bootstrap remains unchanged for v9.3; existing `POSTMASTER_VERSION=latest` deployments can receive the MCP ResourceLink/resources-read handoff on restart without a private YAML rewrite.

### Security
- A FileStore UUID/file_id alone does not authorize the public file endpoint: signed URLs require both expiry and HMAC signature.
- Signed file responses use attachment disposition, `nosniff`, private/no-store caching, bounded TTLs and never expose filesystem paths or execute stored content.

## 9.2.1 - 2026-08-18

### Added
- `POSTMASTER_CHECK_UPDATES_ON_START` controls whether `POSTMASTER_VERSION=latest` checks GitHub Releases on each container start.
- `build_status` reports the update-check and force-refresh policy alongside the requested/resolved version.

### Changed
- With `POSTMASTER_CHECK_UPDATES_ON_START=false`, `latest` reuses the currently cached source without a remote update lookup; if no usable cached source exists yet, Postmaster resolves `latest` once so first boot can succeed.
- Explicit release/tag/commit selections remain pinned and do not require a latest-release lookup.

### Fixed
- Cached fallback after a failed GitHub release lookup preserves the cached resolved ref for build identity when available.

## 9.2.0 - 2026-08-18

### Added
- Native ChatGPT file inputs through `_meta["openai/fileParams"]`, so attached files can be transferred directly to the persistent file store without routing large Base64 strings through model context.
- Safe remote-file download path with HTTPS-only URLs, redirect limits, public-address checks, timeouts, streaming size enforcement, and existing filename/store integrity protections.
- `POSTMASTER_VERSION` bootstrap policy: `latest` follows the latest stable GitHub Release, while an explicit version/tag/commit stays pinned.
- `VERSION` and `CHANGELOG.md` as the canonical in-repository version history.

### Changed
- `build_status` reports both the application version and the requested/resolved deployment revision.
- The single Portainer YAML can remain unchanged across future stable upgrades when `POSTMASTER_VERSION=latest` is selected.

## 9.1.0 - 2026-08-17

### Added
- Persistent scoped small-file store backed by SQLite metadata and SHA-256 content-addressed blobs under `/data`.
- MCP CRUD/read tools for text and Base64 files plus WebGUI upload/download/delete support.
- File-store limits, integrity checks, deduplication, path traversal protection, and regression tests.

### Fixed
- `build_status` no longer reports `unknown` in normal pinned bootstrap deployments.
- Regression coverage for multiple memories sharing the same tag.

## 9.0.0 - 2026-08-17

### Added
- Multi-file Python source tree while preserving one-YAML Portainer deployment.
- Persistent memories, skills, project context, revisions, audit, import/export, FTS5 and compact Model2Vec semantic retrieval.
- Multilingual 128-dimensional int8 context model with verified release artifact.
- Expanded MIME parsing for forwarded mail, rich HTML bodies, links and `message/rfc822` traversal.
- CI coverage for runtime import, bootstrap, model provisioning, MIME regressions and knowledge operations.

### Changed
- Public project naming and configuration became provider-agnostic.
