# Native v10 workspace: first authenticated implementation

The default design follows the operator-selected December 15 compact
workspace prototype, including horizontal icon navigation, contextual
tabs, labeled project/tag/account filters, responsive layout, restrained
blue accent, dark/light preference and consistent compact typography.

In the existing development-only signed Core ASGI application, open
/workspace/v10 with the original verified HTTPS Cloudflare Access session.
The existing ASGI header admission, WSGI gateway authentication and
post-render original session check are unchanged. Only the exact path is
added. The page uses Core-owned server-rendered HTML with a hash-pinned
stylesheet and no scripts, external assets, cookies, or new write routes.
Untrusted navigation input is bounded, strictly parsed and escaped.
The original admin, File Store and owner-consent routes remain separate
and independently protected; this page links to them only when their
host services are present. No new role or permission is granted.

The approved navigation includes Mail (with account filter), Projects,
independent Tasks (Agenda and Calendar Week/Month), Knowledge, Analytics
(Overview/All events/Email/URL links/File links; no separate GeoIP tab),
Plugin Manager and System. The current page is a real signed frontend
shell, not an implementation of those domain panels. Unconnected panels
and filters are explicitly unavailable, search currently searches only
section navigation/connected page destinations, and no demo data or
fabricated resource counts appear. The old root URL is not redirected
or replaced yet. Future domain integrations must use the authoritative
Core services and the approved many-to-many project model, not bypass
the current identity fence or recreate a parallel persistence layer.

Plugin-contributed pages, rendering, view replacement and full shell
override are required by the approved product contract but are NOT
implemented in this slice. Keep original independently protected
recovery routes available. Production readiness and release remain
blocked on full product parity, actual service integration and security.
No live deployment or v9 changes.
