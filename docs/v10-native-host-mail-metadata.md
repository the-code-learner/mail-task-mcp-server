# Postmaster v10 native: host-gated legacy-global mail metadata and tracking

Unlike original v9 Files/Knowledge/Scheduler resources, encrypted mail
accounts and tracking campaigns belong to the whole ORIGINAL OSS
Postmaster installation; a project-group ID is NOT an ownership ACL
for accounts or analytics. They cannot be exposed automatically to
every project-scoped MCP caller or a community plugin.

Native local stdio Core therefore omits these additional MCP tools
by default, entirely from tools/list. A **trusted process launcher**
must explicitly supply `--operator-mail-metadata` to expose
`postmaster_mail_accounts_list` and `postmaster_tracking_summary`.
This flag cannot be supplied in a tool call, is a strict boolean and
NEVER creates plugin grants or allows a guest Runner to run.

The first endpoint reads ONLY the original v9 account table's
whitelisted public ID, label, email address, enabled/default state,
AMP and tracking flags, from the independently pinned migrated copy.
Original Fernet encrypted IMAP/SMTP password fields and their keys,
SMTP/IMAP hosts, usernames and mutable account settings are excluded.
No plaintext token is ever decrypted. No account is created, changed
or migrated in place when optional old DBs are absent.

`postmaster_tracking_summary(account_id)` requires the provided ID
to match an original configured mail account (no access to arbitrary
historical token URLs) and returns only counts of campaigns,
deliveries and RAW open events. Counts do not establish human opens,
recipient engagement or conversion: scanners, proxies and bot
loads may contribute. There are NO recipients, email subjects,
IP addresses, message IDs, tracking links/tokens or fingerprints.

SDK2 end-to-end stdio tests cover omitted-by-default and exact
host-opt-in tool registration, database preservation, bounded
public fields, scope of requested account and deliberately missing
sensitive data. The OCI no-network job also verifies both disabled
and operator-enabled modes against the genuine previous-version
snapshot; the default nonroot runtime retains a separately verified
private credential mount with no SMTP send enabled.

**Development only**: This opt-in is a local PROCESS owner policy, not
a remote authentication or SaaS authorization. A future remote MCP
endpoint must derive actor/session/role from verified Cloudflare Access
JWT per request, and enforce independent grants for instance-global
mail metadata before these tools become remotely visible.
Plugin/kernel isolation #136, final mail sends and live Portainer
upgrade remain separate prerequisites.