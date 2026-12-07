# Original v9 application stores — recovery against real source APIs

These are developer-only *actual legacy Python API* tests. They replace
the earlier tendency to test only hand-authored SQLite tables. The suite
creates real v9 state with MailAccountStore, FileStore, EmailAnalyticsStore
and SchedulerEngine, then takes a complete two-volume backup, reconstructs
both roots in an isolated recovery area and **reopens the stored data via
the real original v9 constructors and public read APIs**.

The test verifies actual IMAP/SMTP Fernet credentials, account IDs, default
account preference, Stored File ID/owner/project and original binary content,
tracking campaign/delivery IDs and their original token, and queued future
email metadata. A second test creates an empty fresh-stage data root and
checks the existing v9 services can initialize with no previous state.

All service construction runs with socket, SMTP, IMAP and outbound connection
constructors monkeypatched to throw immediately; the scheduler's autonomous
email sender service is **never installed or started**. Only disposable
temporary directories are written. No real email, external service, Docker
or Portainer integration is accessed.

**Scope warning:** This proves rollback compatibility with original v9
service APIs and current v9 first-boot datastore behavior, NOT the future
v10 service/plugin Core. It is not approval for a live cutover, a deployed
container bootstrap, an old-credential sign-in, or a runnable v10 release.
Separate actual v10 OCI and complete Portainer acceptance are still required.
The original v9 `EmailAnalyticsStore.status()` requires an explicit
`PUBLIC_EMAIL_BASE_URL` even in the absence of real tracking campaigns.
The fixture supplies a synthetic `.invalid` URL while blocking all network
sockets; no real recipient or domain configuration is required.
