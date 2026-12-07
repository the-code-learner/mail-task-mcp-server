# v10 OSS — prove the migration reads the *actual* v9 default stores

Review of the original v9 Python code found the default paths
`/data/mail_accounts.db`, `/data/mail_accounts.key`,
`/data/email_analytics.db` and `/data/email_analytics.key`.
They have underscores. A previous custom-path migration check used
hyphens for the fallback path when only one member of a DB/key pair was
overridden, which could silently report no legacy account or tracking
records despite the real database being present.

The v10 configured-store audit now uses the explicit v9 runtime defaults
with exact matching underscore names. If a custom DB path is absent but
the default old account/tracking store still exists, fail rather than
accepting a misleading zero-row restore.

Regression tests create actual legacy-named SQLite account/tracking DBs
and override ONLY their key paths; the audit must decrypt the real
encrypted IMAP/SMTP credentials, see tracking data, and reject a wrong
or missing original key. A separate AST-only test reads the real v9
source files to compare *every* configured DB/key/Store/Scheduler default
against the migration contract without importing constructors that might
mutate state. This test breaks if an upstream v9 default drifts.

No production changes. This is a draft migration-safety improvement;
full restored v10 application and Portainer validation remain required.