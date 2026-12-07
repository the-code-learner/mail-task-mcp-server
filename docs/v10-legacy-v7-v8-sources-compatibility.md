# Postmaster v10 OSS — original v7/v8 application compatibility fixtures

The project requirement includes users who installed Postmaster **before**
the current v9. These tests run against the original application migration
constructors, on isolated synthetic files without network or SMTP access.

1. **v7 single-account environment:** With no pre-existing encrypted
   multi-account database, the real v9 MailAccountStore imports the
   original MAIL_EMAIL/MAIL_PASSWORD into a new Fernet-encrypted row.
   A repeated initialization preserves the stable account ID, default
   mailbox flag, key and credentials without duplicate imports.
   Separately, the v10 external-environment gate protects original
   Portainer secrets from being silently dropped.
2. **v8 multi-account SQLite:** A historical minimal account table without
   newer AMP/tracking columns is opened by the real additive code.
   The original row ID, encrypted IMAP/SMTP ciphertext, decryption key
   and default choice remain unchanged, while missing feature columns
   appear with safe defaults.
3. **Early scheduler:** A legacy jobs table without `scheduled_for_utc`
   and `completed_at_utc` is opened through real SchedulerEngine
   migrations. Its original job identity, existing history and in-doubt
   `sending` state survive. The separate v10 scheduled-mail audit
   continues to reject automatic replay of that uncertain SMTP job.

These fixtures prove narrow, actual original compatibility behaviors,
NOT that every released v7/v8 patch had identical schemas. Real archived
version fixtures, tested transitional conversion in the final v10 Core,
fresh-container activation, and Portainer rollback remain mandatory
before advertising support for every old Postmaster release.

No existing instance, source volume, YAML, release feed or real account
is touched. All work remains draft and requires separate v10 acceptance.