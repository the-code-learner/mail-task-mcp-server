# Postmaster v10 — preserving private Portainer/Compose environment settings

**Development-only offline check.** v9 state exists in BOTH v9 volumes
and the old Portainer environment. Copying /data alone is never complete.
PR #131 snapshots both volumes; PR #223 stages a new v10 data root;
PR #224 audits actual SQLite, mail Fernet keys, Stored Files and OCI UID.
This PR adds a separate **read-only** old/new environment equivalence gate.

An operator must privately extract the EFFECTIVE v9 application settings
and planned v10 environment to **two 0600 local offline files**, with the
simple literal syntax KEY=VALUE (one per line). Never put live secrets in
GitHub, CI logs, tickets, this chat, or a full `docker inspect` attachment.
Do not include quotes or shell `export` declarations; values are literal
UTF-8 bytes. Complex multiline/Portainer secret mount values require a
separately approved specialist export/reconciliation process.

```sh
python scripts/v10_external_config_audit.py \
  --check-upgrade \
  --old-private-env /secure/old-postmaster.env \
  --new-private-env /secure/candidate-v10.env
```

All settings present in the old application environment must be present
with exactly matching values in the v10 candidate; no automatic removal
of MAIL_PASSWORD, IMAP/SMTP server, account key location, scheduler paths,
tracking URLs, Stored File roots, permissions, upload limits or other
configuration is permitted. The only exclusions are explicitly known
v9-only *source downloader/update bootstrap* variables, such as
POSTMASTER_VERSION, POSTMASTER_REPO and runtime control code path.
Legacy stable/beta user preference is separately archived/translated;
a v9 beta transport alias MUST never select a v10 OCI image.

For a fresh installation with no old settings:

```sh
python scripts/v10_external_config_audit.py \
  --check-fresh --new-private-env /secure/new-v10.env
```

The tool rejects duplicate keys, symlink files, world/group-readable
secret exports, inconsistent values and missing fields. Its success
output shows only redacted field COUNTS and no user data or secrets.
It deliberately does not inspect Docker/Portainer or edit settings.

Container-injected secrets, mounted credentials, OAuth callback origins,
Cloudflare Access, application permissions, non-volume database paths and
other external state cannot be proven from env alone. These still require
an operator-controlled application-level and v10 deployment acceptance.
`authorized_for_live_cutover` always remains false; no release or
Portainer YAML change is made by this branch.
The proposed v10 configuration must contain **none** of the legacy
source-download/transport selector variables. Their presence is rejected
rather than merely ignored, preventing a silent v9 bootstrap downgrade.
