# Postmaster v10 OSS — unified first-install and prior-version restore audit

**Development only.** This is an offline, read-only command that requires
ALL separately reviewed acceptance inputs at the same time: a fresh/upgrade
marker, complete original two-volume backup, externally anchored manifest
SHA-256, full logical SQLite/credential/blob integrity, future nonroot
container file access and private Portainer environment equivalence.

For a new Postmaster installation with no legacy data:

```sh
python scripts/v10_install_preflight.py --fresh \
  --staged /isolated/v10-fresh --candidate-env /secure/v10.env \
  --runtime-uid 10001
```

For an existing v9 installation after offline snapshot and staging:

```sh
python scripts/v10_install_preflight.py --upgrade \
  --staged /isolated/v10-staging \
  --original-backup /isolated/offline-v9-backup \
  --backup-manifest-sha256 PINNED_64_CHAR_SHA256 \
  --old-private-env /secure/old-postmaster.env \
  --candidate-env /secure/new-v10.env --runtime-uid 10001
```

Both invocations refuse mislabelled sources, missing keys, mismatched
external settings, corrupted blobs, SQLite record drift and incorrect
container ownership. Neither is allowed to set a deploy-success flag.
Every successful report explicitly says
`live_cutover_authorized=false`, `candidate_test_only=true`.

**Next work before actual install:** verified v10 OCI runtime, declared
startup entrypoint gate, fresh schema construction, restore against real
v9 fixtures/keys under a separate OCI test container, network and Portainer
permission proof, email scheduler/SMTP idempotency, external secret mounts,
cgroup sandbox and deployment controller safe rollback. Keep the old v9
YAML and all source volumes unchanged until separate acceptance.

An offline pass is NOT a guarantee that every external provider, email
account, secret-manager field, scheduled job or live Portainer installation
will behave correctly. The explicit test-only status prevents such claims.