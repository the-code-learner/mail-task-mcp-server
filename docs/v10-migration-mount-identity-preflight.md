# v10 OSS — no hidden mounts and no reused writable v9 volumes

The original v9 Docker .Mounts can include additional named volumes,
Portainer bind mounts, secret folders or submounts hidden beneath /data.
An offline copy of only /data and /opt/postmaster would silently omit
content from these extra mounts. Such a loss MUST block a v10 migration.

`scripts/v10_discover_volumes.py` now reports a REDACTED count of all
unreviewed mounts and nested submounts. Only known Docker runtime-managed
`/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf` bind files are ignored.
Unexpected mounts are never assumed disposable; existing stack operators
must inventory and explicitly migrate them through a future separately
reviewed custom mount/secret procedure. The script reveals no host paths.

The optional `--candidate-v10-mounts-json` validates a draft v10 mount
declaration against real original v9 mounts. It requires a NEW /data
named volume distinct from *all* old v9 data, code and venv names,
no legacy source volume reuse and no unreviewed other v10 mounts.
Never run old and new SQLite writers on the same underlying data volume.

Example OFFLINE audit after exporting `.Mounts` JSON for BOTH source
and candidate containers through a safe, local operator workflow:

```sh
python scripts/v10_discover_volumes.py --mounts-json /private/v9-mounts.json \
  --candidate-v10-mounts-json /private/v10-mounts.json
```

This is a structural audit only. **It cannot prove** that the new named
volume was populated with the *verified staged bytes*; Docker mount
readiness, application decryption and completed rollback remain separate
release gates. The output always has `live_cutover_authorized=false`.
No deployment is performed and no v9 YAML, image or volume is changed.