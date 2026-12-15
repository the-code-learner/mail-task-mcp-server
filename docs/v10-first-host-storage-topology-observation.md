# First host storage topology observation (read only)

This is the first operator-side discovery step for #405/#130. It is not
the existing destructive-to-fixture CI fence. Run from a reviewed checkout
on the Linux Docker host, not inside Core, with existing absolute canonical
directories and operator-estimated minimum destination capacities in bytes.

```sh
python3 operator/v10_host_storage_topology_preflight.py \
  --source /actual/dedicated/source-mount \
  --data /actual/dedicated/source-mount/DATA \
  --code /actual/dedicated/source-mount/CODE \
  --backup /actual/existing/backup-directory \
  --candidate /actual/existing/candidate-directory \
  --minimum-backup-bytes 10737418240 \
  --minimum-candidate-bytes 10737418240 \
  --explicit-readonly-observation
```

All paths and the 10 GiB minimums above are examples, not discovered host
configuration. Never create/remount/format a filesystem to satisfy this
command. It reads no source payloads and issues no Docker or Portainer
commands. Exit 72 means observed blockers, normal for running v9; 71
means observation refused; 0 means only the listed visible checks passed.
The JSON contains no source paths, devices, mount sources or credentials.

The deliberately conservative existing kernel proof requires a whole
dedicated ext4 mount, DATA and CODE under it, no visible aliases or nested
mounts, read-only mount AND superblock AND kernel block flag, and separate
source/backup/candidate filesystem device identities. Same filesystem
device is blocked; different devices do **not** prove independent physical
disks. Capacity is a point-in-time statvfs observation, not a reservation
or sizing estimate. The tool cannot prove it is on the physical host,
see all mount namespaces, inspect raw-device writers, verify a backup,
freeze writers or authorize any cutover. PID 1's namespace may be unreadable
to an unprivileged observer; this is reported as an explicit unverified
blocker, never a successful host identity check. A running v9 should not be
stopped or modified to satisfy this diagnostic. The real operator must
review topology and arrange independent storage/writer/backup evidence
before approving any subsequent action.

Linux nsfs namespace handles (for example Docker network namespaces)
are retained as mount entries, but are never accepted as storage path
coordinates. Nested namespace mounts under the source remain blockers.
