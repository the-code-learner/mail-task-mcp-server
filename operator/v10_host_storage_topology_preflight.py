#!/usr/bin/env python3
"""Read-only operator storage topology discovery, never a cutover gate.

Run on the actual Linux Docker host, outside containers. Reads mountinfo,
directory metadata, statvfs and the kernel block RO flag only. No recursive
source traversal, database access, Docker socket, shell, mount or writes.
A stable snapshot is not quiescence, a backup, or proof against other
mount namespaces, raw-device writers or privileged administrators.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys

_MAX_MOUNTINFO=4*1024*1024
_MAX_MOUNTS=16384
_ESCAPES={"040":" ","011":"\t","012":"\n","134":"\\"}
_DENIAL="v10 host storage topology observation refused"
_NAMESPACE_ROOT=re.compile(r"(?:cgroup|ipc|mnt|net|pid|pid_for_children|time|time_for_children|user|uts):\[[0-9]+\]")


class MountinfoDenied(PermissionError):
    """Fixed parser stage only, never raw mountinfo, names or paths."""
    def __init__(self,phase):
        self.phase=phase
        super().__init__("v10 mountinfo refused; phase="+phase)


def _deny():
    raise PermissionError(_DENIAL) from None


def _unescape(value):
    # Linux mountinfo encodes exactly these four characters.
    if re.search(r"\\(?!040|011|012|134)",value):
        _deny()
    return re.sub(r"\\(040|011|012|134)",lambda m:_ESCAPES[m.group(1)],value)


@dataclass(frozen=True)
class Mount:
    mount_id:int
    parent_id:int
    device:str
    root:Path
    target:Path
    options:frozenset
    fs:str
    super_options:frozenset


def parse_mountinfo(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=_MAX_MOUNTINFO:
        raise MountinfoDenied("size")
    rows=[]
    seen=set()
    # Linux mountinfo is newline-delimited; splitlines would also
    # interpret other Unicode characters as structural line breaks.
    try:
        lines=raw.decode("utf-8",errors="strict").rstrip("\n").split("\n")
    except UnicodeError:
        raise MountinfoDenied("encoding") from None
    for line in lines:
        left,sep,right=line.partition(" - ")
        f=left.split(" ")
        g=right.split(" ")
        if (not sep or len(f)<6 or len(g)!=3
            or not re.fullmatch(r"[0-9]+",f[0]) or not re.fullmatch(r"[0-9]+",f[1])
            or not re.fullmatch(r"[0-9]+:[0-9]+",f[2])
            or int(f[0]) in seen or int(f[0])<1):
            raise MountinfoDenied("fields")
        try:
            root_text,target_text=_unescape(f[3]),_unescape(f[4])
        except PermissionError:
            raise MountinfoDenied("escape") from None
        root,target=Path(root_text),Path(target_text)
        # nsfs bind mounts represent namespace handles as e.g.
        # net:[4026531992], not filesystem-relative directory roots.
        # Docker can install these on the host. Retain the entry for
        # nested/alias detection but never use it as a storage coordinate.
        opaque_namespace=(g[0]=="nsfs" and _NAMESPACE_ROOT.fullmatch(root_text) is not None)
        if ((not root.is_absolute() and not opaque_namespace)
            or not target.is_absolute() or ".." in root.parts or ".." in target.parts
            or "\x00" in root_text or "\x00" in target_text):
            raise MountinfoDenied("root-or-target")
        opts,superopts=frozenset(f[5].split(",")),frozenset(g[2].split(","))
        if len(opts&{"ro","rw"})!=1 or len(superopts&{"ro","rw"})!=1:
            raise MountinfoDenied("access-options")
        seen.add(int(f[0]))
        rows.append(Mount(int(f[0]),int(f[1]),f[2],root,target,opts,g[0],superopts))
        if len(rows)>_MAX_MOUNTS:
            raise MountinfoDenied("count")
    if not rows:
        raise MountinfoDenied("count")
    return tuple(rows)


def _path(value):
    if (not isinstance(value,Path) or not value.is_absolute() or value==Path("/")
        or value.resolve(strict=True)!=value or ".." in value.parts):
        _deny()
    s=value.lstat()
    if not stat.S_ISDIR(s.st_mode):
        _deny()
    return value


def _identity(p):
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode):
        _deny()
    return s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid


def _device(dev):
    return f"{os.major(dev)}:{os.minor(dev)}"


def _cover(path,device,mounts):
    # Reject stacked mounts at the most specific path: mountinfo order
    # alone is not authority for which mount is visible.
    matches=[m for m in mounts if path.is_relative_to(m.target)]
    if not matches:
        _deny()
    depth=max(len(m.target.parts) for m in matches)
    selected=[m for m in matches if len(m.target.parts)==depth]
    if len(selected)!=1 or selected[0].device!=device or not selected[0].root.is_absolute() or selected[0].fs=="nsfs":
        _deny()
    return selected[0]


def classify(*,source,data,code,backup,candidate,identities,mounts,block_ro,
             same_pid1_namespace,minimum_backup_bytes,minimum_candidate_bytes,available):
    paths=(source,data,code,backup,candidate)
    devs=[_device(identities[p][0]) for p in paths]
    covers=[_cover(p,d,mounts) for p,d in zip(paths,devs)]
    root=covers[0]
    aliases=[m for m in mounts if m.device==devs[0] and m.mount_id!=root.mount_id]
    nested=[m for m in mounts if m.target!=source and m.target.is_relative_to(source)]
    blockers=[]
    def require(ok,label):
        if not ok:
            blockers.append(label)
    require(same_pid1_namespace is True, "MOUNT_NAMESPACE_PID1_UNVERIFIED"
            if same_pid1_namespace is None else "MOUNT_NAMESPACE_DIFFERS_FROM_PID1")
    require(root.target==source and root.root==Path("/") and root.fs=="ext4",
            "SOURCE_NOT_DEDICATED_WHOLE_EXT4_MOUNT")
    require(devs[0]==devs[1]==devs[2] and covers[1]==root and covers[2]==root,
            "DATA_CODE_NOT_ON_SAME_UNINTERRUPTED_SOURCE_MOUNT")
    require(not nested,"NESTED_SOURCE_MOUNTS_PRESENT")
    require(not aliases,"OTHER_VISIBLE_SOURCE_DEVICE_ALIASES_PRESENT")
    require("ro" in root.options and "ro" in root.super_options,"SOURCE_NOT_WHOLE_FILESYSTEM_READONLY")
    require(block_ro is True,"KERNEL_BLOCK_READONLY_NOT_CONFIRMED")
    require(devs[3]!=devs[0] and devs[4]!=devs[0],"DESTINATION_SHARES_SOURCE_DEVICE")
    require(devs[3]!=devs[4],"BACKUP_AND_CANDIDATE_SHARE_DEVICE")
    require("rw" in covers[3].options and "rw" in covers[3].super_options
            and "rw" in covers[4].options and "rw" in covers[4].super_options,
            "DESTINATION_NOT_WRITABLE_MOUNT_METADATA")
    require(available[0]>=minimum_backup_bytes,"BACKUP_FREE_SPACE_BELOW_OPERATOR_MINIMUM")
    require(available[1]>=minimum_candidate_bytes,"CANDIDATE_FREE_SPACE_BELOW_OPERATOR_MINIMUM")
    return {"kind":"postmaster.v10.preproduction.host-storage-topology-observation.v1",
            "blocking_observations":blockers,"visible_topology_checks_passed":not blockers,
            "source_filesystem_type":root.fs if root.fs in {"ext4","xfs","btrfs","zfs","tmpfs","overlay","nfs","nfs4"} else "other",
            "visible_source_device_alias_count":len(aliases),"nested_source_mount_count":len(nested),
            "source_mount_readonly":"ro" in root.options,
            "source_superblock_readonly":"ro" in root.super_options,
            "kernel_block_readonly_confirmed":block_ro is True,
            "backup_available_bytes":available[0],"candidate_available_bytes":available[1],
            "same_mount_namespace_as_visible_pid1":same_pid1_namespace is True,
            "visible_pid1_mount_namespace_readable":same_pid1_namespace is not None,
            "host_identity_or_all_namespaces_verified":False,
            "physical_disk_independence_verified":False,
            "writer_quiescence_verified":False,"backup_or_rollback_verified":False,
            "source_bytes_or_database_read":False,"storage_mutation_performed":False,
            "production_ready":False,"live_cutover_authorized":False}


def _mountinfo():
    with Path("/proc/self/mountinfo").open("rb") as f:
        data=f.read(_MAX_MOUNTINFO+1)
    if len(data)>_MAX_MOUNTINFO:
        _deny()
    return data


def _block_ro(device):
    try:
        # Only a kernel-generated numeric device address, never caller path.
        if not re.fullmatch(r"[0-9]+:[0-9]+",device):
            _deny()
        with (Path("/sys/dev/block")/device/"ro").open("rb") as f:
            value=f.read(8)
        return True if value==b"1\n" else False if value==b"0\n" else None
    except OSError:
        return None


def _namespace():
    s=os.stat("/proc/self/ns/mnt")
    # Linux ptrace access checks can deny an unprivileged observer
    # access to PID 1's namespace symlink. Do not equate inaccessible
    # with a matching namespace; still report the other visible blockers.
    try:
        p=os.stat("/proc/1/ns/mnt")
    except (PermissionError,FileNotFoundError):
        return (s.st_dev,s.st_ino,None,None)
    return (s.st_dev,s.st_ino,p.st_dev,p.st_ino)


def observe(*,source,data,code,backup,candidate,minimum_backup_bytes,
            minimum_candidate_bytes,explicit_readonly_observation=False):
    try:
        if (sys.platform!="linux" or explicit_readonly_observation is not True
            or any(type(n) is not int or not 1<=n<=2**60 for n in
                   (minimum_backup_bytes,minimum_candidate_bytes))):
            _deny()
        source,data,code,backup,candidate=map(_path,(source,data,code,backup,candidate))
        if (len({source,data,code,backup,candidate})!=5
            or not data.is_relative_to(source) or not code.is_relative_to(source)
            or data.is_relative_to(code) or code.is_relative_to(data)
            or any(a.is_relative_to(b) or b.is_relative_to(a) for a,b in
                   ((source,backup),(source,candidate),(backup,candidate)))):
            _deny()
        paths=(source,data,code,backup,candidate)
        mount_bytes=_mountinfo()
        ns=_namespace()
        identities={p:_identity(p) for p in paths}
        if len({v[:2] for v in identities.values()})!=5:
            _deny()
        device=_device(identities[source][0])
        block=_block_ro(device)
        def free(p):
            s=os.statvfs(p)
            return s.f_bavail*s.f_frsize
        available=(free(backup),free(candidate))
        result=classify(source=source,data=data,code=code,backup=backup,candidate=candidate,
                        identities=identities,mounts=parse_mountinfo(mount_bytes),block_ro=block,
                        same_pid1_namespace=None if ns[2] is None else ns[:2]==ns[2:],
                        minimum_backup_bytes=minimum_backup_bytes,
                        minimum_candidate_bytes=minimum_candidate_bytes,available=available)
        if (_mountinfo()!=mount_bytes or _namespace()!=ns or _block_ro(device)!=block
            or any(_path(p)!=p or _identity(p)!=identities[p] for p in paths)):
            _deny()
        return result
    except Exception:
        _deny()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("source","data","code","backup","candidate"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--minimum-backup-bytes",type=int,required=True)
    parser.add_argument("--minimum-candidate-bytes",type=int,required=True)
    parser.add_argument("--explicit-readonly-observation",action="store_true")
    try:
        result=observe(**vars(parser.parse_args(argv)))
        print(json.dumps(result,sort_keys=True,separators=(",",":")),flush=True)
        return 0 if result["visible_topology_checks_passed"] else 72
    except PermissionError:
        print(_DENIAL,file=sys.stderr,flush=True)
        return 71


if __name__=="__main__":
    raise SystemExit(main())
