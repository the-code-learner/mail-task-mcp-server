#!/usr/bin/env python3
"""Read-only local Docker writer observation. No deployment authority.

Only GET /v1.44/containers/json?all=1 on the conventional local rootful Docker
Unix socket. No inspect (which returns environment secrets), exec, stop,
pull or remote endpoint. Mount aliases are projected via Linux mountinfo.
This is a bounded observation, not proof of global writer quiescence.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys

from v10_host_storage_topology_preflight import (
    _path,_identity,_device,_cover,_mountinfo,parse_mountinfo,
)

_SOCKET=Path("/run/docker.sock")
_LIMIT=8*1024*1024
_MAX_CONTAINERS=1024
_ID=re.compile(r"[0-9a-f]{64}")
_DENIAL="v10 host Docker read-only writer observation refused"
_PHASES=frozenset(("validation","source-paths","socket-identity","socket-peer",
    "mountinfo","HTTP-request","HTTP-status","HTTP-headers","HTTP-body",
    "HTTP-JSON","projection","snapshot-drift"))


class DockerObservationDenied(PermissionError):
    def __init__(self,phase):
        self.phase=phase if phase in _PHASES else "validation"
        super().__init__(_DENIAL)


def _deny(phase="validation"):
    raise DockerObservationDenied(phase) from None


def _unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:
            _deny()
        out[k]=v
    return out


def _socket_identity(path):
    s=path.lstat()
    if not stat.S_ISSOCK(s.st_mode) or s.st_uid!=0:
        _deny()
    return s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid


class _LocalConnection(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost",timeout=10)

    def connect(self):
        sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            sock.settimeout(10)
            sock.connect(str(_SOCKET))
            _,uid,_=struct.unpack("3i",sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,
                                                       struct.calcsize("3i")))
            if uid!=0:
                _deny("socket-peer")
            self.sock=sock
        except BaseException:
            sock.close()
            raise


def _inventory():
    conn=_LocalConnection()
    try:
        conn.request("GET","/v1.44/containers/json?all=1",headers={
            "Accept":"application/json","Accept-Encoding":"identity","Connection":"close"})
        r=conn.getresponse()
        if r.status!=200:
            _deny("HTTP-status")
        if (r.getheader("Location") is not None
            or r.getheader("Content-Encoding","identity").lower()!="identity"
            or (r.getheader("Content-Type") or "").split(";",1)[0].strip().lower()!="application/json"):
            _deny("HTTP-headers")
        n=r.getheader("Content-Length")
        if n is not None and (not n.isascii() or not n.isdecimal() or int(n)>_LIMIT):
            _deny("HTTP-body")
        raw=r.read(_LIMIT+1)
        if len(raw)>_LIMIT or (n is not None and len(raw)!=int(n)):
            _deny("HTTP-body")
        try:
            return json.loads(raw,object_pairs_hook=_unique)
        except (ValueError,PermissionError):
            _deny("HTTP-JSON")
    except DockerObservationDenied:
        raise
    except Exception:
        _deny("HTTP-request")
    finally:
        conn.close()


def _overlap(a,b):
    return a.is_relative_to(b) or b.is_relative_to(a)


def _coordinate(path,mounts):
    # Source may be a regular file (e.g. Docker socket), not a directory.
    p=path.resolve(strict=True)
    s=p.stat()
    dev=_device(s.st_dev)
    m=_cover(p,dev,mounts)
    return p,dev,m.root/p.relative_to(m.target)


def _projection(rows,protected,mounts):
    if type(rows) is not list or len(rows)>_MAX_CONTAINERS:
        _deny()
    roots=[_coordinate(p,mounts) for p in protected]
    seen=set()
    out=[]
    for row in rows:
        if type(row) is not dict:
            _deny()
        cid,state,ms=row.get("Id"),row.get("State"),row.get("Mounts")
        if (type(cid) is not str or _ID.fullmatch(cid) is None or cid in seen
            or state not in ("created","running","paused","restarting","removing","exited","dead")
            or type(ms) is not list or len(ms)>128):
            _deny()
        seen.add(cid)
        rw=ro=unknown=socket_access=False
        mount_view=[]
        for m in ms:
            if type(m) is not dict or type(m.get("Type")) is not str or type(m.get("RW")) is not bool:
                _deny()
            kind,write=m["Type"],m["RW"]
            source=m.get("Source","")
            dest=m.get("Destination")
            if type(source) is not str or type(dest) is not str or not dest.startswith("/"):
                _deny()
            # tmpfs has no host source; any unrecognized source kind
            # is unresolved, never evidence of isolation.
            if kind=="tmpfs" and not source:
                mount_view.append((kind,source,dest,write))
                continue
            if kind not in ("bind","volume") or not source.startswith("/"):
                unknown=True
                mount_view.append((kind,source,dest,write))
                continue
            try:
                p,dev,logical=_coordinate(Path(source),mounts)
            except (OSError,ValueError):
                unknown=True
                mount_view.append((kind,source,dest,write))
                continue
            if p==_SOCKET or _SOCKET.is_relative_to(p) or dest in ("/var/run/docker.sock","/run/docker.sock"):
                socket_access=True
            # A bind to an ancestor or descendant matches directly.
            # A different mount target can map the same filesystem
            # subtree via mountinfo root and device coordinates.
            match=any(_overlap(p,q) or (dev==qd and _overlap(logical,ql))
                      for q,qd,ql in roots)
            if match:
                if write:
                    rw=True
                else:
                    ro=True
            mount_view.append((kind,source,dest,write,str(p),dev,str(logical)))
        out.append((cid,state,rw,ro,unknown,socket_access,tuple(sorted(mount_view))))
    return tuple(sorted(out))


def _report(view):
    writable=[r for r in view if r[2]]
    readonly=[r for r in view if r[3] and not r[2]]
    unknown=[r for r in view if r[4]]
    socket_access=[r for r in view if r[5]]
    blockers=[]
    if writable:
        blockers.append("SOURCE_WRITABLE_CONTAINER_MOUNTS_PRESENT")
    if unknown:
        blockers.append("UNRESOLVED_CONTAINER_MOUNT_SOURCES")
    if socket_access:
        blockers.append("DOCKER_SOCKET_OR_ANCESTOR_MOUNT_PRESENT")
    return {"kind":"postmaster.v10.preproduction.host-docker-writer-observation.v1",
            "observed_container_count":len(view),
            "source_writable_container_count":len(writable),
            "source_writable_active_count":sum(r[1] in ("running","paused","restarting","removing") for r in writable),
            "source_writable_other_state_count":sum(r[1] not in ("running","paused","restarting","removing") for r in writable),
            "source_readonly_only_container_count":len(readonly),
            "unresolved_mount_container_count":len(unknown),
            "docker_socket_access_container_count":len(socket_access),
            "blocking_observations":blockers,
            "visible_inventory_checks_passed":not blockers,
            "container_inspect_or_environment_read":False,
            "global_writer_quiescence_verified":False,
            "privileged_container_or_native_writer_absence_verified":False,
            "host_identity_or_all_namespaces_verified":False,
            "docker_or_storage_mutation_performed":False,
            "production_ready":False,"live_cutover_authorized":False}


def observe(*,data,code,explicit_readonly_observation=False):
    phase="validation"
    try:
        if sys.platform!="linux" or explicit_readonly_observation is not True:
            _deny()
        phase="source-paths"
        data,code=map(_path,(data,code))
        if _overlap(data,code):
            _deny()
        phase="socket-identity"
        socket_marker=_socket_identity(_SOCKET)
        phase="source-paths"
        roots=(data,code)
        identities=tuple(_identity(p) for p in roots)
        if identities[0][:2]==identities[1][:2]:
            _deny()
        phase="mountinfo"
        mount_bytes=_mountinfo()
        mounts=parse_mountinfo(mount_bytes)
        phase="projection"
        first=_projection(_inventory(),roots,mounts)
        second=_projection(_inventory(),roots,mounts)
        phase="snapshot-drift"
        if (first!=second or _mountinfo()!=mount_bytes or _socket_identity(_SOCKET)!=socket_marker
            or tuple(_identity(_path(p)) for p in roots)!=identities):
            _deny(phase)
        return _report(second)
    except DockerObservationDenied as exc:
        _deny(phase if exc.phase=="validation" else exc.phase)
    except Exception:
        _deny(phase)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--data",type=Path,required=True)
    p.add_argument("--code",type=Path,required=True)
    p.add_argument("--explicit-readonly-observation",action="store_true")
    try:
        report=observe(**vars(p.parse_args(argv)))
        print(json.dumps(report,sort_keys=True,separators=(",",":")))
        return 0 if report["visible_inventory_checks_passed"] else 72
    except DockerObservationDenied as exc:
        print(_DENIAL+"; phase="+exc.phase,file=sys.stderr)
        return 71


if __name__=="__main__":
    raise SystemExit(main())
