"""Linux mountinfo admission for the disposable original-v9 source handoff.

Reject any mount that can expose the same underlying source subtree writable
inside the verifier namespace. This complements ST_RDONLY, not host-side
writer shutdown or production mount namespace admission.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re

_ESCAPE=re.compile(r"\\([0-7]{3})")


class OriginalSourceMountDenied(RuntimeError):
    pass


def _unescape(value: str) -> str:
    return _ESCAPE.sub(lambda m: chr(int(m.group(1),8)),value)


def _path_overlaps(left: str,right: str) -> bool:
    left=left.rstrip("/") or "/"
    right=right.rstrip("/") or "/"
    return (left==right or left=="/" or right=="/"
            or left.startswith(right+"/") or right.startswith(left+"/"))


def audit_original_source_mounts(
    paths: tuple[str,...],
    *,
    mountinfo: str | None=None,
) -> str:
    if os.name!="posix" or not paths:
        raise OriginalSourceMountDenied("original source mount admission denied")
    try:
        if mountinfo is None:
            mountinfo=Path("/proc/self/mountinfo").read_text(encoding="utf-8")
        if len(mountinfo)>8*1024*1024 or "\x00" in mountinfo:
            raise ValueError("invalid oversized mount inventory")
        mounts=[]
        for line in mountinfo.splitlines():
            left,separator,_right=line.partition(" - ")
            if not separator:
                raise ValueError("invalid mount separator")
            fields=left.split()
            if len(fields)<6:
                raise ValueError("invalid mount record")
            device=fields[2]
            underlying=_unescape(fields[3])
            target=_unescape(fields[4])
            options=set(fields[5].split(","))
            if not underlying.startswith("/") or not target.startswith("/"):
                raise ValueError("nonabsolute mount path")
            if ("ro" in options)==("rw" in options):
                raise ValueError("ambiguous read/write mount")
            mounts.append((device,underlying,target,"rw" in options))
        if not mounts:
            raise ValueError("empty mount inventory")
        for protected in paths:
            if not protected.startswith("/") or protected=="/":
                raise ValueError("invalid protected mount")
            exact=[m for m in mounts if m[2]==protected]
            # Require a dedicated exact mount, not simply RO inherited
            # from an ancestor whose source might remain writable.
            if len(exact)!=1 or exact[0][3]:
                raise ValueError("missing exclusive read-only source mount")
            device,underlying,_,_=exact[0]
            for other_device,other_root,other_target,writable in mounts:
                if not writable:
                    continue
                # A nested writable mount shadows the original source.
                if other_target.startswith(protected+"/"):
                    raise ValueError("writable nested mount")
                # A second bind of the SAME filesystem subtree can
                # mutate the original source through a different path.
                if other_device==device and _path_overlaps(
                    underlying,other_root
                ):
                    raise ValueError("writable alias of original source")
        # Bind the successful admission to the entire contemporaneous kernel
        # namespace inventory; callers must repeat after the upgrade stage.
        return hashlib.sha256(mountinfo.encode("utf-8")).hexdigest()
    except (OSError,ValueError,UnicodeError) as exc:
        raise OriginalSourceMountDenied(
            "original source mount admission denied"
        ) from None
