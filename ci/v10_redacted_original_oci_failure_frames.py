"""Redacted CI-only original OCI failure location, never raw fixture evidence.

Only local ephemeral GH Actions generated test-log text. Prints the Python
exception *class* and reviewed source basenames/line numbers/function names.
Never prints exception messages, stack source lines, full paths, SQL values,
host owner keys, credentials, JWTs, signed release/Compose bytes or HMAC.
"""
from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

_DENY="redacted original OCI synthetic CI diagnostic refused"
_PATH=re.compile(
    r'^  File "(/opt/(?:postmaster|venv)/[^"\r\n]{1,250})",'
    r' line ([1-9][0-9]{0,4}), in ([A-Za-z_][A-Za-z0-9_]{0,80})$'
)
_CLASS=re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]{0,100}(?:Error|Denied|Exception)):"
)
_BASENAME=re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_PREFIX="v10-real-original-oci-handoff-"
_LIMIT=2*1024*1024


class V10SyntheticRedactedLogDenied(PermissionError):
    pass


def _deny()->None:
    raise V10SyntheticRedactedLogDenied(_DENY)


def redact_ci_original_oci_test_failure(raw:str)->tuple[str,...]:
    """Fail closed on oversized/private/fake fragments; output bounded labels."""
    if type(raw) is not str or len(raw)>_LIMIT:
        _deny()
    active=False
    names=[]
    failure=None
    for line in raw.splitlines():
        if line.startswith(("ERROR:","FAIL:")):
            active=True
        elif line.startswith(("Ran ","FAILED ","OK")):
            active=False
        if not active:
            continue
        match=_PATH.fullmatch(line)
        if match:
            name=PurePosixPath(match[1]).name
            if _BASENAME.fullmatch(name):
                names.append((name,match[2],match[3]))
        else:
            error=_CLASS.match(line)
            if error:
                failure=error[1]
    result=[]
    if failure is not None:
        result.append("Synthetic-only exception class: "+failure)
    for name,number,function in names[-10:]:
        result.append(
            "Synthetic-only reviewed code frame: "
            +name+" "+number+" "+function
        )
    return tuple(result)


def main(argv:list[str]|None=None)->int:
    args=sys.argv[1:] if argv is None else argv
    try:
        if (
            os.getenv("GITHUB_ACTIONS")!="true"
            or len(args)!=1 or sys.platform!="linux"
            or not isinstance(args[0],str)
        ):
            _deny()
        path=Path(args[0])
        if (
            not path.is_absolute() or path.parent!=Path("/tmp")
            or not path.name.startswith(_PREFIX)
            or not path.name.endswith(".log")
            or path.is_symlink() or not path.is_file()
        ):
            _deny()
        info=path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid!=os.geteuid()
            or info.st_nlink!=1
            or info.st_size>_LIMIT
            or not 1<=info.st_size
        ):
            _deny()
        with path.open("rb") as stream:
            raw=stream.read(_LIMIT+1)
        if len(raw)!=info.st_size or len(raw)>_LIMIT:
            _deny()
        for row in redact_ci_original_oci_test_failure(
            raw.decode("utf-8",errors="replace"),
        ):
            print(row)
        return 0
    except BaseException:
        print(_DENY,file=sys.stderr)
        return 71


if __name__=="__main__":
    sys.exit(main())
