#!/usr/bin/env python3
"""Offline v10 CPython 3.12 Linux x86_64 wheel-dependency provenance.

Generates and audits a bounded, single-ABI, all-transitive wheel SHA-256
lock from an independently isolated pip-download wheelhouse. No code ever
downloads a wheel, starts Docker, sends email or touches live v9 state.

The generated locked requirements contain EXACT version + wheel SHA for
every dependency; required original requirements.txt must be satisfiable,
and every active Requires-Dist edge must resolve in the locked wheelhouse.
The strict original Git commit witness then independently SHA-pins BOTH
requirements.txt and committed lock. Installed runtime verification needs
pip --require-hashes --no-index in an empty venv, independently in CI.

Neither the original requirements nor a hash lock proves benign packages,
whole-OCI reproducibility, cross-platform distribution, upstream package
signatures or a safe user-machine migration. Production flags stay false.
"""
from __future__ import annotations

from dataclasses import dataclass
import email
import hashlib
import hmac
from pathlib import Path
import os
import re
import stat
import subprocess
import sys
import zipfile

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name,parse_wheel_filename
from packaging.tags import sys_tags
from packaging.version import Version

_SHA=re.compile(r"[0-9a-f]{64}\Z")
_COMMIT=re.compile(r"[0-9a-f]{40}\Z")
_LOCK_LINE=re.compile(
    r"(?P<name>[a-z0-9]+(?:-[a-z0-9]+)*)=="
    r"(?P<version>[0-9]+(?:\.[0-9]+)+(?:[a-z0-9.+-]*)?) "
    r"--hash=sha256:(?P<hash>[a-f0-9]{64})\Z"
)
_HEADER=(
    "# Postmaster v10 PREPRODUCTION platform-only SHA-256 wheel lock\n"
    "# CPython 3.12, Linux x86_64, no source builds or mutable VCS deps\n"
    "# Installed via --no-index and a separately verified wheelhouse\n"
    "--only-binary=:all:\n"
    "--require-hashes\n"
)
_MAX_WHEELS=350
_MAX_WHEEL_BYTES=160*1024*1024
_MAX_LOCK_BYTES=96*1024
_MAX_REQUIREMENTS_BYTES=16*1024
_MAX_NAME_LENGTH=220
_MAX_DEPENDENCY_LENGTH=550
_PLATFORM="CPython 3.12 Linux x86_64"
_REQUIRED_DIRECT=frozenset((
    "mcp","uvicorn","starlette","httpx","dnspython",
    "croniter","tzdata","pypdf","cryptography","model2vec",
    "numpy","safetensors","huggingface-hub","tokenizers",
    "mistune","bleach","geoip2",
))


class V10PythonWheelDenied(RuntimeError):
    """No untrusted file paths, wheel bytes or personal information exposed."""


@dataclass(frozen=True)
class VerifiedV10PythonWheelClosure:
    git_source_commit:str
    original_requirements_sha256:str
    original_wheel_lock_sha256:str
    locked_package_count:int
    direct_runtime_packages:int
    python_abi:str=_PLATFORM
    original_git_requirements_and_lock_verified:bool=True
    all_pinned_versions_and_wheel_sha256_present:bool=True
    exact_wheel_payload_hashes_verified:bool=False
    clean_venv_install_verified:bool=False
    independent_base_oci_digest_verified:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _digest(raw:bytes)->str:
    return hashlib.sha256(raw).hexdigest()


def _assert_platform()->None:
    if (
        sys.version_info[:2]!=(3,12)
        or sys.platform!="linux"
        or not hasattr(os,"uname")
        or os.uname().machine not in ("x86_64","amd64")
        or os.geteuid()==0
    ):
        raise V10PythonWheelDenied("exact nonroot Linux x86_64 CPython 3.12 required")


def _reqs(raw:bytes)->dict[str,Requirement]:
    if type(raw) is not bytes or not 1<=len(raw)<=_MAX_REQUIREMENTS_BYTES:
        raise V10PythonWheelDenied("bounded original runtime requirements required")
    try:
        text=raw.decode("utf-8")
        seen={}
        for line in text.splitlines():
            line=line.strip()
            if not line or line.startswith("#"):
                continue
            if (
                len(line)>_MAX_DEPENDENCY_LENGTH or
                line.startswith(("-", ".", "/")) or
                "://" in line or "@" in line or "\\" in line
            ):
                raise ValueError("unapproved direct Python requirement")
            obj=Requirement(line)
            name=canonicalize_name(obj.name)
            if (
                obj.extras or obj.marker or obj.url or name in seen
                or name not in _REQUIRED_DIRECT
            ):
                raise ValueError("unknown direct Python dependency")
            seen[name]=obj
        if set(seen)!=_REQUIRED_DIRECT:
            raise ValueError("missing or new unreviewed original Python requirement")
        return seen
    except (UnicodeError,ValueError,TypeError) as exc:
        raise V10PythonWheelDenied("unreviewed Python requirements declaration") from exc


def _file_bytes(path:Path,max_bytes:int)->bytes:
    if not isinstance(path,Path) or not path.is_absolute():
        raise V10PythonWheelDenied("absolute original wheel/manifest path required")
    try:
        if path.is_symlink() or path.resolve(strict=True)!=path:
            raise V10PythonWheelDenied("linked wheel or original file denied")
        st=path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink!=1
            or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
            or not 1<=st.st_size<=max_bytes
        ):
            raise V10PythonWheelDenied("unsafe mutable or oversized Python source")
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW
                   |getattr(os,"O_CLOEXEC",0))
        with os.fdopen(fd,"rb") as stream:
            before=os.fstat(stream.fileno())
            raw=stream.read(max_bytes+1)
            after=os.fstat(stream.fileno())
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")
        if (
            len(raw)!=st.st_size
            or any(
                getattr(st,f)!=getattr(before,f)
                or getattr(st,f)!=getattr(after,f)
                for f in fields
            )
        ):
            raise V10PythonWheelDenied("Python wheel/source changed while hashing")
        return raw
    except (OSError,ValueError) as exc:
        raise V10PythonWheelDenied("original wheel or manifest source unavailable") from exc


def _metadata(wheel_bytes:bytes,filename:str)->tuple[str,str,list[Requirement],set[str]]:
    """Read strictly bounded wheel metadata, not imported arbitrary code."""
    try:
        name,version,build,tags=parse_wheel_filename(filename)
        if not (tags & set(sys_tags())):
            raise V10PythonWheelDenied("wheel does not match pinned Python/Linux ABI")
        with zipfile.ZipFile(__import__("io").BytesIO(wheel_bytes)) as archive:
            # Only the TOP-LEVEL wheel distribution metadata counts.
            # Real bleach wheels can bundle vendored packages with
            # nested .dist-info/METADATA; those are not second original
            # wheel manifests. Multiple TOP-LEVEL manifests still deny.
            members=[
                info for info in archive.infolist()
                if len(info.filename.split("/"))==2
                and info.filename.split("/")[0].endswith(".dist-info")
                and info.filename.split("/")[1]=="METADATA"
            ]
            if len(members)!=1 or members[0].file_size>512*1024:
                # A canonical public distribution name is safe for CI
                # diagnostics; never disclose filesystem paths, raw
                # metadata or package credentials on refusal.
                raise V10PythonWheelDenied(
                    "missing/ambiguous wheel metadata for "+name+
                    " (count="+str(len(members))+
                    ", bytes="+str(members[0].file_size if members else 0)+")"
                )
            if (
                archive.getinfo(members[0].filename).compress_size>512*1024
                or len(archive.infolist())>8000
            ):
                raise V10PythonWheelDenied("wheel metadata exceeds bound")
            raw=archive.read(members[0],pwd=None)
        meta=email.message_from_bytes(raw)
        if (
            canonicalize_name(meta.get("Name",""))!=name
            or Version(meta.get("Version",""))!=version
        ):
            raise V10PythonWheelDenied("wheel filename does not match signed metadata")
        provides=set()
        for value in meta.get_all("Provides-Extra",[]):
            normalized=canonicalize_name(value)
            if (
                len(value)>80 or
                normalized in provides or
                not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*",normalized)
            ):
                raise V10PythonWheelDenied("ambiguous public Python package extra")
            provides.add(normalized)
        edges=[]
        for value in meta.get_all("Requires-Dist",[]):
            if len(value)>_MAX_DEPENDENCY_LENGTH:
                raise V10PythonWheelDenied("unbounded transitive Python dependency")
            edges.append(Requirement(value))
        return name,str(version),edges,provides
    except (zipfile.BadZipFile,ValueError,TypeError,KeyError,RuntimeError) as exc:
        raise V10PythonWheelDenied("corrupt or unreviewed binary wheel metadata") from exc


def _resolve_wheelhouse(
    *,wheelhouse:Path,requirements_bytes:bytes,
) -> tuple[dict[str,tuple[str,str]],dict[str,list[Requirement]]]:
    _assert_platform()
    direct=_reqs(requirements_bytes)
    if not isinstance(wheelhouse,Path) or not wheelhouse.is_absolute():
        raise V10PythonWheelDenied("isolated absolute wheelhouse required")
    try:
        if (
            wheelhouse.resolve(strict=True)!=wheelhouse
            or wheelhouse.is_symlink()
            or not wheelhouse.is_dir()
            or wheelhouse.stat().st_mode & 0o022
        ):
            raise V10PythonWheelDenied("wheelhouse must be isolated and immutable")
        entries=list(wheelhouse.iterdir())
    except (OSError,ValueError) as exc:
        raise V10PythonWheelDenied("unavailable original wheelhouse") from exc
    if not 17<=len(entries)<=_MAX_WHEELS:
        raise V10PythonWheelDenied("incomplete or unbounded wheelhouse")
    records={}
    edges={}
    provides={}
    for path in entries:
        if (
            not path.name.endswith(".whl")
            or len(path.name)>_MAX_NAME_LENGTH
            or path.name.startswith(".")
        ):
            raise V10PythonWheelDenied("unapproved nonwheel artifact in wheelhouse")
        raw=_file_bytes(path,_MAX_WHEEL_BYTES)
        name,version,dependencies,advertised_extras=_metadata(raw,path.name)
        if name in records:
            # One selected binary per name: no ambiguous architecture
            # or platform wheel alternative may silently be installed.
            raise V10PythonWheelDenied("duplicate/ambiguous wheel distribution")
        records[name]=(version,_digest(raw))
        edges[name]=dependencies
        provides[name]=advertised_extras
    for name,obj in direct.items():
        if name not in records or Version(records[name][0]) not in obj.specifier:
            raise V10PythonWheelDenied("downloaded wheel violates original direct requirement")
    # A dependency like mcp -> pyjwt[crypto] means we must inspect
    # BOTH pyjwt's default Requirements-Dist and every requirement
    # activated by Provides-Extra: crypto. Default checks for all
    # downloaded distributions also reject stray unresolved wheels.
    # This fixed-point closure is bounded by the wheel/extras count
    # and NEVER executes any package code or imports guest plugins.
    todo=[(name,"") for name in records]
    visited=set()
    while todo:
        parent,active_extra=todo.pop()
        if (parent,active_extra) in visited:
            continue
        visited.add((parent,active_extra))
        if len(visited)>_MAX_WHEELS*40:
            raise V10PythonWheelDenied("unbounded optional Python dependency graph")
        if active_extra and active_extra not in provides[parent]:
            raise V10PythonWheelDenied(
                "undeclared required Python extra "+parent
            )
        for dep in edges[parent]:
            if dep.marker and not dep.marker.evaluate({"extra":active_extra}):
                continue
            name=canonicalize_name(dep.name)
            if (
                dep.url is not None
                or name not in records
                or Version(records[name][0]) not in dep.specifier
            ):
                raise V10PythonWheelDenied(
                    "unresolved required Python wheel "+
                    parent+"->"+name+
                    " (present="+str(name in records)+")"
                )
            for extra in dep.extras:
                opt=canonicalize_name(extra)
                if opt not in provides[name]:
                    raise V10PythonWheelDenied(
                        "required Python wheel does not advertise requested extra "+
                        name
                    )
                todo.append((name,opt))
    return records,edges


def generate_wheel_lock(
    *,wheelhouse:Path,original_requirements_bytes:bytes,
    explicit_development_opt_in:bool=False,
)->bytes:
    if explicit_development_opt_in is not True:
        raise V10PythonWheelDenied("explicit dev-only Python lock generation required")
    rows,_=_resolve_wheelhouse(
        wheelhouse=wheelhouse,requirements_bytes=original_requirements_bytes,
    )
    lines=[
        f"{name}=={version} --hash=sha256:{checksum}"
        for name,(version,checksum) in sorted(rows.items())
    ]
    content=(_HEADER+"\n".join(lines)+"\n").encode("utf-8")
    if len(content)>_MAX_LOCK_BYTES:
        raise V10PythonWheelDenied("generated SHA-256 Python wheel lock exceeds budget")
    return content


def audit_python_lock_contents(
    *,original_requirements_bytes:bytes,lock_bytes:bytes,
)->dict:
    _reqs(original_requirements_bytes)
    if (
        type(lock_bytes) is not bytes
        or not len(lock_bytes)<=_MAX_LOCK_BYTES
    ):
        raise V10PythonWheelDenied("bounded original SHA lock required")
    try:
        text=lock_bytes.decode("utf-8")
        if not text.startswith(_HEADER):
            raise V10PythonWheelDenied("not generated pinned platform-only requirements")
        rows=text[len(_HEADER):].splitlines()
        if not 17<=len(rows)<=_MAX_WHEELS or (
            not text.endswith("\n") or "\r" in text
        ):
            raise V10PythonWheelDenied("incomplete/noncanonical Python lock")
        mapping={}
        names=[]
        for row in rows:
            m=_LOCK_LINE.fullmatch(row)
            if m is None:
                raise V10PythonWheelDenied("unversioned/unhashed Python dependency")
            name=m["name"]
            version=m["version"]
            if canonicalize_name(name)!=name or name in mapping:
                raise V10PythonWheelDenied("ambiguous dependency identity")
            # Validate version per PEP440; do not normalize an unsigned
            # guess back to a package fetched elsewhere.
            if str(Version(version))!=version:
                raise V10PythonWheelDenied("noncanonical Python version")
            mapping[name]=(version,m["hash"])
            names.append(name)
        if names!=sorted(names):
            raise V10PythonWheelDenied("out of order or duplicate Python lock")
        direct=_reqs(original_requirements_bytes)
        for name,requirement in direct.items():
            if name not in mapping or Version(mapping[name][0]) not in requirement.specifier:
                raise V10PythonWheelDenied("lock contradicts original direct requirements")
        return {
            "direct_count":len(direct),
            "locked_count":len(mapping),
            "requirements_sha256":_digest(original_requirements_bytes),
            "lock_sha256":_digest(lock_bytes),
            "locked_packages":mapping,
        }
    except (UnicodeError,ValueError,TypeError) as exc:
        raise V10PythonWheelDenied("invalid canonical Python dependency lock") from exc


def audit_original_committed_python_lock(
    *,repo:Path,independent_source_commit:str,
    independent_requirements_sha256:str,independent_lock_sha256:str,
    explicit_development_opt_in:bool=False,
) -> VerifiedV10PythonWheelClosure:
    if (
        explicit_development_opt_in is not True
        or not isinstance(repo,Path) or not repo.is_absolute()
        or type(independent_source_commit) is not str
        or not _COMMIT.fullmatch(independent_source_commit)
        or type(independent_requirements_sha256) is not str
        or not _SHA.fullmatch(independent_requirements_sha256)
        or type(independent_lock_sha256) is not str
        or not _SHA.fullmatch(independent_lock_sha256)
    ):
        raise V10PythonWheelDenied("host original independent Python lock pins required")
    def git(*args):
        try:
            result=subprocess.run(
                ["git","-C",str(repo),*args],capture_output=True,
                check=True,timeout=12,
            )
            if len(result.stdout)>_MAX_LOCK_BYTES:
                raise V10PythonWheelDenied("original Python Git blob too large")
            return result.stdout
        except (OSError,ValueError,subprocess.CalledProcessError,
                subprocess.TimeoutExpired) as exc:
            raise V10PythonWheelDenied("original committed Python lock not found") from exc
    if git("rev-parse","HEAD").decode("ascii").strip()!=independent_source_commit:
        raise V10PythonWheelDenied("checkout differs from host-pinned Python source commit")
    requirements=git("show",independent_source_commit+":requirements.txt")
    lock=git("show",independent_source_commit+":ci/v10-python-linux-cp312.lock")
    actual_reqs=_file_bytes(repo/"requirements.txt",_MAX_REQUIREMENTS_BYTES)
    actual_lock=_file_bytes(repo/"ci"/"v10-python-linux-cp312.lock",_MAX_LOCK_BYTES)
    if (
        not hmac.compare_digest(requirements,actual_reqs)
        or not hmac.compare_digest(lock,actual_lock)
        or not hmac.compare_digest(_digest(requirements),independent_requirements_sha256)
        or not hmac.compare_digest(_digest(lock),independent_lock_sha256)
    ):
        raise V10PythonWheelDenied("host pin and immutable original Git Python source mismatch")
    result=audit_python_lock_contents(
        original_requirements_bytes=requirements,lock_bytes=lock,
    )
    return VerifiedV10PythonWheelClosure(
        git_source_commit=independent_source_commit,
        original_requirements_sha256=result["requirements_sha256"],
        original_wheel_lock_sha256=result["lock_sha256"],
        locked_package_count=result["locked_count"],
        direct_runtime_packages=result["direct_count"],
    )


def audit_actual_offline_wheelhouse(
    *,wheelhouse:Path,original_requirements_bytes:bytes,
    original_lock_bytes:bytes,explicit_development_opt_in:bool=False,
)->dict:
    """Strict cryptographic wheel artifact proof before pip --no-index installs."""
    if explicit_development_opt_in is not True:
        raise V10PythonWheelDenied("explicit private offline wheel audit required")
    locked=audit_python_lock_contents(
        original_requirements_bytes=original_requirements_bytes,
        lock_bytes=original_lock_bytes,
    )
    records,_=_resolve_wheelhouse(
        wheelhouse=wheelhouse,requirements_bytes=original_requirements_bytes,
    )
    if records!=locked["locked_packages"]:
        raise V10PythonWheelDenied(
            "original Python wheelhouse bytes differ from Git-locked SHA-256"
        )
    return {
        "locked_package_count":len(records),
        "direct_runtime_packages":len(_REQUIRED_DIRECT),
        "actual_wheel_bytes_sha256_verified":True,
        "offline_hash_only_pip_install_required":True,
        "python_abi":_PLATFORM,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10PythonWheelDenied","VerifiedV10PythonWheelClosure",
    "generate_wheel_lock","audit_python_lock_contents",
    "audit_original_committed_python_lock","audit_actual_offline_wheelhouse",
]
