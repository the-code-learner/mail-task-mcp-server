#!/usr/bin/env python3
"""Development-only provenance gate for the actual Rust Wasmtime Runner.

For real v10 release reproducibility the full cargo crates.io dependency
graph MUST be frozen in plugin-runner/Cargo.lock and verified against
the independently selected original Git commit. A Cargo.toml semver
constraint (even Wasmtime =48.0.11) is not transitive reproducibility.
This verifier is non-mutating and never calls cargo or writes to v9/data.
Cargo --locked actual compilation is a SEPARATE mandatory CI witness.

Note: Cargo.lock captures package versions and registry checksums but
does NOT pin a compiler toolchain, container base digest, Python wheel
hashes, a package registry trust transparency history or a production
signing key. This is one subsystem-only attestation.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import subprocess
import tomllib

_SHA=re.compile(r"[a-f0-9]{64}\Z")
_COMMIT=re.compile(r"[a-f0-9]{40}\Z")
_CHECKSUM=re.compile(r"[a-f0-9]{64}\Z")
_INDEX="registry+https://github.com/rust-lang/crates.io-index"
_REGISTRY_NAMES=frozenset({"sha2","wat","serde_json","libc","tokio","wasmtime"})
_MAX_LOCK_BYTES=3*1024*1024
_MAX_MANIFEST_BYTES=128*1024
_MIN_LOCKED_PACKAGES=64
_MAX_LOCKED_PACKAGES=2000


class V10FrozenCargoDenied(RuntimeError):
    """No original Rust dependency graph release admission."""


@dataclass(frozen=True)
class VerifiedV10RustDependencyClosure:
    source_commit_sha:str
    cargo_manifest_sha256:str
    cargo_lock_sha256:str
    cargo_package_count:int
    registry_locked_packages:int
    pinned_wasmtime_version:str
    original_root_package:str
    source_pinned_cargo_lock_verified:bool=True
    all_registry_versions_and_checksums_pinned:bool=True
    cargo_locked_build_and_test_verified:bool=False
    independent_rust_compiler_toolchain_verified:bool=False
    python_dependency_lock_verified:bool=False
    independent_oci_base_digest_verified:bool=False
    production_ready:bool=False
    live_cutover_authorized:bool=False


def _sha(data:bytes)->str:
    return hashlib.sha256(data).hexdigest()


def audit_rust_runner_lock_contents(
    *,cargo_manifest_bytes:bytes,cargo_lock_bytes:bytes,
) -> dict:
    """Parse actual Cargo.toml + Cargo.lock (not a fabricated version list)."""
    if (
        type(cargo_manifest_bytes) is not bytes
        or type(cargo_lock_bytes) is not bytes
        or not 1<=len(cargo_manifest_bytes)<=_MAX_MANIFEST_BYTES
        or not 1<=len(cargo_lock_bytes)<=_MAX_LOCK_BYTES
    ):
        raise V10FrozenCargoDenied("bounded original Cargo manifest and lock required")
    try:
        cargo=tomllib.loads(cargo_manifest_bytes.decode("utf-8"))
        lock=tomllib.loads(cargo_lock_bytes.decode("utf-8"))
    except (ValueError,TypeError,UnicodeError,OverflowError) as exc:
        raise V10FrozenCargoDenied("malformed original Rust Cargo dependency graph") from exc
    package=cargo.get("package")
    dependencies=cargo.get("dependencies")
    if (
        type(package) is not dict or type(dependencies) is not dict
        or package.get("name")!="postmaster-plugin-runner"
        or package.get("edition")!="2024"
        or package.get("rust-version")!="1.95.0"
        or package.get("version")!="0.1.0"
        or set(dependencies)!=_REGISTRY_NAMES
        or any(name in cargo for name in ("replace","patch","workspace"))
        or dependencies.get("wasmtime")!={{
            "version":"=48.0.11",
            "default-features":False,
            "features":["anyhow","std","runtime","cranelift","component-model"],
        }}
    ):
        raise V10FrozenCargoDenied("original Wasmtime crate declaration not reviewed")
    for value in dependencies.values():
        if isinstance(value,str):
            if not value or "git" in value or "path" in value:
                raise V10FrozenCargoDenied("unreviewed Rust direct dependency input")
        elif type(value) is dict:
            if (
                any(key in value for key in ("git","path","registry"))
                or any(
                    type(entry) not in (str,int,bool,list)
                    for entry in value.values()
                )
            ):
                raise V10FrozenCargoDenied("untrusted Rust dependency override")
        else:
            raise V10FrozenCargoDenied("invalid Cargo dependency definition")
    rows=lock.get("package")
    if (
        set(lock)!={"version","package"}
        or type(lock.get("version")) is not int
        or lock["version"]!=4
        or type(rows) is not list
        or not _MIN_LOCKED_PACKAGES<=len(rows)<=_MAX_LOCKED_PACKAGES
    ):
        raise V10FrozenCargoDenied("Cargo v4 complete package lock required")
    identities=set()
    original=None
    registry_count=0
    saw_wasmtime=False
    for row in rows:
        if (
            type(row) is not dict
            or not {"name","version"}<=set(row)
            or type(row["name"]) is not str
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,100}",row["name"])
            or type(row["version"]) is not str
            or not re.fullmatch(
                r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9_.-]+)?",
                row["version"],
            )
            or any(key not in {"name","version","source","checksum","dependencies"}
                   for key in row)
        ):
            raise V10FrozenCargoDenied("noncanonical or unknown Cargo package record")
        ident=(row["name"],row["version"],row.get("source"))
        if ident in identities:
            raise V10FrozenCargoDenied("duplicate name/version/registry Rust dependency")
        identities.add(ident)
        if row["name"]=="postmaster-plugin-runner":
            if original is not None or (
                row["version"]!="0.1.0"
                or set(row)!={"name","version","dependencies"}
                or type(row["dependencies"]) is not list
                or set(row["dependencies"])!=_REGISTRY_NAMES
            ):
                raise V10FrozenCargoDenied("original first-party Runner graph changed")
            original=row
        else:
            if (
                row.get("source")!=_INDEX
                or type(row.get("checksum")) is not str
                or not _CHECKSUM.fullmatch(row["checksum"])
                or (row.get("dependencies") is not None
                    and (
                        type(row["dependencies"]) is not list
                        or any(type(x) is not str or len(x)>200
                               for x in row["dependencies"])
                    ))
            ):
                raise V10FrozenCargoDenied(
                    "untrusted git/path/unchecksummed transitive Rust crate"
                )
            registry_count+=1
        if row["name"]=="wasmtime":
            if saw_wasmtime or row["version"]!="48.0.11":
                raise V10FrozenCargoDenied("unreviewed Wasmtime engine version")
            saw_wasmtime=True
    if (
        original is None
        or not saw_wasmtime
        or registry_count!=len(rows)-1
        or any(
            not any(x[0]==name for x in identities)
            for name in _REGISTRY_NAMES
        )
    ):
        raise V10FrozenCargoDenied("root Rust package or pinned Wasmtime dependency missing")
    return {
        "cargo_manifest_sha256":_sha(cargo_manifest_bytes),
        "cargo_lock_sha256":_sha(cargo_lock_bytes),
        "cargo_package_count":len(rows),
        "registry_locked_packages":registry_count,
        "pinned_wasmtime_version":"48.0.11",
    }


def _private_tracked_bytes(path:Path,max_bytes:int)->bytes:
    try:
        if not isinstance(path,Path) or not path.is_absolute():
            raise V10FrozenCargoDenied("independent absolute Cargo path required")
        if path.is_symlink() or path.resolve(strict=True)!=path:
            raise V10FrozenCargoDenied("linked Rust dependency lock source")
        first=path.lstat()
        if (
            not stat.S_ISREG(first.st_mode)
            or first.st_mode & (stat.S_IWGRP|stat.S_IWOTH)
            or first.st_nlink!=1
            or not 1<=first.st_size<=max_bytes
        ):
            raise V10FrozenCargoDenied("mutable or unbounded Rust Cargo source")
        fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW
                   |getattr(os,"O_CLOEXEC",0))
        with os.fdopen(fd,"rb") as stream:
            before=os.fstat(stream.fileno())
            raw=stream.read(max_bytes+1)
            after=os.fstat(stream.fileno())
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")
        if (
            len(raw)!=first.st_size
            or any(
                getattr(first,k)!=getattr(before,k)
                or getattr(first,k)!=getattr(after,k)
                for k in fields
            )
        ):
            raise V10FrozenCargoDenied("Rust Cargo source changed while verified")
        return raw
    except (OSError,ValueError) as exc:
        raise V10FrozenCargoDenied("unavailable source-pinned Cargo dependency file") from exc


def _git(repo:Path,*args:str)->bytes:
    try:
        result=subprocess.run(
            ["git","-C",str(repo),*args],capture_output=True,check=True,
            timeout=15,
        )
        if len(result.stdout)>_MAX_LOCK_BYTES:
            raise V10FrozenCargoDenied("original committed Cargo blob exceeds budget")
        return result.stdout
    except (OSError,subprocess.CalledProcessError,
            subprocess.TimeoutExpired,ValueError) as exc:
        raise V10FrozenCargoDenied("original committed Cargo file was not pinned") from exc


def audit_original_committed_cargo_lock(
    *,repo:Path,independent_source_commit:str,
    independent_lock_sha256:str,independent_manifest_sha256:str,
    explicit_development_opt_in:bool=False,
)->VerifiedV10RustDependencyClosure:
    """Read only: checkout Cargo.lock MUST equal independently selected Git blob."""
    if (
        explicit_development_opt_in is not True
        or not isinstance(repo,Path) or not repo.is_absolute()
        or type(independent_source_commit) is not str
        or not _COMMIT.fullmatch(independent_source_commit)
        or type(independent_lock_sha256) is not str
        or not _SHA.fullmatch(independent_lock_sha256)
        or type(independent_manifest_sha256) is not str
        or not _SHA.fullmatch(independent_manifest_sha256)
    ):
        raise V10FrozenCargoDenied("independently pinned original Rust source required")
    if (
        _git(repo,"rev-parse","HEAD").decode("ascii").strip()
        != independent_source_commit
    ):
        raise V10FrozenCargoDenied("Cargo source checkout not original pinned Git commit")
    original_manifest=_git(
        repo,"show",independent_source_commit+":plugin-runner/Cargo.toml"
    )
    original_lock=_git(
        repo,"show",independent_source_commit+":plugin-runner/Cargo.lock"
    )
    host_manifest=_private_tracked_bytes(
        repo/"plugin-runner"/"Cargo.toml",_MAX_MANIFEST_BYTES
    )
    host_lock=_private_tracked_bytes(
        repo/"plugin-runner"/"Cargo.lock",_MAX_LOCK_BYTES
    )
    if not (
        hmac.compare_digest(host_manifest,original_manifest)
        and hmac.compare_digest(host_lock,original_lock)
        and hmac.compare_digest(_sha(host_manifest),independent_manifest_sha256)
        and hmac.compare_digest(_sha(host_lock),independent_lock_sha256)
    ):
        raise V10FrozenCargoDenied(
            "original Cargo dependency bytes do not equal immutable Git and host pins"
        )
    graph=audit_rust_runner_lock_contents(
        cargo_manifest_bytes=original_manifest,cargo_lock_bytes=original_lock
    )
    return VerifiedV10RustDependencyClosure(
        source_commit_sha=independent_source_commit,
        cargo_manifest_sha256=graph["cargo_manifest_sha256"],
        cargo_lock_sha256=graph["cargo_lock_sha256"],
        cargo_package_count=graph["cargo_package_count"],
        registry_locked_packages=graph["registry_locked_packages"],
        pinned_wasmtime_version="48.0.11",
        original_root_package="postmaster-plugin-runner",
    )


__all__=[
    "V10FrozenCargoDenied","VerifiedV10RustDependencyClosure",
    "audit_rust_runner_lock_contents",
    "audit_original_committed_cargo_lock",
]
