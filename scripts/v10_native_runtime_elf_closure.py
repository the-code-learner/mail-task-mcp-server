#!/usr/bin/env python3
"""Fail-closed, static original Rust/C + ephemeral native runtime rootfs gate.

Development/CI ONLY: review actual bytes of every native SONAME and the GNU
loader used by previously Git-source+Ed25519-pinned Rust/C executables. No ldd,
dlopen, Docker, container execution, native binary execution, network, mail,
migrations or production signing key. GNU version *names* are checked against
corresponding provider exports; this is not a full symbol-resolution audit.
The CI OS packages are NOT pinned to an original independently reproducible
Linux base digest. This tool therefore NEVER authorizes a runnable OCI image.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from v10_actual_core_runner_dev_oci import _json, _SHA
from v10_original_native_elf_linkage_gate import (
    V10NativeLinkageDenied, _DOMAIN as _ABI_DOMAIN,
    _DYNAMIC, _DT_AUDIT, _DT_AUXILIARY, _DT_DEPAUDIT, _DT_FILTER,
    _DT_FLAGS, _DT_NEEDED, _DT_NULL, _DT_RPATH, _DT_RUNPATH,
    _DT_SONAME, _DT_STRTAB, _DT_STRSZ, _DT_TEXTREL, _DF_TEXTREL,
    _INTERP, _MAX_DYNAMIC, _MAX_SONAMES, _MAX_STRTAB,
    _PF_X, _PT_DYNAMIC, _PT_GNU_RELRO, _PT_GNU_STACK, _PT_INTERP,
    _REVIEWED_EXTERNAL, _headers, _read_actual_native, _soname,
    _vaddr_to_offset, audit_original_native_linkage_receipt,
)

# Do not call any dynamic linker. These are ELF's documented version records.
_DT_VERDEF=0x6ffffffc
_DT_VERDEFNUM=0x6ffffffd
_DT_VERNEED=0x6ffffffe
_DT_VERNEEDNUM=0x6fffffff
_VERNEED=struct.Struct("<HHIII")       # 16 bytes
_VERNAUX=struct.Struct("<IHHII")       # 16 bytes
_VERDEF=struct.Struct("<HHHHIII")      # 20 bytes
_VERDAUX=struct.Struct("<II")          # 8 bytes
_MAX_VERSION_RECORDS=1024
_SONAME_DIR="lib/x86_64-linux-gnu"
_LOADER_REL="lib64/ld-linux-x86-64.so.2"
_KIND="postmaster.v10.preproduction.ci-native-runtime-closure.v1"
_DOMAIN=b"postmaster.v10.dev.ci-native-library-closure.v1\x00"
_MAX_FILES=20
_MAX_LIBRARY_BYTES=64*1024*1024


class V10NativeClosureDenied(RuntimeError):
    """No production rootfs trust is authorized by this CI-only gate."""


def _deny(text):
    raise V10NativeClosureDenied(text)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _one(tags,key,required=False):
    items=tags.get(key,[])
    if len(items)>1 or (required and len(items)!=1):
        _deny("duplicate or missing ELF64 dynamic linker property")
    return items[0] if items else None


def _dynamic(raw):
    try:
        e,segments=_headers(raw)
        dyns=[x for x in segments if x[0]==_PT_DYNAMIC]
        stacks=[x for x in segments if x[0]==_PT_GNU_STACK]
        if len(dyns)!=1 or len(stacks)!=1 or stacks[0][1] & _PF_X:
            _deny("ELF library has missing/unsafe dynamic header or executable stack")
        if len([x for x in segments if x[0]==_PT_GNU_RELRO])!=1:
            _deny("ELF library lacks expected GNU RELRO")
        p=dyns[0]
        if p[4]==0 or p[4]%_DYNAMIC.size or p[4]//_DYNAMIC.size>_MAX_DYNAMIC:
            _deny("malformed ELF64 dynamic table")
        tags={}
        terminated=False
        for i in range(p[4]//_DYNAMIC.size):
            tag,val=_DYNAMIC.unpack_from(raw,p[2]+i*_DYNAMIC.size)
            if tag==_DT_NULL:
                terminated=True
                break
            if tag in (_DT_RPATH,_DT_RUNPATH,_DT_TEXTREL,_DT_AUDIT,
                       _DT_DEPAUDIT,_DT_FILTER,_DT_AUXILIARY):
                _deny("native library contains unsafe dynamic linker injection flag")
            tags.setdefault(tag,[]).append(val)
        if not terminated or (_one(tags,_DT_FLAGS) or 0) & _DF_TEXTREL:
            _deny("unsafe/unterminated native dynamic linker table")
        string_addr=_one(tags,_DT_STRTAB,required=True)
        string_size=_one(tags,_DT_STRSZ,required=True)
        if not 1<=string_size<=_MAX_STRTAB:
            _deny("unbounded dynamic ELF string table")
        strings=_vaddr_to_offset(segments,string_addr,string_size,raw)
        return e,segments,tags,strings,string_size
    except V10NativeLinkageDenied as exc:
        raise V10NativeClosureDenied("invalid native ELF64 linked object") from exc


def _vlabel(raw,start,length,index):
    if type(index) is not int or not 0<=index<length:
        _deny("invalid version reference string offset")
    pos=start+index
    end=raw.find(b"\x00",pos,start+length)
    if end<0 or end==pos or end-pos>128:
        _deny("unsafe GNU symbol version string")
    try:
        value=raw[pos:end].decode("ascii")
    except UnicodeError as exc:
        raise V10NativeClosureDenied("non-ASCII GNU symbol version") from exc
    if not all(c.isalnum() or c in "._+-" for c in value) or "/" in value:
        _deny("unsafe GNU symbol version reference")
    return value


def _requirement_versions(raw,segments,tags,strings,size):
    loc=_one(tags,_DT_VERNEED)
    count=_one(tags,_DT_VERNEEDNUM)
    if (loc is None)!=(count is None):
        _deny("unpaired GNU version need table")
    if loc is None:
        return {}
    if not type(count) is int or not 1<=count<=_MAX_VERSION_RECORDS:
        _deny("invalid GNU version need record count")
    result={}
    cursor=0
    for i in range(count):
        try:
            offset=_vaddr_to_offset(segments,loc+cursor,_VERNEED.size,raw)
            version,naux,name,aux,next_rec=_VERNEED.unpack_from(raw,offset)
            if version!=1 or not 1<=naux<=_MAX_SONAMES:
                _deny("invalid GNU version need entry")
            soname=_soname(raw,strings,size,name)
            if soname in result:
                _deny("duplicate GNU version provider")
            versions=[]
            local=aux
            for j in range(naux):
                if local<0 or local>256*1024:
                    _deny("unbounded GNU version aux offset")
                apos=_vaddr_to_offset(segments,loc+cursor+local,_VERNAUX.size,raw)
                _,flags,_,version_name,next_aux=_VERNAUX.unpack_from(raw,apos)
                value=_vlabel(raw,strings,size,version_name)
                if value in versions:
                    _deny("duplicate GNU version requirement")
                versions.append(value)
                if j<naux-1 and (next_aux<_VERNAUX.size or next_aux>16384):
                    _deny("invalid GNU version auxiliary chain")
                if j==naux-1 and next_aux:
                    _deny("GNU version auxiliary chain exceeds declared count")
                local+=next_aux
            result[soname]=versions
            if i<count-1 and (next_rec<_VERNEED.size or next_rec>256*1024):
                _deny("invalid GNU version next record")
            if i==count-1 and next_rec:
                _deny("GNU version need count does not match linked records")
            cursor+=next_rec
        except V10NativeLinkageDenied as exc:
            raise V10NativeClosureDenied("malformed GNU version need offsets") from exc
    return result


def _provider_versions(raw,segments,tags,strings,size):
    loc=_one(tags,_DT_VERDEF)
    count=_one(tags,_DT_VERDEFNUM)
    if (loc is None)!=(count is None):
        _deny("unpaired GNU provider version table")
    if loc is None:
        return []
    if not type(count) is int or not 1<=count<=_MAX_VERSION_RECORDS:
        _deny("unbounded GNU provider version definition count")
    result=[]
    cursor=0
    for i in range(count):
        try:
            off=_vaddr_to_offset(segments,loc+cursor,_VERDEF.size,raw)
            ver,flags,ndx,naux,_,aux,next_rec=_VERDEF.unpack_from(raw,off)
            if ver!=1 or not 1<=naux<=16 or ndx<1:
                _deny("invalid GNU version provider definition")
            local=aux
            for j in range(naux):
                vpos=_vaddr_to_offset(segments,loc+cursor+local,_VERDAUX.size,raw)
                name,next_aux=_VERDAUX.unpack_from(raw,vpos)
                value=_vlabel(raw,strings,size,name)
                if value not in result:
                    result.append(value)
                if j<naux-1 and (next_aux<_VERDAUX.size or next_aux>4096):
                    _deny("malformed GNU version definition auxiliary link")
                if j==naux-1 and next_aux:
                    _deny("GNU version definition has undeclared aliases")
                local+=next_aux
            if i<count-1 and (next_rec<_VERDEF.size or next_rec>256*1024):
                _deny("invalid GNU provider version chain")
            if i==count-1 and next_rec:
                _deny("GNU provider version count mismatch")
            cursor+=next_rec
        except V10NativeLinkageDenied as exc:
            raise V10NativeClosureDenied("malformed GNU provider version offsets") from exc
    return sorted(result)


def scan_original_elf_abi_versions(*,binary:Path,expected_soname:str|None=None):
    """Static ELF64 GNU version requirements/exports; no binary execution."""
    try:
        raw=_read_actual_native(binary)
    except V10NativeLinkageDenied as exc:
        raise V10NativeClosureDenied("untrusted native ELF file") from exc
    e,segments,tags,strings,size=_dynamic(raw)
    needed=[]
    for offset in tags.get(_DT_NEEDED,[]):
        try:
            soname=_soname(raw,strings,size,offset)
        except V10NativeLinkageDenied as exc:
            raise V10NativeClosureDenied("unsafe ELF DT_NEEDED") from exc
        if soname in needed or soname not in _REVIEWED_EXTERNAL:
            _deny("unreviewed or duplicate dynamic library reference")
        needed.append(soname)
    if len(needed)>_MAX_SONAMES:
        _deny("oversized ELF dependency list")
    if expected_soname is not None:
        # GNU libc.so.6 can itself be invoked as a program and legitimately
        # has PT_INTERP. Only its exact original GNU loader is accepted here;
        # arbitrary native shared libraries cannot select their own loader.
        interpreters=[s for s in segments if s[0]==_PT_INTERP]
        if e[1]!=3 or len(interpreters)>1:
            _deny("ambiguous native shared library ABI or interpreter")
        if interpreters:
            p=interpreters[0]
            if expected_soname!="libc.so.6" or raw[p[2]:p[2]+p[4]]!=_INTERP.encode()+b"\x00":
                _deny("unexpected libc shared library interpreter")
        value=_one(tags,_DT_SONAME,required=True)
        try:
            actual=_soname(raw,strings,size,value)
        except V10NativeLinkageDenied as exc:
            raise V10NativeClosureDenied("malformed shared library SONAME") from exc
        if actual!=expected_soname:
            _deny("different ELF library SONAME than independently selected path")
    else:
        if _one(tags,_DT_SONAME) is not None:
            _deny("unexpected executable SONAME")
        interp=[s for s in segments if s[0]==_PT_INTERP]
        if len(interp)!=1:
            _deny("missing actual executable loader")
        p=interp[0]
        if raw[p[2]:p[2]+p[4]]!=_INTERP.encode()+b"\x00":
            _deny("unexpected actual native ELF interpreter")
    requirements=_requirement_versions(raw,segments,tags,strings,size)
    if not set(requirements).issubset(set(needed)):
        _deny("GNU version needs unlisted dependency provider")
    exports=_provider_versions(raw,segments,tags,strings,size)
    return {
        "elf_sha256":_sha(raw),
        "soname":expected_soname,
        "needed_sonames":needed,
        "required_versions":{name:requirements[name] for name in sorted(requirements)},
        "exported_version_names":exports,
        "architecture":"linux/amd64",
        "fully_linked_symbol_relocations_checked":False,
    }


def _runtime_library_path(soname):
    if soname not in _REVIEWED_EXTERNAL:
        _deny("unsanctioned external ELF SONAME")
    return _SONAME_DIR+"/"+soname


def _scan_exact_root(rootfs):
    if not isinstance(rootfs,Path) or not rootfs.is_absolute():
        _deny("independently selected absolute private CI rootfs required")
    try:
        if rootfs.is_symlink() or rootfs.resolve(strict=True)!=rootfs:
            _deny("symlinked or ambiguous CI rootfs")
        rootstat=rootfs.lstat()
        if not stat.S_ISDIR(rootstat.st_mode) or rootstat.st_mode & 0o022:
            _deny("untrusted writable CI rootfs directory")
        seen=set()
        dirs=set()
        for folder,names,files in os.walk(rootfs,followlinks=False):
            here=Path(folder)
            dstat=here.lstat()
            if not stat.S_ISDIR(dstat.st_mode) or dstat.st_mode & 0o022:
                _deny("untrusted rootfs directory")
            dirs.add(here.relative_to(rootfs).as_posix())
            for name in names:
                child=here/name
                if child.is_symlink() or not stat.S_ISDIR(child.lstat().st_mode):
                    _deny("foreign rootfs directory, mount or symlink")
            for name in files:
                child=here/name
                rel=child.relative_to(rootfs).as_posix()
                if child.is_symlink() or not stat.S_ISREG(child.lstat().st_mode):
                    _deny("foreign rootfs member or symlink")
                if child.lstat().st_nlink!=1:
                    _deny("untrusted hardlinked rootfs member")
                seen.add(rel)
                if len(seen)>_MAX_FILES:
                    _deny("excessive unexpected rootfs native files")
        if dirs!={".","lib","lib/x86_64-linux-gnu","lib64"}:
            _deny("unreviewed rootfs directory structure")
        return seen
    except OSError as exc:
        raise V10NativeClosureDenied("CI rootfs inaccessible") from exc


def scan_pinned_native_runtime_rootfs(
    *,rootfs:Path,runner_elf:Path,launcher_elf:Path,
    expected_runner_sha256:str,expected_launcher_sha256:str,
    expected_runner_needed:list,expected_launcher_needed:list,
    independently_pinned_library_sha256:dict,
)->dict:
    """Verify exact staged lib bytes and transitive GNU version-name closure.

    The caller MUST bind these independently provided pins to its own host
    signature and verified *original* Git+OCI ELF provenance before release.
    Never derives acceptable external library SHA from untrusted OCI metadata.
    """
    if (
        any(type(x) is not str or not _SHA.fullmatch(x) for x in
            (expected_runner_sha256,expected_launcher_sha256))
        or type(expected_runner_needed) is not list
        or type(expected_launcher_needed) is not list
        or type(independently_pinned_library_sha256) is not dict
    ):
        _deny("missing independent original runtime closure inputs")
    all_files=_scan_exact_root(rootfs)
    runner=scan_original_elf_abi_versions(binary=runner_elf)
    launcher=scan_original_elf_abi_versions(binary=launcher_elf)
    if (
        runner["elf_sha256"]!=expected_runner_sha256
        or launcher["elf_sha256"]!=expected_launcher_sha256
        or runner["needed_sonames"]!=expected_runner_needed
        or launcher["needed_sonames"]!=expected_launcher_needed
    ):
        _deny("runtime rootfs not matched to originally signed native executables")
    pending=set(runner["needed_sonames"]+launcher["needed_sonames"])
    reports={}
    while pending:
        soname=sorted(pending)[0]
        pending.remove(soname)
        if soname in reports:
            continue
        if len(reports)>=_MAX_FILES-1:
            _deny("oversized transitive ELF dynamic dependency closure")
        relative=_runtime_library_path(soname)
        if relative not in all_files:
            _deny("unresolved transitive ELF shared library in CI rootfs")
        data=scan_original_elf_abi_versions(
            binary=rootfs/relative,expected_soname=soname)
        reports[soname]=data
        pending.update(x for x in data["needed_sonames"] if x not in reports)
    required_files={_runtime_library_path(name) for name in reports}
    required_files.add(_LOADER_REL)
    if all_files!=required_files:
        _deny("extra or missing library bytes in minimal source-ABI rootfs")
    if set(independently_pinned_library_sha256)!=required_files:
        _deny("exact expected external native artifact inventory required")
    for rel in sorted(required_files):
        sha=independently_pinned_library_sha256[rel]
        if type(sha) is not str or not _SHA.fullmatch(sha):
            _deny("native library not independently SHA256 pinned")
        obj=scan_original_elf_abi_versions(
            binary=rootfs/rel,expected_soname="ld-linux-x86-64.so.2"
                if rel==_LOADER_REL else rel.rsplit("/",1)[1])
        if obj["elf_sha256"]!=sha:
            _deny("native library file differs from independent approved digest")
        if rel==_LOADER_REL and "ld-linux-x86-64.so.2" not in reports:
            _deny("ELF interpreter not in actual transitive closure")
    if independently_pinned_library_sha256[_LOADER_REL]!=independently_pinned_library_sha256[_runtime_library_path("ld-linux-x86-64.so.2")]:
        _deny("PT_INTERP loader bytes differ from dependency SONAME loader bytes")
    providers={"runner":runner,"launcher":launcher}
    providers.update(reports)
    edges=[]
    for owner,report in sorted(providers.items()):
        for soname,need in sorted(report["required_versions"].items()):
            provider=reports.get(soname)
            if provider is None:
                _deny("ELF GNU version required from missing library")
            provided=set(provider["exported_version_names"])
            for version in need:
                if version not in provided:
                    _deny("ELF GNU symbol version name missing from actual provider")
                edges.append((owner,soname,version))
    return {
        "kind":_KIND,
        "architecture":"linux/amd64",
        "elf_dynamic_loader_sha256":independently_pinned_library_sha256[_LOADER_REL],
        "actual_original_runner_sha256":runner["elf_sha256"],
        "actual_original_launcher_sha256":launcher["elf_sha256"],
        "native_libraries":{name:{
            "relative_path":_runtime_library_path(name),
            "sha256":reports[name]["elf_sha256"],
            "needed_sonames":reports[name]["needed_sonames"],
            "required_versions":reports[name]["required_versions"],
            "exported_version_names_sha256":_sha(_json(reports[name]["exported_version_names"])),
        } for name in sorted(reports)},
        "rootfs_library_manifest":{rel:independently_pinned_library_sha256[rel] for rel in sorted(required_files)},
        "gnu_required_version_name_edges":sorted(edges),
        "all_declared_direct_and_transitive_sonames_present":True,
        "all_ci_staged_native_file_bytes_sha256_verified":True,
        "gnu_version_names_resolved_against_actual_providers":True,
        "full_elf_relocations_verified":False,
        "os_package_source_digest_pinned":False,
        "python_runtime_in_rootfs_verified":False,
        "container_base_image_verified":False,
        "oci_image_can_execute":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def create_ci_original_native_rootfs_receipt(
    *,rootfs:Path,signed_original_abi_receipt:bytes,
    original_abi_signature:bytes,original_abi_inputs:dict,
    independently_pinned_library_sha256:dict,
    explicit_development_opt_in:bool=False,
)->bytes:
    """Return canonical data for independent CI signing, NOT release trust."""
    if explicit_development_opt_in is not True:
        _deny("development-only rootfs closure not authorized by caller")
    if type(original_abi_inputs) is not dict:
        _deny("separately source-anchored ELF ABI audit inputs required")
    try:
        original=audit_original_native_linkage_receipt(
            signed_receipt=signed_original_abi_receipt,
            signature=original_abi_signature,**original_abi_inputs)
        doc=json.loads(signed_original_abi_receipt)
    except (V10NativeLinkageDenied,TypeError,KeyError,ValueError) as exc:
        raise V10NativeClosureDenied("original Git source-signed native ABI unavailable") from exc
    if doc.get("kind")!="postmaster.v10.preproduction.original-native-linkage.v1":
        _deny("untrusted original ELF ABI receipt schema")
    content=scan_pinned_native_runtime_rootfs(
        rootfs=rootfs,
        runner_elf=original_abi_inputs["runner_elf"],
        launcher_elf=original_abi_inputs["launcher_elf"],
        expected_runner_sha256=doc["runner"]["elf_sha256"],
        expected_launcher_sha256=doc["launcher"]["elf_sha256"],
        expected_runner_needed=original["runner_needed_sonames"],
        expected_launcher_needed=original["launcher_needed_sonames"],
        independently_pinned_library_sha256=independently_pinned_library_sha256)
    content.update({
        "original_git_commit":original["original_git_commit"],
        "original_first_party_manifest_sha256":original["original_first_party_manifest_sha256"],
        "original_native_abi_receipt_sha256":_sha(signed_original_abi_receipt),
        "original_v9_manifest_sha256":doc["original_v9_manifest_sha256"],
        "original_source_witness_min_epoch":doc["epoch"],
        "synthetic_ci_only":True,
    })
    return _json(content)


def audit_ci_original_native_rootfs_receipt(
    *,signed_rootfs_receipt:bytes,rootfs_signature:bytes,
    independent_trusted_public_key:bytes,**create_inputs,
)->dict:
    """Verify signed receipt AND rescan every original binary+library byte."""
    expected=create_ci_original_native_rootfs_receipt(**create_inputs)
    if (
        type(signed_rootfs_receipt) is not bytes
        or not hmac.compare_digest(signed_rootfs_receipt,expected)
        or type(rootfs_signature) is not bytes or len(rootfs_signature)!=64
        or type(independent_trusted_public_key) is not bytes
        or len(independent_trusted_public_key)!=32
        or independent_trusted_public_key != create_inputs["original_abi_inputs"].get("independent_trusted_key")
    ):
        _deny("CI native closure witness is not independently host anchored")
    try:
        Ed25519PublicKey.from_public_bytes(independent_trusted_public_key).verify(
            rootfs_signature,_DOMAIN+signed_rootfs_receipt)
    except (InvalidSignature,TypeError,ValueError) as exc:
        raise V10NativeClosureDenied("CI native rootfs signature invalid") from exc
    return {
        "native_library_count":len(json.loads(expected)["native_libraries"]),
        "full_transitive_native_soname_closure_verified":True,
        "gnu_version_names_resolved_against_actual_providers":True,
        "ci_libraries_byte_pinned_and_signed":True,
        "original_source_abi_receipt_verified":True,
        "os_package_source_digest_pinned":False,
        "full_elf_relocations_verified":False,
        "python_runtime_in_rootfs_verified":False,
        "container_base_image_verified":False,
        "oci_image_can_execute":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10NativeClosureDenied","scan_original_elf_abi_versions",
    "scan_pinned_native_runtime_rootfs",
    "create_ci_original_native_rootfs_receipt",
    "audit_ci_original_native_rootfs_receipt",
    "_DOMAIN","_SONAME_DIR","_LOADER_REL",
]
