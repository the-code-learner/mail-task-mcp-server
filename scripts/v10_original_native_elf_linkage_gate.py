#!/usr/bin/env python3
"""Offline, original-source-anchored Linux ELF native dependency gate for v10.

This is a *static* read-only ELF64/x86_64 parser: no ldd, no execution of
untrusted binaries, no lib loading, no Docker, no network, no live mail or
customer files. The original signed Core/Runner OCI source is first audited.
The resulting Ed25519 host signature binds the ABI/SONAME requirements of
the TWO exact compiled executables, but does NOT prove that external libraries
are present or secure in a production image.

A future runnable OCI must separately account for each required loader,
GLIBC version, library byte hash, linked transitive closure and base image
digest. This preflight intentionally sets production_ready=false.
"""
from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
import re
import stat
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from v10_actual_core_runner_dev_oci import (
    _ATTEST_DOMAIN, _COMMIT, _SHA, _json,
    V10ActualOCIDenied, audit_actual_core_runner_dev_oci,
)

# ELF64 little-endian System V/Linux x86_64 only, no parser plugins.
_ELF_HEADER=struct.Struct("<16sHHIQQQIHHHHHH")
_PROGRAM=struct.Struct("<IIQQQQQQ")
_DYNAMIC=struct.Struct("<qQ")
_PT_LOAD=1
_PT_DYNAMIC=2
_PT_INTERP=3
_PT_GNU_STACK=0x6474e551
_PT_GNU_RELRO=0x6474e552
_PF_X=1
_PF_W=2
_DT_NULL=0
_DT_NEEDED=1
_DT_STRTAB=5
_DT_STRSZ=10
_DT_SONAME=14
_DT_RPATH=15
_DT_TEXTREL=22
_DT_RUNPATH=29
_DT_FLAGS=30
_DT_AUDIT=0x6ffffefc
_DT_DEPAUDIT=0x6ffffefb
_DT_FILTER=0x7fffffff
_DT_AUXILIARY=0x7ffffffd
_DF_TEXTREL=4
_MAX_ELF=128*1024*1024
_MAX_HEADERS=256
_MAX_DYNAMIC=4096
_MAX_STRTAB=1024*1024
_MAX_SONAMES=128
_SONAME=re.compile(r"lib[A-Za-z0-9][A-Za-z0-9_.+-]{0,120}\.so(?:\.[0-9]+)*\Z")
# Conservative external loader contract for the development Rust/C binaries.
# DOES NOT by itself verify any of the libraries in the future rootfs.
_REVIEWED_EXTERNAL=frozenset({
    "libc.so.6","libm.so.6","libgcc_s.so.1",
    "libpthread.so.0","libdl.so.2","librt.so.1",
    "libstdc++.so.6","libz.so.1",
    # Real Rust PIE may explicitly link against the *same* GNU ld.so as
    # PT_INTERP; only this exact loader SONAME is an allowed exception.
    "ld-linux-x86-64.so.2",
})
_INTERP="/lib64/ld-linux-x86-64.so.2"
_KIND="postmaster.v10.preproduction.original-native-linkage.v1"
_DOMAIN=b"postmaster.v10.dev.original-native-elf-linkage.v1\x00"


class V10NativeLinkageDenied(RuntimeError):
    """External native ELF linkage not proven; never echo private paths."""


def _deny(reason:str):
    raise V10NativeLinkageDenied(reason)


def _sha(data:bytes)->str:
    return hashlib.sha256(data).hexdigest()


def _read_actual_native(path:Path)->bytes:
    if not isinstance(path,Path) or not path.is_absolute():
        _deny("independently selected absolute ELF file required")
    try:
        if path.is_symlink() or path.resolve(strict=True)!=path:
            _deny("symlinked ELF denied")
        st=path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink!=1
            or st.st_size<_ELF_HEADER.size or st.st_size>_MAX_ELF
            or st.st_mode & (stat.S_IWGRP|stat.S_IWOTH|stat.S_ISUID|stat.S_ISGID)
            or not st.st_mode & stat.S_IXUSR
        ):
            _deny("untrusted mutable, linked or nonexecutable ELF")
        with path.open("rb") as source:
            data=source.read(_MAX_ELF+1)
        if len(data)!=st.st_size:
            _deny("native binary bytes changed during original scan")
        return data
    except (OSError,ValueError) as exc:
        raise V10NativeLinkageDenied("original ELF unreadable") from exc


def _range(data:bytes,start:int,size:int):
    if (
        type(start) is not int or type(size) is not int
        or start<0 or size<0 or size>len(data)
        or start>len(data)-size
    ):
        _deny("out-of-bounds ELF data segment")
    return data[start:start+size]


def _headers(raw:bytes):
    if len(raw)<_ELF_HEADER.size:
        _deny("truncated original ELF header")
    e=_ELF_HEADER.unpack_from(raw)
    ident=e[0]
    if (
        ident[:4]!=b"\x7fELF" or ident[4]!=2 or ident[5]!=1
        or ident[6]!=1 or ident[7] not in (0,3)
        or e[1] not in (2,3) or e[2]!=62 or e[3]!=1
        or e[8]!=_ELF_HEADER.size or e[9]!=_PROGRAM.size
        or not 1<=e[10]<=_MAX_HEADERS or e[13]==0xffff
    ):
        _deny("unsupported native ELF64 AMD64 ABI")
    offset=e[5]
    count=e[10]
    _range(raw,offset,count*_PROGRAM.size)
    ph=[]
    for i in range(count):
        fields=_PROGRAM.unpack_from(raw,offset+i*_PROGRAM.size)
        kind,flags,p_offset,vaddr,_,filesz,memsz,align=fields
        if filesz>memsz and kind==_PT_LOAD:
            _deny("ELF LOAD segment file exceeds memory")
        if kind in (_PT_LOAD,_PT_DYNAMIC,_PT_INTERP):
            _range(raw,p_offset,filesz)
        ph.append((kind,flags,p_offset,vaddr,filesz,memsz))
    return e,ph


def _vaddr_to_offset(segments,vaddr,length,raw):
    if type(vaddr) is not int or type(length) is not int:
        _deny("unsafe native dynamic string table")
    for kind,_,offset,address,filesz,_ in segments:
        if kind==_PT_LOAD and address<=vaddr and (
            length>=0 and vaddr-address<=filesz
            and length<=filesz-(vaddr-address)
        ):
            start=offset+(vaddr-address)
            _range(raw,start,length)
            return start
    _deny("ELF dynamic string table has no mapped LOAD backing")


def _soname(raw,strings_start,strings_size,offset):
    if not 0<=offset<strings_size:
        _deny("invalid dynamic library name pointer")
    start=strings_start+offset
    end=raw.find(b"\x00",start,strings_start+strings_size)
    if end<0 or end-start>128:
        _deny("unbounded dynamic library SONAME")
    try:
        text=raw[start:end].decode("ascii")
    except UnicodeError as exc:
        raise V10NativeLinkageDenied("non-ASCII dynamic library") from exc
    if text!="ld-linux-x86-64.so.2" and not _SONAME.fullmatch(text):
        _deny("absolute-path or unsafe ELF dynamic dependency")
    return text


def scan_original_native_elf(*,binary:Path)->dict:
    """Parse PT_INTERP, PT_DYNAMIC, DT_NEEDED without running the binary."""
    raw=_read_actual_native(binary)
    header,ph=_headers(raw)
    interps=[p for p in ph if p[0]==_PT_INTERP]
    dynamics=[p for p in ph if p[0]==_PT_DYNAMIC]
    stacks=[p for p in ph if p[0]==_PT_GNU_STACK]
    if len(interps)!=1 or len(dynamics)!=1 or len(stacks)!=1:
        _deny("ambiguous ELF loader/dynamic/stack program headers")
    if stacks[0][1] & _PF_X:
        _deny("executable ELF stack is forbidden")
    if len([p for p in ph if p[0]==_PT_GNU_RELRO])!=1:
        _deny("native ELF lacks expected GNU RELRO memory segment")
    interp=_range(raw,interps[0][2],interps[0][4])
    if interp!=_INTERP.encode()+b"\x00":
        _deny("untrusted native ELF interpreter")
    dyn=dynamics[0]
    if dyn[4]<_DYNAMIC.size or dyn[4]%_DYNAMIC.size:
        _deny("malformed dynamic ELF tag length")
    entries=[]
    if dyn[4]//_DYNAMIC.size>_MAX_DYNAMIC:
        _deny("oversized dynamic ELF section")
    for i in range(dyn[4]//_DYNAMIC.size):
        tag,val=_DYNAMIC.unpack_from(raw,dyn[2]+i*_DYNAMIC.size)
        entries.append((tag,val))
        if tag==_DT_NULL:
            break
    if not entries or entries[-1][0]!=_DT_NULL:
        _deny("unterminated native dynamic dependency table")
    tags={}
    for tag,val in entries:
        if tag==_DT_NULL:
            break
        tags.setdefault(tag,[]).append(val)
        if tag in (_DT_RPATH,_DT_RUNPATH,_DT_TEXTREL,
                   _DT_AUDIT,_DT_DEPAUDIT,_DT_FILTER,_DT_AUXILIARY):
            _deny("native binary injection-prone ELF dynamic linker flag")
    if (
        tags.get(_DT_FLAGS,[0])[0] & _DF_TEXTREL
        or len(tags.get(_DT_STRTAB,[]))!=1
        or len(tags.get(_DT_STRSZ,[]))!=1
        or not 1<=tags[_DT_STRSZ][0]<=_MAX_STRTAB
        or not 1<=len(tags.get(_DT_NEEDED,[]))<=_MAX_SONAMES
        or _DT_SONAME in tags
    ):
        _deny("unsafe or incomplete ELF dynamic library name table")
    size=tags[_DT_STRSZ][0]
    start=_vaddr_to_offset(ph,tags[_DT_STRTAB][0],size,raw)
    needed=[]
    for offset in tags[_DT_NEEDED]:
        name=_soname(raw,start,size,offset)
        if name in needed:
            _deny("duplicate dynamic dependency SONAME")
        if name not in _REVIEWED_EXTERNAL:
            _deny("native executable contains unreviewed external SONAME")
        needed.append(name)
    return {
        "elf_sha256":_sha(raw),
        "architecture":"linux/amd64",
        "elf_type":"ET_DYN" if header[1]==3 else "ET_EXEC",
        "pt_interp":_INTERP,
        "needed_sonames":needed,
        "gnu_relro":True,
        "non_executable_stack":True,
        "no_dynamic_rpath_or_runpath":True,
        "library_bytes_verified":False,
        "glibc_symbol_versions_verified":False,
    }


def _expected_original_linkage(
    *,repo:Path,source_commit:str,first_party_layout:Path,
    first_party_manifest:str,runner_elf:Path,launcher_elf:Path,
    baseline_attestation:bytes,baseline_signature:bytes,
    independent_trusted_key:bytes,independent_trusted_key_sha256:str,
    original_v9_manifest:str|None,min_epoch:int,
):
    if (
        type(source_commit) is not str or not _COMMIT.fullmatch(source_commit)
        or type(first_party_manifest) is not str or not _SHA.fullmatch(first_party_manifest)
        or type(min_epoch) is not int or min_epoch<1
        or original_v9_manifest is not None and (
            type(original_v9_manifest) is not str or not _SHA.fullmatch(original_v9_manifest))
    ):
        _deny("independent original OCI source and epoch required")
    try:
        base=audit_actual_core_runner_dev_oci(
            repo=repo,layout=first_party_layout,
            independent_source_commit=source_commit,
            independent_oci_manifest_sha256=first_party_manifest,
            exact_runner_elf=runner_elf,exact_launcher_elf=launcher_elf,
            signed_attestation=baseline_attestation,
            ed25519_signature=baseline_signature,
            independent_trusted_public_key=independent_trusted_key,
            independent_signer_public_key_sha256=independent_trusted_key_sha256,
            independent_original_v9_manifest_sha256=original_v9_manifest,
            min_epoch=min_epoch,explicit_development_opt_in=True)
    except V10ActualOCIDenied as exc:
        raise V10NativeLinkageDenied("first-party OCI source lacks independent witness") from exc
    runner=scan_original_native_elf(binary=runner_elf)
    launcher=scan_original_native_elf(binary=launcher_elf)
    if (
        runner["elf_sha256"]!=base["original_actual_runner_sha256"]
        or launcher["elf_sha256"]!=base["original_actual_launcher_sha256"]
    ):
        _deny("native ABI parser scanned nonoriginal compiled ELF")
    return {
        "kind":_KIND,"epoch":min_epoch,
        "original_git_commit":source_commit,
        "original_first_party_manifest_sha256":first_party_manifest,
        "original_v9_manifest_sha256":original_v9_manifest,
        "runner":runner,"launcher":launcher,
        "production_libraries_byte_closure_verified":False,
        "container_base_image_verified":False,
        "oci_image_can_execute":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


def create_original_native_linkage_receipt(
    *,repo:Path,source_commit:str,first_party_layout:Path,
    first_party_manifest:str,runner_elf:Path,launcher_elf:Path,
    baseline_attestation:bytes,baseline_signature:bytes,
    independent_trusted_key:bytes,independent_trusted_key_sha256:str,
    original_v9_manifest:str|None,
    min_epoch:int=1,explicit_development_opt_in:bool=False,
)->bytes:
    """Return canonical data for OUT-OF-BAND host Ed25519 signer, no key here."""
    if explicit_development_opt_in is not True:
        _deny("isolated explicitly authorized development only")
    return _json(_expected_original_linkage(
        repo=repo,source_commit=source_commit,first_party_layout=first_party_layout,
        first_party_manifest=first_party_manifest,runner_elf=runner_elf,
        launcher_elf=launcher_elf,baseline_attestation=baseline_attestation,
        baseline_signature=baseline_signature,
        independent_trusted_key=independent_trusted_key,
        independent_trusted_key_sha256=independent_trusted_key_sha256,
        original_v9_manifest=original_v9_manifest,min_epoch=min_epoch))


def audit_original_native_linkage_receipt(
    *,signed_receipt:bytes,signature:bytes,**original_inputs,
)->dict:
    """Re-parse real original Git-signed OCI executables; trust no image claims."""
    expected=create_original_native_linkage_receipt(**original_inputs)
    if (
        type(signed_receipt) is not bytes
        or not hmac.compare_digest(signed_receipt,expected)
        or type(signature) is not bytes or len(signature)!=64
    ):
        _deny("native ELF linkage receipt not original/immutable")
    key=original_inputs.get("independent_trusted_key")
    if type(key) is not bytes or len(key)!=32:
        _deny("independent host signer required for native ABI receipt")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            signature,_DOMAIN+signed_receipt)
    except (InvalidSignature,TypeError,ValueError) as exc:
        raise V10NativeLinkageDenied("independent native ELF linkage signature invalid") from exc
    doc=_expected_original_linkage(
        **{key:val for key,val in original_inputs.items()
           if key!="explicit_development_opt_in"})
    return {
        "original_git_commit":doc["original_git_commit"],
        "original_first_party_manifest_sha256":doc["original_first_party_manifest_sha256"],
        "runner_needed_sonames":doc["runner"]["needed_sonames"],
        "launcher_needed_sonames":doc["launcher"]["needed_sonames"],
        "native_dynamic_dependency_names_source_verified":True,
        "signed_native_elf_abi_receipt_verified":True,
        "production_libraries_byte_closure_verified":False,
        "container_base_image_verified":False,
        "oci_image_can_execute":False,
        "production_ready":False,
        "live_cutover_authorized":False,
    }


__all__=[
    "V10NativeLinkageDenied","scan_original_native_elf",
    "create_original_native_linkage_receipt",
    "audit_original_native_linkage_receipt","_DOMAIN",
]
