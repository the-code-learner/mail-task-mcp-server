#!/usr/bin/env python3
"""Independent offline Ed25519 provenance proof for preserved v10 WASM ZIPs.

Called ONLY by the stopped-owner native Core private backup verifier. This
module never imports the live v9 mail runtime, Postmaster Core/guest/plugin
modules or an installer. It cannot grant permissions, open a WIT service,
execute a guest, fetch a key or create a SQLite table. No signing private key.

A valid signature proves origin from an operator-approved *public* publisher
root; it is NOT evidence of a current rootless kernel sandbox, user resource
consent, ABI execution safety, an installation or an SMTP grant.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import stat
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_DOMAIN=b"postmaster.v10.wasm-package.ed25519\x00"
_ABI="postmaster:core-services/scalar-services@0.1.0"
_NAMES=frozenset({"plugin.json","wit.json","component.wasm","signature.ed25519"})
_MANIFEST=frozenset({
    "format_version","plugin_id","plugin_version","publisher_id",
    "publisher_key_id","component_sha256","component_size",
    "wit_abi","wit_manifest_sha256","requested_capabilities",
})
_WIT=frozenset({"abi","contract_version","imports"})
_IMPORT=frozenset({
    "slot","service","operation","required_capability",
    "min_value","max_value","max_calls",
})
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_PUBLISHER=re.compile(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_]*){1,15}\Z")
_PLUGIN=re.compile(r"[a-z][a-z0-9]*(?:[.-][a-z][a-z0-9]*){1,30}\Z")
_VERSION=re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
_IDENT=re.compile(r"[a-z][a-z0-9_]{0,47}\Z")
_INSTALL=re.compile(r"inst_[A-Za-z0-9_-]{8,64}\Z")
_MAX_ZIP=8*1024*1024
_MAX_COMPONENT=4*1024*1024
_MAX_JSON=8192

# Independent closed-world check of original Core plugin permission
# request service/operation pairs. A new WIT service must update BOTH this
# offline verifier and original Core permission broker under review.
_CAPABILITIES={
    "plugin.storage":frozenset({"read","write","delete"}),
    "plugin.database":frozenset({"read","write","migrate"}),
    "knowledge.memories":frozenset({"list_metadata","read","create","edit","delete"}),
    "knowledge.skills":frozenset({"list_metadata","read","create","edit","delete"}),
    "files.shared":frozenset({"list_metadata","read","create","edit","delete"}),
    "mail.identities":frozenset({"count","aliases","masked","full"}),
    "mail.messages":frozenset({"headers","subject","body","attachments","draft","send","delete"}),
    "contacts":frozenset({"list_masked","list_full","priority_view","create","edit","delete"}),
    "scheduler.tasks":frozenset({"list","read_payload","create","edit","cancel","execute"}),
    "tracking.events":frozenset({"summary","read","raw_ip","export"}),
    "structured.tables":frozenset({"schema","read","insert","update","delete"}),
    "network.http":frozenset({"request","upload"}),
    "provider":frozenset({"read_scalar"}),
    "mcp.tools":frozenset({"register","invoke_core"}),
    "webgui":frozenset({"sidebar","render","notification"}),
}


class OfflineSignedArchiveDenied(PermissionError):
    """Unverifiable original publisher signature or canonical WIT archive."""


def _pairs(pairs:list[tuple[str,object]])->dict:
    out={}
    for key,value in pairs:
        if key in out:
            raise OfflineSignedArchiveDenied("duplicate signed metadata key")
        out[key]=value
    return out


def _doc(raw:bytes, keys:frozenset[str])->dict:
    if type(raw) is not bytes or not 1<=len(raw)<=_MAX_JSON or raw.startswith(b"\xef\xbb\xbf"):
        raise OfflineSignedArchiveDenied("signed metadata bounds invalid")
    try:
        doc=json.loads(
            raw.decode("utf-8"),object_pairs_hook=_pairs,
            parse_constant=lambda _:(_ for _ in ()).throw(
                OfflineSignedArchiveDenied("nonfinite signed metadata"),
            ),
        )
        canonical=json.dumps(
            doc,sort_keys=True,separators=(",",":"),ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (UnicodeError,TypeError,ValueError,RecursionError) as exc:
        raise OfflineSignedArchiveDenied("signed metadata noncanonical") from exc
    if type(doc) is not dict or doc.keys()!=keys or canonical!=raw:
        raise OfflineSignedArchiveDenied("signed metadata exact shape or encoding invalid")
    return doc


def _contract(doc:dict)->tuple[str,...]:
    imports=doc["imports"]
    if (
        doc["abi"]!=_ABI
        or type(doc["contract_version"]) is not int
        or doc["contract_version"] not in (1,2)
        or type(imports) is not list
        or not 1<=len(imports)<=16
        or (doc["contract_version"]==2 and not 3<=len(imports)<=8)
    ):
        raise OfflineSignedArchiveDenied("WIT import ABI or version not supported")
    slots=[]
    operations=set()
    caps=[]
    for item in imports:
        if type(item) is not dict or item.keys()!=_IMPORT:
            raise OfflineSignedArchiveDenied("WIT import declaration keys invalid")
        slot=item["slot"]
        service=item["service"]
        operation=item["operation"]
        capability=item["required_capability"]
        minimum=item["min_value"]
        maximum=item["max_value"]
        calls=item["max_calls"]
        if (
            type(slot) is not int or not 0<=slot<16
            or type(service) is not str or not _IDENT.fullmatch(service)
            or type(operation) is not str or not _IDENT.fullmatch(operation)
            or type(capability) is not str or capability.count(".")!=1
            or type(minimum) is not int or type(maximum) is not int
            or not 0<=minimum<=maximum<=7
            or type(calls) is not int or calls!=1
        ):
            raise OfflineSignedArchiveDenied("invalid bounded signed WIT import")
        cap_service,cap_operation=capability.split(".")
        if cap_operation not in _CAPABILITIES.get(cap_service,()):
            raise OfflineSignedArchiveDenied("unsupported Core WIT requested capability")
        slots.append(slot)
        ops=(service,operation)
        if ops in operations:
            raise OfflineSignedArchiveDenied("repeated Core WIT service operation")
        operations.add(ops)
        caps.append(capability)
    if (
        slots!=sorted(set(slots))
        or (doc["contract_version"]==2 and slots!=list(range(len(imports))))
    ):
        raise OfflineSignedArchiveDenied("signed WIT slots out of order or duplicated")
    return tuple(sorted(caps))


def verify_signed_archive_offline(
    archive:bytes, *,
    installation_id:str,plugin_id:str,plugin_version:str,
    publisher_id:str,publisher_key_id:str,
    artifact_sha256:str,package_sha256:str,
    public_key:bytes,
)->None:
    """Verify immutable original ZIP + canonical WIT + publisher signature.

    The caller separately validates the *original* publisher allowlist and
    its Trust audit/revision in a read-only private Core public roots DB.
    This checker never reads/writes local files and has no access to grants.
    """
    if (
        type(archive) is not bytes or not 1<=len(archive)<=_MAX_ZIP
        or type(installation_id) is not str or not _INSTALL.fullmatch(installation_id)
        or type(plugin_id) is not str or not _PLUGIN.fullmatch(plugin_id)
        or type(plugin_version) is not str or not _VERSION.fullmatch(plugin_version)
        or type(publisher_id) is not str or not _PUBLISHER.fullmatch(publisher_id)
        or type(publisher_key_id) is not str or not _SHA.fullmatch(publisher_key_id)
        or type(artifact_sha256) is not str or not _SHA.fullmatch(artifact_sha256)
        or type(package_sha256) is not str or not _SHA.fullmatch(package_sha256)
        or type(public_key) is not bytes or len(public_key)!=32
        or hashlib.sha256(public_key).hexdigest()!=publisher_key_id
        or hashlib.sha256(archive).hexdigest()!=package_sha256
    ):
        raise OfflineSignedArchiveDenied("signed original package pin or public key mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(archive),"r") as z:
            files=z.infolist()
            if len(files)!=4 or {x.filename for x in files}!=_NAMES:
                raise OfflineSignedArchiveDenied("original signed archive members invalid")
            for x in files:
                mode=x.external_attr>>16
                cap=(
                    _MAX_COMPONENT if x.filename=="component.wasm"
                    else 64 if x.filename=="signature.ed25519"
                    else _MAX_JSON
                )
                if (
                    x.is_dir() or x.flag_bits & 1
                    or x.compress_type!=zipfile.ZIP_STORED
                    or x.file_size!=x.compress_size
                    or stat.S_IFMT(mode)==stat.S_IFLNK
                    or not 1<=x.file_size<=cap
                ):
                    raise OfflineSignedArchiveDenied("untrusted original ZIP member")
            manifest_raw=z.read("plugin.json")
            wit_raw=z.read("wit.json")
            component=z.read("component.wasm")
            signature=z.read("signature.ed25519")
    except (OSError,ValueError,RuntimeError,EOFError,zipfile.BadZipFile) as exc:
        raise OfflineSignedArchiveDenied("invalid original signed ZIP payload") from exc
    manifest=_doc(manifest_raw,_MANIFEST)
    wit=_doc(wit_raw,_WIT)
    capabilities=_contract(wit)
    requested=manifest["requested_capabilities"]
    if (
        type(manifest["format_version"]) is not int
        or manifest["format_version"]!=1
        or type(manifest["component_size"]) is not int
        or manifest["component_size"]!=len(component)
        or not 8<=len(component)<=_MAX_COMPONENT
        or not component.startswith(b"\x00asm\x0d\x00\x01\x00")
        or len(signature)!=64
        or manifest["plugin_id"]!=plugin_id
        or manifest["plugin_version"]!=plugin_version
        or manifest["publisher_id"]!=publisher_id
        or manifest["publisher_key_id"]!=publisher_key_id
        or manifest["component_sha256"]!=artifact_sha256
        or manifest["wit_manifest_sha256"]!=hashlib.sha256(wit_raw).hexdigest()
        or manifest["wit_abi"]!=_ABI
        or type(requested) is not list
        or not 1<=len(requested)<=16
        or any(type(c) is not str or len(c)>96 for c in requested)
        or requested!=sorted(set(requested))
        or tuple(requested)!=capabilities
        or hashlib.sha256(component).hexdigest()!=artifact_sha256
    ):
        raise OfflineSignedArchiveDenied("original signed manifest, WIT or component changed")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature,_DOMAIN+manifest_raw,
        )
    except (InvalidSignature,ValueError,TypeError) as exc:
        raise OfflineSignedArchiveDenied("original Ed25519 signature not authentic") from exc


__all__=["verify_signed_archive_offline","OfflineSignedArchiveDenied","_CAPABILITIES"]
