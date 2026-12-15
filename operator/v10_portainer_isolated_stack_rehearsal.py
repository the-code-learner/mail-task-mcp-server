"""Real TLS Portainer REST *disposable* v10 new-stack create/read/delete rehearsal.

Issue #130: prove the external deployment-control boundary can consume the
ORIGINAL one-use owner-HMAC + source-compiled signed-OCI + exact YAML receipt,
and preserve the existing v9 Portainer stack unchanged.

Only a separately authenticated, OWNER-controlled CI process may invoke it.
It talks to an isolated loopback Portainer API simulator using a private CA.
NO real Portainer, no Docker socket, GHCR, SMTP, live source, external ingress,
service activation, automatic rollout or production stack mutation. Every
candidate uses network_mode=none, restart=no, pull_policy=never and explicitly
inert production flags. The only permitted mutation: POST a new v10 CI stack
and DELETE THAT EXACT ID with removeVolumes=false. NEVER PUT/DELETE v9.

The one-use journal is exclusive-created and fsynced BEFORE each irreversible
request. An ambiguous timeout/failure leaves quarantine; never auto-replay.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
from typing import Any

_DENIAL="v10 isolated original Portainer stack lifecycle refused; no live cutover"
_SCHEMA="postmaster.v10.preproduction.disposable-portainer-rest-lifecycle.v1"
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_NAME=re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_VOLUME=re.compile(r"[a-z][a-z0-9_-]{0,127}\Z")
# Real Portainer CE ptr_ API keys use standard Base64 (+ /) and optional
# terminal padding; retain the bare synthetic fixture and URL-safe variants.
# No spaces, control bytes or interior '=' are accepted.
_SECRET=re.compile(r"(?:[A-Za-z0-9_-]{32,160}|ptr_[A-Za-z0-9+/_-]{28,156}={0,2})\Z")
_MAX=512*1024
_FILES=("intent.v1.json","created.v1.json","rollback-intent.v1.json","completed.v1.json")


class V10OriginalPortainerIsolatedLifecycleDenied(PermissionError):
    """Fixed redacted refusal. No stack Compose/env/token/API URL leaked."""


def _deny()->None:
    raise V10OriginalPortainerIsolatedLifecycleDenied(_DENIAL)


def _canonical(obj:Any)->bytes:
    try:
        return json.dumps(
            obj,sort_keys=True,separators=(",",":"),
            ensure_ascii=True,allow_nan=False,
        ).encode("ascii")
    except (ValueError,TypeError,OverflowError,RecursionError):
        _deny()


def _json(raw:bytes)->Any:
    def pairs(xs):
        found={}
        for k,v in xs:
            if k in found:_deny()
            found[k]=v
        return found
    if type(raw) is not bytes or len(raw)>_MAX:
        _deny()
    try:
        return json.loads(raw.decode("utf-8","strict"),
                          object_pairs_hook=pairs,parse_constant=lambda _: _deny())
    except (TypeError,ValueError,UnicodeError,RecursionError):
        _deny()


def _mode_0700(path:Path)->None:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or not path.is_dir()
    ):
        _deny()
    st=path.lstat()
    if (
        not stat.S_ISDIR(st.st_mode)
        or st.st_uid!=os.geteuid()
        or stat.S_IMODE(st.st_mode)!=0o700
    ):
        _deny()


def _private_bytes(path:Path,*,max_bytes:int)->bytes:
    if (
        not isinstance(path,Path) or not path.is_absolute()
        or path.is_symlink() or path.parent.is_symlink()
        or not 1<=max_bytes<=_MAX
    ):
        _deny()
    _mode_0700(path.parent)
    fd=-1
    try:
        st=path.lstat()
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid!=os.geteuid()
            or stat.S_IMODE(st.st_mode)!=0o600
            or st.st_nlink!=1
            or not 1<=st.st_size<=max_bytes
        ):
            _deny()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        opened=os.fstat(fd)
        fingerprint=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns)
        if fingerprint(opened)!=fingerprint(st):
            _deny()
        data=os.read(fd,max_bytes+1)
        if (
            len(data)!=st.st_size
            or fingerprint(os.fstat(fd))!=fingerprint(st)
            or fingerprint(path.lstat())!=fingerprint(st)
        ):
            _deny()
        return data
    except OSError:
        _deny()
    finally:
        if fd>=0:os.close(fd)


def _write_once(journal:Path,name:str,body:dict[str,Any],
                key:bytes,previous_mac:str)->str:
    if (
        name not in _FILES
        or type(previous_mac) is not str
        or _SHA.fullmatch(previous_mac) is None
        or type(key) is not bytes or len(key)!=32
    ):
        _deny()
    record={"schema":_SCHEMA,"state":name.split(".",1)[0],
            "previous_mac":previous_mac,**body}
    payload=_canonical(record)
    if len(payload)>4096:_deny()
    sealed=hmac.new(key,b"v10-portainer-isolated-journal\0"+payload,hashlib.sha256).hexdigest()
    raw=_canonical({**record,"mac":sealed})+b"\n"
    if len(raw)>4096:_deny()
    fd=-1
    try:
        fd=os.open(journal/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb",closefd=False) as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        rootfd=os.open(journal,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(rootfd)
        finally:os.close(rootfd)
        if _private_bytes(journal/name,max_bytes=4096)!=raw:
            _deny()
    except OSError:
        _deny()
    finally:
        if fd>=0:os.close(fd)
    return sealed


def _runtime_gate()->None:
    if (
        os.name!="posix"
        or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_OPERATOR_CI_ONLY")!="1"
        or {n for _,n in socket.if_nameindex()}!={"lo"}
        or Path("/data").exists()
        or Path("/var/run/docker.sock").exists()
        or any(os.getenv(v) for v in (
            "PORTAINER_API_TOKEN","PORTAINER_API_KEY","GITHUB_TOKEN",
            "GHCR_TOKEN","SMTP_HOST","IMAP_HOST","MAIL_PASSWORD","MAIL_EMAIL",
            "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
        ))
    ):
        _deny()


def _inert_compose(compose:bytes,record:dict[str,Any])->None:
    if (
        type(compose) is not bytes
        or not 1<=len(compose)<=192*1024
        or type(record) is not dict
        or record.get("production_ready") is not False
        or record.get("live_cutover_authorized") is not False
        or record.get("publisher_registry_provenance_verified") is not False
        or record.get("operator_v9_restart_and_global_writer_fence_proved") is not False
        or record.get("actual_Core_Rust_lifetime_started") is not False
        or record.get("one_use_offline_first_party_install") is not True
        or record.get("signed_actual_OCI_leaf_and_full_archive_verified") is not True
        or record.get("single_immutable_image_compose_sha256")!=hashlib.sha256(compose).hexdigest()
    ):
        _deny()
    cfg=_json(compose)
    if type(cfg) is not dict or cfg.get("name")!="postmaster-v10-unreleased-candidate":
        _deny()
    policy=cfg.get("x-postmaster-deployment")
    if (
        type(policy) is not dict
        or policy.get("schema")!=3
        or policy.get("production_ready") is not False
        or policy.get("live_cutover_authorized") is not False
        or policy.get("v9_global_writers_fenced") is not False
        or policy.get("operator_activation_controller_installed") is not False
        or cfg.get("volumes") is None
        or type(cfg.get("services")) is not dict
        or set(cfg["services"])!=(
            {"core"} if record.get("mode")=="fresh"
            else {"core","offline-migration"}
        )
    ):
        _deny()
    for name,service in cfg["services"].items():
        if (
            type(service) is not dict
            or service.get("image")!=record.get("immutable_signed_OCI_image_ref")
            or service.get("network_mode")!="none"
            or service.get("read_only") is not True
            or service.get("restart")!="no"
            or service.get("pull_policy")!="never"
            or service.get("user")!="65532:65532"
            or service.get("ports") not in (None,[])
            or service.get("cap_drop")!=["ALL"]
            or service.get("security_opt")!=["no-new-privileges:true"]
            or service.get("privileged") not in (None,False)
            or service.get("build") is not None
            or service.get("devices") not in (None,[])
        ):
            _deny()
    for vol in cfg["volumes"].values():
        if (
            type(vol) is not dict or vol.get("external") is not True
            or type(vol.get("name")) is not str
            or not _VOLUME.fullmatch(vol["name"])
        ):
            _deny()


class _LocalPortainer:
    """One exact TLS origin / endpoint API client, never arbitrary URL."""
    def __init__(
        self,*,port:int,ca_file:Path,api_key:bytes,endpoint:int,
        protected_original_v9_stack_id:int,
    ):
        if (
            type(port) is not int or not 1<=port<=65535
            or type(endpoint) is not int or not 1<=endpoint<=2**31-1
            or type(api_key) is not bytes
            or _SECRET.fullmatch(api_key.decode("ascii","strict")) is None
            or type(protected_original_v9_stack_id) is not int
            or not 1<=protected_original_v9_stack_id<=2**31-1
        ):
            _deny()
        self.endpoint=endpoint
        self.protected_original_v9_stack_id=protected_original_v9_stack_id
        self._create_attempted=False
        self._created_id=None
        self._delete_attempted=False
        self._last_http_status=None  # numeric status only, for isolated CI diagnostics
        self.port=port
        self.key=api_key.decode("ascii")
        if _private_bytes(ca_file,max_bytes=16*1024).startswith(b"-----BEGIN CERTIFICATE-----") is False:
            _deny()
        self.context=ssl.create_default_context(cafile=str(ca_file))
        self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        if not self.context.check_hostname or self.context.verify_mode!=ssl.CERT_REQUIRED:
            _deny()

    def request(self,method:str,path:str,body:dict|None=None,
                statuses:tuple[int,...]=(200,))->tuple[int,Any]:
        if method not in ("GET","POST","DELETE") or type(path) is not str:
            _deny()
        eid="?endpointId="+str(self.endpoint)
        if not (
            method=="GET" and (
                path=="/api/stacks"
                or re.fullmatch(r"/api/stacks/[1-9][0-9]{0,9}(?:/file)?",path)
                or path==(f"/api/endpoints/{self.endpoint}/docker/"
                          "containers/json?all=1")
                or re.fullmatch(
                    rf"/api/endpoints/{self.endpoint}/docker/"
                    r"containers/[0-9a-f]{64}/json",path,
                )
            )
            or method=="POST" and path=="/api/stacks/create/standalone/string"+eid
            or method=="DELETE" and re.fullmatch(
                r"/api/stacks/[1-9][0-9]{0,9}\?endpointId=[1-9][0-9]{0,9}&removeVolumes=false",path,
            )
        ):
            _deny()
        # Docker Engine proxy exposes ONLY GET list+inspect for exact endpoint
        # and exact 64-hex container IDs. No logs, exec, lifecycle or writes.
        if "/docker/" in path and (
            method!="GET" or body is not None or statuses!=(200,)
        ):
            _deny()
        # The transport itself is one-use and ID-bound, not just its
        # higher-level caller. It can never update/delete the original v9
        # stack, delete an unknown ID or issue a second POST/DELETE.
        if method=="POST":
            if (
                self._create_attempted
                or type(body) is not dict
                or set(body)!={"Name","StackFileContent","Env"}
                or body.get("Env")!=[]
                or type(body.get("Name")) is not str
                or not body["Name"].startswith("postmaster-v10-ci-")
                or _NAME.fullmatch(body["Name"]) is None
            ):
                _deny()
            self._create_attempted=True
        if method=="DELETE":
            allowed=(
                f"/api/stacks/{self._created_id}?endpointId="
                f"{self.endpoint}&removeVolumes=false"
            )
            if (
                self._delete_attempted or self._created_id is None
                or self._created_id==self.protected_original_v9_stack_id
                or path!=allowed
            ):
                _deny()
            self._delete_attempted=True
        serialized=_canonical(body) if body is not None else None
        if serialized is not None and len(serialized)>192*1024:
            _deny()
        connection=http.client.HTTPSConnection(
            "127.0.0.1",port=self.port,context=self.context,timeout=12,
        )
        try:
            headers={
                "X-API-Key":self.key,"Accept":"application/json",
                "Accept-Encoding":"identity","Connection":"close",
                "User-Agent":"postmaster-v10-preprod-isolated-portainer",
            }
            if serialized is not None:headers["Content-Type"]="application/json"
            connection.request(method,path,body=serialized,headers=headers)
            response=connection.getresponse()
            status=response.status
            self._last_http_status=status
            if (
                status not in statuses
                or response.getheader("Location") is not None
                or response.getheader("WWW-Authenticate") is not None
                or response.getheader("Content-Encoding","identity").lower()!="identity"
            ):
                _deny()
            content_type=(response.getheader("Content-Type") or "").split(";",1)[0].strip().lower()
            limit=_MAX+1
            n=response.getheader("Content-Length")
            if n is not None and (
                not n.isascii() or not n.isdecimal() or int(n)>_MAX
            ):
                _deny()
            raw=response.read(limit)
            if (
                len(raw)>_MAX
                or (n is not None and len(raw)!=int(n))
            ):
                _deny()
            if status==204:
                if raw:_deny()
                return status,None
            if content_type!="application/json" or not raw:
                _deny()
            parsed=_json(raw)
            if method=="POST":
                if (
                    type(parsed) is not dict
                    or type(parsed.get("Id")) is not int
                    or not 1<=parsed["Id"]<=2**31-1
                    or parsed["Id"]==self.protected_original_v9_stack_id
                    or parsed.get("Name")!=body["Name"]
                    or parsed.get("EndpointId")!=self.endpoint
                ):
                    _deny()
                self._created_id=parsed["Id"]
            return status,parsed
        finally:
            connection.close()

    def original(self,id:int,expected_name:str)->tuple[str,str]:
        _,row=self.request("GET",f"/api/stacks/{id}")
        if (
            type(row) is not dict
            or type(row.get("Id")) is not int or row["Id"]!=id
            or row.get("Name")!=expected_name
            or row.get("EndpointId")!=self.endpoint
            or row.get("Type")!=2
            or row.get("Status")!=1
        ):
            _deny()
        _,file=self.request("GET",f"/api/stacks/{id}/file")
        if type(file) is not dict or type(file.get("StackFileContent")) is not str:
            _deny()
        return hashlib.sha256(_canonical(row)).hexdigest(),hashlib.sha256(
            file["StackFileContent"].encode("utf-8","strict")
        ).hexdigest()


def rehearse_original_signed_v10_disposable_Portainer_stack(
    *,handoff_arguments:dict[str,Any],
    owner_private_tls_CA:Path,
    owner_private_api_key_file:Path,
    exclusive_journal_root:Path,
    journal_hmac_key:bytes,
    operator_public_key_file:Path,
    signed_operator_approval_file:Path,
    independently_pinned_operator_public_key_sha256:str,
    localhost_portainer_port:int,
    endpoint_id:int,
    original_v9_stack_id:int,
    original_v9_stack_name:str,
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """Full original source verifier → real TLS REST create → GET → delete.

    On missing/ambiguous new-stack Id, leave durable quarantined intent.
    A resumed call to an existing job is ALWAYS refused (no replay).
    """
    try:
        _runtime_gate()
        if (
            explicit_offline_preproduction_only is not True
            or type(handoff_arguments) is not dict
            or not isinstance(exclusive_journal_root,Path)
            or not exclusive_journal_root.is_absolute()
            or exclusive_journal_root.parent!=Path("/tmp")
            or not exclusive_journal_root.name.startswith("postmaster-v10-portainer-ci-")
            or not isinstance(journal_hmac_key,bytes)
            or len(journal_hmac_key)!=32
            or not isinstance(operator_public_key_file,Path)
            or not isinstance(signed_operator_approval_file,Path)
            or operator_public_key_file==signed_operator_approval_file
            or type(independently_pinned_operator_public_key_sha256) is not str
            or _SHA.fullmatch(independently_pinned_operator_public_key_sha256) is None
            or type(original_v9_stack_id) is not int
            or not 1<=original_v9_stack_id<=2**31-1
            or type(original_v9_stack_name) is not str
            or _NAME.fullmatch(original_v9_stack_name) is None
        ):
            _deny()
        _mode_0700(exclusive_journal_root)
        # Re-evaluate the REAL original nine-service signed source/restore,
        # exact Ed25519 OCI archive and original one-use HMAC before PORTAINER.
        # A caller-supplied "verified":true or fabricated receipt cannot
        # bypass this invocation.
        from v10_single_offline_handoff_bundle import (
            verify_v10_one_use_signed_offline_handoff_bundle,
        )
        receipt=verify_v10_one_use_signed_offline_handoff_bundle(
            **handoff_arguments,
        )
        compose=_private_bytes(
            handoff_arguments["output_compose"],max_bytes=192*1024,
        )
        _inert_compose(compose,receipt)
        api_key=_private_bytes(owner_private_api_key_file,max_bytes=160)
        client=_LocalPortainer(
            port=localhost_portainer_port,ca_file=owner_private_tls_CA,
            api_key=api_key,endpoint=endpoint_id,
            protected_original_v9_stack_id=original_v9_stack_id,
        )
        before=client.original(original_v9_stack_id,original_v9_stack_name)
        _,all_stacks=client.request("GET","/api/stacks")
        if (
            type(all_stacks) is not list
            or len(all_stacks)>1000
            or not any(
                type(x) is dict and x.get("Id")==original_v9_stack_id
                for x in all_stacks
            )
        ):
            _deny()
        name="postmaster-v10-ci-"+hashlib.sha256(
            (receipt["hmac_sha256"]+exclusive_journal_root.name).encode("ascii")
        ).hexdigest()[:20]
        if any(
            type(x) is dict and (
                x.get("Name")==name
                or x.get("Id")==original_v9_stack_id and x.get("Name")!=original_v9_stack_name
            )
            for x in all_stacks
        ):
            _deny()
        # The signed release manifest and owner-HMAC staging receipt
        # are integrity proofs, NOT consent to mutate a Portainer stack.
        # Require a THIRD, independent Ed25519 operator authorization
        # bound to EXACT observed old v9 metadata/Compose, isolated TLS CA,
        # endpoint, operator job nonce, and one immutable NEW stack name.
        from v10_portainer_operator_approval import (
            original_v10_operator_approval_claim,
            verify_original_v10_external_operator_approval,
        )
        ca_digest=hashlib.sha256(
            _private_bytes(owner_private_tls_CA,max_bytes=16*1024)
        ).hexdigest()
        claim=original_v10_operator_approval_claim(
            receipt=receipt,existing_v9_sha256=before,
            original_v9_stack_id=original_v9_stack_id,
            endpoint_id=endpoint_id,
            local_tls_CA_sha256=ca_digest,
            local_tls_port=localhost_portainer_port,
            candidate_name=name,
            one_use_job_name=exclusive_journal_root.name,
        )
        # Release publisher and external operator must be two DIFFERENT
        # public-key authorities; the source-signed OCI holder must never
        # self-approve a Portainer API mutation using the same private key.
        from postmaster.core_v10_signed_release_feed import (
            OriginalV10SignedFeedOwnerPolicy,
        )
        policy=handoff_arguments["preview_parameters"]["owner_release_policy"]
        if (
            not isinstance(policy,OriginalV10SignedFeedOwnerPolicy)
            or hmac.compare_digest(
                _private_bytes(operator_public_key_file,max_bytes=32),
                policy.public_ed25519_key,
            )
        ):
            _deny()
        approval=verify_original_v10_external_operator_approval(
            expected_claim=claim,
            operator_public_key_file=operator_public_key_file,
            signed_operator_approval_file=signed_operator_approval_file,
            independently_pinned_operator_public_key_sha256=
                independently_pinned_operator_public_key_sha256,
        )
        if (
            approval.get("external_operator_detached_ed25519_signature_verified")
                is not True
            or approval.get("live_cutover_authorized") is not False
            or approval.get("production_ready") is not False
        ):
            _deny()
        journal=exclusive_journal_root/"one-use-portainer"
        journal.mkdir(mode=0o700,exist_ok=False)
        _mode_0700(journal)
        previous="0"*64
        original={"v9_metadata_sha256":before[0],
                  "v9_compose_sha256":before[1],
                  "candidate_sha256":hashlib.sha256(compose).hexdigest(),
                  "v9_stack_id":original_v9_stack_id,"endpoint_id":endpoint_id,
                  "candidate_stack_name":name,
                  "operator_approval_sha256":approval["operator_approval_record_sha256"]}
        previous=_write_once(
            journal,_FILES[0],original,journal_hmac_key,previous,
        )
        # EXACTLY ONE mutation. If the POST times out after creation and
        # no signed/validated Id exists, NEVER retry or guess which ID to delete.
        _,created=client.request(
            "POST","/api/stacks/create/standalone/string?endpointId="+str(endpoint_id),
            {"Name":name,"StackFileContent":compose.decode("ascii"),"Env":[]},
            statuses=(200,201),
        )
        new_id=created.get("Id") if type(created) is dict else None
        if (
            type(new_id) is not int or not 1<=new_id<=2**31-1
            or new_id==original_v9_stack_id
            or created.get("Name")!=name
            or created.get("EndpointId")!=endpoint_id
        ):
            _deny()
        previous=_write_once(
            journal,_FILES[1],{"stack_id":new_id},journal_hmac_key,previous,
        )
        # This is a throwaway Portainer API rehearsal, NOT a v10
        # production launch. The candidate itself is inert.
        staged=False
        try:
            _,observed=client.request("GET",f"/api/stacks/{new_id}")
            _,candidate=client.request("GET",f"/api/stacks/{new_id}/file")
            if (
                type(observed) is not dict
                or observed.get("Id")!=new_id
                or observed.get("Name")!=name
                or observed.get("EndpointId")!=endpoint_id
                or type(candidate) is not dict
                or candidate.get("StackFileContent")!=compose.decode("ascii")
                or client.original(original_v9_stack_id,original_v9_stack_name)!=before
            ):
                _deny()
            staged=True
        finally:
            # Even if the new stack is malformed, the ID is isolated from
            # original v9 and physically journaled; only that ID may be
            # explicitly deleted. No auto retry on uncertain DELETE.
            previous=_write_once(
                journal,_FILES[2],{"stack_id":new_id},
                journal_hmac_key,previous,
            )
            client.request(
                "DELETE",f"/api/stacks/{new_id}?endpointId={endpoint_id}&removeVolumes=false",
                statuses=(200,204),
            )
        if (
            not staged
            or client.original(original_v9_stack_id,original_v9_stack_name)!=before
        ):
            _deny()
        # A 404 for the deleted candidate is expected. request() rejects
        # non-200, so treat a 404 only through an exact, pinned method.
        _,remains=client.request("GET","/api/stacks")
        if (
            type(remains) is not list
            or any(
                type(x) is dict and (x.get("Id")==new_id or x.get("Name")==name)
                for x in remains
            )
        ):
            _deny()
        previous=_write_once(
            journal,_FILES[3],{"stack_id":new_id,"v9_metadata_sha256":before[0],
                               "v9_compose_sha256":before[1]},
            journal_hmac_key,previous,
        )
        return {
            "kind":_SCHEMA,
            "original_v9_stack_metadata_and_compose_unchanged":True,
            "original_v9_stack_updated_or_deleted":False,
            "original_v9_stack_id":original_v9_stack_id,
            "independently_signed_original_handoff_reverified":True,
            "independent_external_operator_ed25519_approval_verified":True,
            "approval_binds_original_v9_stack_candidate_tls_and_one_use_job":True,
            "external_approval_real_human_identity_verified":False,
            "actual_TLS_portainer_create_readback_then_delete_executed":True,
            "new_v10_stack_id_deleted":new_id,
            "new_v10_compose_source_sha256_matches_signed_owner_handoff":True,
            "new_stack_volume_deletion_requested":False,
            "real_operator_Portainer_contacted":False,
            "rollback_completed_for_disposable_new_stack":True,
            "original_v9_writers_globally_fenced":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=("V10OriginalPortainerIsolatedLifecycleDenied",
         "rehearse_original_signed_v10_disposable_Portainer_stack")
