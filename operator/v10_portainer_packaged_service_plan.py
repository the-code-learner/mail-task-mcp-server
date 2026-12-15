"""External, CI-only signed activation plan for actual immutable Core service.

This is NOT the existing inert source-review YAML and cannot authorize a
production stack. The distinct controller signer approves the exact active
single-file Compose bytes, the original Core owner's grant and the protected
old stack snapshot. No Docker/Portainer client or signing private key here.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tarfile

from v10_portainer_isolated_stack_rehearsal import _FILES,_SCHEMA
from v10_portainer_isolated_journal_recovery import _KEYS,_STATES,_PHASES

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_DOMAIN=b"postmaster.v10.preproduction.packaged-service-stack-approval.v1\0"
_CORE_DOMAIN=b"postmaster.v10.owner-file-core-activation.v1\0"
_HEX=re.compile(r"[0-9a-f]{64}")
_COMMIT=re.compile(r"[0-9a-f]{40}")
_NAME=re.compile(r"postmaster-v10-ci-[a-z0-9-]{1,42}")
_ENTRY="/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"
_ARCHIVE="/mnt/v10-real-source-oci/image.oci.tar"
_DENIAL="v10 isolated packaged service stack approval refused"


class ActivePackagedPlanDenied(PermissionError):
    def __init__(self,phase="validation"):
        super().__init__(_DENIAL)
        self.phase=phase


def _deny():
    raise ActivePackagedPlanDenied()


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _is_sha(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def _unique(raw):
    def pairs(items):
        result={}
        for k,v in items:
            if k in result:
                _deny()
            result[k]=v
        return result
    obj=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _: _deny())
    if type(obj) is not dict:
        _deny()
    return obj


def _envelope(raw,public,domain):
    if type(raw) is not bytes or not 1<=len(raw)<=8192 or type(public) is not bytes or len(public)!=32:
        _deny()
    doc=_unique(raw)
    if set(doc)!={"claim","signature_ed25519_base64"} or canonical(doc)!=raw or type(doc["claim"]) is not dict:
        _deny()
    text=doc["signature_ed25519_base64"]
    if type(text) is not str:
        _deny()
    sig=base64.b64decode(text,validate=True)
    if len(sig)!=64 or base64.b64encode(sig).decode("ascii")!=text:
        _deny()
    Ed25519PublicKey.from_public_bytes(public).verify(sig,domain+canonical(doc["claim"]))
    return doc["claim"]


def _guest_path(value):
    if type(value) is not str or len(value)>512:
        _deny()
    p=Path(value)
    if (not p.is_absolute() or p.as_posix()!=value or len(p.parts)<3
        or p.parts[:2]!=("/","tmp") or any(re.fullmatch(r"[A-Za-z0-9_.-]+",part) is None
            or part in (".","..") for part in p.parts[2:])):
        _deny()
    return p


def _flag_values(mode,action,args):
    if mode not in ("fresh","upgrade") or action not in ("serve","recover") or type(args) is not list:
        _deny()
    paths={"intent-file","trusted-release-root-file","operator-public-key-file",
           "ledger-root","runtime-profile-file","runtime-profile-key-root","runtime-profile-state-root",
           mode+"-native-bootstrap-root",mode+"-native-ipc-root","signed-operator-approval-file"}
    extra={"independent-operator-key-sha256"}
    if action=="recover":
        paths.add("signed-recovery-approval-file")
        extra|={"expected-clean-generation","expected-clean-head-sha256","expected-clean-profile-receipt-sha256"}
    flags={}
    i=0
    while i<len(args):
        token=args[i]
        if type(token) is not str or not token.startswith("--") or token[2:] in flags:
            _deny()
        name=token[2:]
        if name=="explicit-preproduction-only":
            flags[name]=True
            i+=1
            continue
        if name not in paths|extra or i+1>=len(args) or type(args[i+1]) is not str:
            _deny()
        value=args[i+1]
        if name in paths:
            _guest_path(value)
        elif name=="expected-clean-generation":
            if value!="1":
                _deny()
        elif not _is_sha(value):
            _deny()
        flags[name]=value
        i+=2
    if set(flags)!=paths|extra|{"explicit-preproduction-only"}:
        _deny()
    return flags


def _fixture_roots(state,archive,mode,run):
    if (not isinstance(state,Path) or not isinstance(archive,Path)
        or type(run) is not str or re.fullmatch(r"[0-9]{1,18}",run) is None
        or state.name!=mode or state.parent.parent!=Path("/tmp")
        or not state.parent.name.startswith("v10-ci-actual-core-container-"+run+"-")
        or archive!=Path("/tmp/v10-real-original-oci-handoff-"+run)
        or state.resolve(strict=True)!=state or archive.resolve(strict=True)!=archive):
        _deny()
    for path,uid,permission in ((state.parent,0,0o700),(state,65532,0o1777),(archive,65532,0o700)):
        s=path.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=uid or stat.S_IMODE(s.st_mode)!=permission:
            _deny()


def _read_guest(state,value,limit):
    p=state.joinpath(*_guest_path(value).parts[2:])
    if p.resolve(strict=True)!=p or p.parent.lstat().st_uid!=65532 or stat.S_IMODE(p.parent.lstat().st_mode)!=0o700:
        _deny()
    info=p.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=65532 or info.st_nlink!=1
        or stat.S_IMODE(info.st_mode)!=0o600 or not 1<=info.st_size<=limit):
        _deny()
    pin=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns,s.st_mode,s.st_uid,s.st_nlink)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        if pin(os.fstat(fd))!=pin(info):
            _deny()
        raw=os.read(fd,limit+1)
        if len(raw)!=info.st_size or pin(os.fstat(fd))!=pin(info) or pin(p.lstat())!=pin(info):
            _deny()
        return raw
    finally:
        os.close(fd)


def _archive_graph_identity(tar,*,leaf,image):
    """Authenticate the runnable ancestor chain, not arbitrary archive blobs.

    Containerd Docker ImageInspect.Id can be a content-addressed index,
    runnable manifest, or config. The earlier whole-archive gate already
    checked all layer blobs, attestation and signature; this independent
    readback additionally binds the actual Engine's ordered rootfs and
    runtime config to the exact runnable leaf and config bytes.
    """
    if not _is_sha(leaf) or type(image) is not dict:
        _deny()
    members={}
    for member in tar:
        if (len(members)>=512 or member.name in members
            or not (member.isfile() or member.isdir())):
            _deny()
        members[member.name]=member
    def read(name,limit=1024*1024):
        m=members.get(name)
        if m is None or not m.isfile() or not 1<=m.size<=limit:
            _deny()
        with tar.extractfile(m) as stream:
            raw=stream.read(limit+1)
        if len(raw)!=m.size:
            _deny()
        return raw
    def descriptor(desc):
        if type(desc) is not dict or type(desc.get("digest")) is not str:
            _deny()
        digest=desc["digest"]
        if re.fullmatch(r"sha256:[0-9a-f]{64}",digest) is None:
            _deny()
        raw=read("blobs/sha256/"+digest[7:])
        if (type(desc.get("size")) is not int or len(raw)!=desc["size"]
            or _sha(raw)!=digest[7:]):
            _deny()
        return digest,_unique(raw)
    docker=json.loads(read("manifest.json",131072))
    if type(docker) is not list or len(docker)!=1 or type(docker[0]) is not dict:
        _deny()
    item=docker[0]
    name=item.get("Config")
    if type(name) is not str or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}",name) is None:
        _deny()
    raw=read(name)
    config_id="sha256:"+_sha(raw)
    if config_id[7:]!=name.rsplit("/",1)[1]:
        _deny()
    config=_unique(raw)
    layers=item.get("Layers")
    if (type(layers) is not list or not 1<=len(layers)<=256
        or any(type(x) is not str or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}",x) is None for x in layers)):
        _deny()
    index=_unique(read("index.json"))
    if (index.get("schemaVersion")!=2 or type(index.get("manifests")) is not list
        or len(index["manifests"])!=1):
        _deny()
    visited=set()
    found=[]
    def walk(desc,parents):
        digest,node=descriptor(desc)
        if digest in visited or len(visited)>=4 or len(parents)>3 or node.get("schemaVersion")!=2:
            _deny()
        visited.add(digest)
        chain=(*parents,digest)
        if "manifests" in node:
            children=node["manifests"]
            if (type(children) is not list or not 1<=len(children)<=4
                or "config" in node or "layers" in node):
                _deny()
            for child in children:
                walk(child,chain)
            return
        if digest!="sha256:"+leaf:
            # The sole previously audited non-runnable in-toto attestation
            # is NEVER an eligible local store identity.
            ann=desc.get("annotations")
            platform=desc.get("platform")
            if (type(ann) is not dict or type(platform) is not dict
                or ann.get("vnd.docker.reference.type")!="attestation-manifest"
                or ann.get("vnd.docker.reference.digest")!="sha256:"+leaf
                or platform.get("os")!="unknown" or platform.get("architecture")!="unknown"):
                _deny()
            return
        conf=node.get("config")
        manifest_layers=node.get("layers")
        if (type(conf) is not dict or conf.get("digest")!=config_id
            or conf.get("size")!=len(raw)
            or type(manifest_layers) is not list
            or [x.get("digest") if type(x) is dict else None for x in manifest_layers]!=
                ["sha256:"+x.rsplit("/",1)[1] for x in layers]):
            _deny()
        found.append(chain)
    walk(index["manifests"][0],())
    if len(found)!=1 or image.get("Id") not in (*found[0],config_id):
        _deny()
    runtime=config.get("config")
    rootfs=config.get("rootfs")
    actual=image.get("Config")
    actual_root=image.get("RootFS")
    if (type(runtime) is not dict or type(rootfs) is not dict
        or type(actual) is not dict or type(actual_root) is not dict
        or rootfs.get("type")!="layers" or actual_root.get("Type")!="layers"
        or type(rootfs.get("diff_ids")) is not list or len(rootfs["diff_ids"])!=len(layers)
        or any(type(x) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}",x) is None for x in rootfs["diff_ids"])
        or actual_root.get("Layers")!=rootfs["diff_ids"]
        or image.get("Os")!=config.get("os") or image.get("Architecture")!=config.get("architecture")
        or config.get("os")!="linux" or config.get("architecture")!="amd64"):
        _deny()
    for field in ("User","Entrypoint","Cmd","WorkingDir","Env","Labels",
                  "ExposedPorts","Volumes","OnBuild","StopSignal","Healthcheck","Shell",
                  "ArgsEscaped","NetworkDisabled","Hostname","Domainname","MacAddress",
                  "AttachStdin","AttachStdout","AttachStderr","Tty","OpenStdin","StdinOnce"):
        expected=runtime.get(field)
        observed=actual.get(field)
        if expected!=observed and not (
            field not in ("User","Entrypoint","WorkingDir","Env","Labels")
            and expected in (None,[],{},"",False) and observed in (None,[],{},"",False)
        ):
            _deny()
    return {"local_image_store_id":image["Id"],"archived_config_sha256":config_id[7:],
            "archived_runnable_ancestor_sha256s":[x[7:] for x in found[0]],
            "archived_rootfs_diff_ids_sha256":_sha(canonical(rootfs["diff_ids"])),
            "archived_runtime_config_sha256":_sha(canonical(runtime))}


def _archive_image_identity(archive,expected_archive_sha,*,leaf,image):
    # Rehash the whole private archive and use the exact same open
    # descriptor for the independently authenticated graph readback.
    p=archive/"image.oci.tar"
    info=p.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=65532 or info.st_nlink!=1
        or stat.S_IMODE(info.st_mode)!=0o600):
        _deny()
    pin=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns,s.st_mode,s.st_uid,s.st_nlink)
    if not _is_sha(expected_archive_sha) or not 1<=info.st_size<=4*1024*1024*1024:
        _deny()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        opened=os.fstat(stream.fileno())
        if pin(opened)!=pin(info):
            _deny()
        sha=hashlib.sha256()
        total=0
        while chunk:=stream.read(4*1024*1024):
            total+=len(chunk)
            if total>info.st_size:
                _deny()
            sha.update(chunk)
        if total!=info.st_size or sha.hexdigest()!=expected_archive_sha:
            _deny()
        stream.seek(0)
        with tarfile.open(fileobj=stream,mode="r:") as tar:
            proof=_archive_graph_identity(tar,leaf=leaf,image=image)
        if pin(os.fstat(stream.fileno()))!=pin(info) or pin(p.lstat())!=pin(info):
            _deny()
        return proof


def _compose(*,name,mode,action,args,state,archive,source,archive_sha,leaf,image_id):
    _flag_values(mode,action,args)
    if (not isinstance(state,Path) or not isinstance(archive,Path)
        or any(not v.is_absolute() or v.as_posix()!=str(v) or any(
            re.fullmatch(r"[A-Za-z0-9_.-]+",part) is None or part in (".","..")
            for part in v.parts[1:]) for v in (state,archive))):
        _deny()
    if (type(name) is not str or _NAME.fullmatch(name) is None
        or type(source) is not str or _COMMIT.fullmatch(source) is None
        or not _is_sha(archive_sha) or not _is_sha(leaf)
        or type(image_id) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}",image_id)):
        _deny()
    return canonical({
        "name":name,
        "services":{"core":{
            "image":image_id,"pull_policy":"never","init":True,
            "entrypoint":["/opt/venv/bin/python",_ENTRY],
            "command":["--core",mode,action,*args],
            "user":"65532:65532","network_mode":"none","read_only":True,
            "restart":"no","cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
            "pids_limit":256,"mem_limit":"3g","cpus":2,
            "environment":{
                "POSTMASTER_V10_DEV_ONLY":"1","POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
                "POSTMASTER_V10_OPERATOR_CI_ONLY":"1","POSTMASTER_V10_REAL_IMAGE_ARCHIVE":_ARCHIVE,
                "POSTMASTER_V10_REAL_IMAGE_SOURCE":source,"POSTMASTER_V10_REAL_IMAGE_SHA256":archive_sha,
                "POSTMASTER_V10_REAL_IMAGE_LEAF":leaf,
            },
            "volumes":[
                {"type":"bind","source":str(state),"target":"/tmp","read_only":False,"bind":{"create_host_path":False}},
                {"type":"bind","source":str(archive),"target":"/mnt/v10-real-source-oci","read_only":True,"bind":{"create_host_path":False}},
            ],
        }},
        "x-postmaster-deployment":{"mode":mode,"source_commit":source,"signed_OCI_leaf_sha256":leaf,
            "original_archive_sha256":archive_sha,"local_image_store_id":image_id,
            "production_ready":False,"live_cutover_authorized":False},
    })+b"\n"


def review_isolated_packaged_service_stack(*,name,mode,action,args,state,archive,run,source,
        archive_sha,leaf,image_id,image_inspect,old_stack_id,old_hashes,endpoint,port,ca_sha,job):
    """Pure review of exact input and Core owner grant; no network or writes."""
    phase="environment"
    try:
        if os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("GITHUB_RUN_ID")!=run:
            _deny()
        phase="fixture-roots"
        _fixture_roots(state,archive,mode,run)
        phase="controller-parameters"
        if (any(type(v) is not int or v<1 or v>2**31-1 for v in (old_stack_id,endpoint))
            or type(port) is not int or not 1<=port<=65535
            or type(old_hashes) is not tuple or len(old_hashes)!=2 or not all(_is_sha(v) for v in (*old_hashes,ca_sha))
            or type(job) is not str or not re.fullmatch(r"v10-stack-[a-z0-9-]{1,80}",job)):
            _deny()
        phase="archive-image-graph"
        identity=_archive_image_identity(archive,archive_sha,leaf=leaf,image=image_inspect)
        if identity["local_image_store_id"]!=image_id:
            _deny()
        phase="exact-cli-flags"
        flags=_flag_values(mode,action,args)
        phase="owner-public-pins"
        pub=_read_guest(state,flags["operator-public-key-file"],32)
        publisher=_read_guest(state,flags["trusted-release-root-file"],32)
        if len(pub)!=32 or len(publisher)!=32 or hmac.compare_digest(pub,publisher) or _sha(pub)!=flags["independent-operator-key-sha256"]:
            _deny()
        phase="owner-grant-envelope"
        raw=_read_guest(state,flags["signed-operator-approval-file"],8192)
        claim=_envelope(raw,pub,_CORE_DOMAIN)
        phase="owner-grant-binding"
        if (claim.get("schema")!="postmaster.v10.preproduction.owner-file-core-activation.v1"
            or claim.get("decision")!="APPROVE_ONE_ORIGINAL_NETWORKLESS_CORE_RUST_LIFETIME"
            or claim.get("mode")!=mode or claim.get("source_commit")!=source
            or claim.get("original_signed_archive_sha256")!=archive_sha
            or claim.get("packaged_owner_runtime_image_bytes_verified") is not True
            or claim.get("packaged_owner_runtime_OCI_leaf_sha256")!=leaf
            or claim.get("independent_operator_public_key_sha256")!=_sha(pub)
            or claim.get("production_ready") is not False or claim.get("live_cutover_authorized") is not False
            or not all(_is_sha(claim.get(k)) for k in ("original_handoff_receipt_hmac_sha256","immutable_compose_sha256"))
            or claim.get("installation_intent_sha256")!=_sha(_read_guest(state,flags["intent-file"],8192))):
            _deny()
        grant=_sha(raw)
        if action=="recover":
            phase="recovery-grant-binding"
            raw_recovery=_read_guest(state,flags["signed-recovery-approval-file"],8192)
            recovery=_envelope(raw_recovery,pub,_CORE_DOMAIN)
            if (recovery.get("schema")!="postmaster.v10.preproduction."+mode+"-file-recovery.v1"
                or recovery.get("decision")!="RECOVER_EXACT_CLEAN_GENERATION_ONCE"
                or recovery.get("mode")!=mode or recovery.get("original_claim_sha256")!=_sha(canonical(claim))
                or recovery.get("original_owner_approval_sha256")!=grant
                or recovery.get("original_handoff_receipt_hmac_sha256")!=claim["original_handoff_receipt_hmac_sha256"]
                or recovery.get("prior_generation")!=1 or recovery.get("next_generation")!=2
                or recovery.get("prior_core_head_sha256")!=flags["expected-clean-head-sha256"]
                or recovery.get("prior_profile_receipt_sha256")!=flags["expected-clean-profile-receipt-sha256"]
                or recovery.get("production_ready") is not False or recovery.get("live_cutover_authorized") is not False):
                _deny()
            grant=_sha(raw_recovery)
        phase="active-compose"
        compose=_compose(name=name,mode=mode,action=action,args=args,state=state,archive=archive,
                         source=source,archive_sha=archive_sha,leaf=leaf,image_id=image_id)
        controller_claim={
            "schema":"postmaster.v10.preproduction.packaged-service-stack-approval.v1",
            "decision":"APPROVE_ONE_ISOLATED_CORE_STACK_CREATE_AND_OWN_DELETE_ONLY",
            "name":name,"mode":mode,"action":action,"job":job,"source_commit":source,
            "archive_sha256":archive_sha,"signed_OCI_leaf_sha256":leaf,**identity,
            "original_handoff_receipt_hmac_sha256":claim["original_handoff_receipt_hmac_sha256"],
            "inert_original_yaml_sha256":claim["immutable_compose_sha256"],
            "core_owner_grant_sha256":grant,"active_compose_sha256":_sha(compose),
            "old_stack_id":old_stack_id,"old_stack_metadata_sha256":old_hashes[0],
            "old_stack_compose_sha256":old_hashes[1],"endpoint_id":endpoint,
            "localhost_TLS_port":port,"TLS_CA_sha256":ca_sha,
            "state_device":state.stat().st_dev,"state_inode":state.stat().st_ino,
            "archive_device":archive.stat().st_dev,"archive_inode":archive.stat().st_ino,
            "production_ready":False,"live_cutover_authorized":False,
        }
        return compose,controller_claim,pub,publisher
    except Exception:
        # Fixed source-owned phase ONLY, never a path, grant, raw response,
        # signature, key, credential or exception message.
        raise ActivePackagedPlanDenied(phase) from None


def verify_isolated_packaged_service_stack_approval(*,expected_claim,raw,public,public_sha,owner_public,publisher_public):
    try:
        if (not _is_sha(public_sha) or type(public) is not bytes or len(public)!=32
            or _sha(public)!=public_sha or public in (owner_public,publisher_public)
            or expected_claim.get("production_ready") is not False
            or expected_claim.get("live_cutover_authorized") is not False
            or canonical(_envelope(raw,public,_DOMAIN))!=canonical(expected_claim)):
            _deny()
        return _sha(raw)
    except Exception:
        _deny()


def readback_isolated_packaged_service_journal(*,journal,run,expected_claim,
        controller_public_sha,owner_public,publisher_public,journal_key,
        retained_count,retained_mac,explicit_offline_preproduction_only=False):
    """Independently verify signed active Compose and a retained HMAC prefix.

    No Docker, HTTP, source archive access, key generation or mutations.
    A valid prior record does not establish current remote state. Missing
    keys/pins or a truncated retained prefix deny; never resume a request.
    """
    fd=-1
    try:
        if (explicit_offline_preproduction_only is not True
            or os.name!="posix" or os.getenv("GITHUB_ACTIONS")!="true"
            or type(run) is not str or not re.fullmatch(r"[0-9]{1,24}",run)
            or os.getenv("GITHUB_RUN_ID")!=run or not isinstance(journal,Path)
            or journal.parent.name!="external-controller"
            or journal.parent.parent.parent!=Path("/tmp")
            or not journal.parent.parent.name.startswith("v10-ci-actual-core-container-"+run+"-")
            or type(expected_claim) is not dict or journal.name!=expected_claim.get("job")
            or not re.fullmatch(r"v10-stack-[a-z0-9-]{1,80}",journal.name)
            or type(journal_key) is not bytes or len(journal_key)!=32
            or type(retained_count) is not int or not 1<=retained_count<=4
            or not _is_sha(retained_mac)
            or type(owner_public) is not bytes or len(owner_public)!=32
            or type(publisher_public) is not bytes or len(publisher_public)!=32
            or owner_public==publisher_public):
            _deny()
        def fp(s):
            return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,
                    s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        roots=(journal.parent.parent,journal.parent,journal)
        before=[]
        for root in roots:
            s=root.lstat()
            if (not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid()
                or stat.S_IMODE(s.st_mode)!=0o700):
                _deny()
            before.append(fp(s))
        fd=os.open(journal,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        if fp(os.fstat(fd))!=before[-1]:
            _deny()
        entries=set(os.listdir(fd))
        fixed={"active-compose.yml","controller-approval.json","controller.pub"}
        count=len(entries)-len(fixed)
        if not retained_count<=count<=4 or entries!=fixed|set(_FILES[:count]):
            _deny()
        pins={}
        def read(name,limit):
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1
                or not 1<=st.st_size<=limit):
                _deny()
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
            try:
                if fp(os.fstat(f))!=fp(st):
                    _deny()
                buf=bytearray()
                while len(buf)<=limit:
                    part=os.read(f,min(65536,limit+1-len(buf)))
                    if not part:
                        break
                    buf.extend(part)
                if (len(buf)!=st.st_size or fp(os.fstat(f))!=fp(st)
                    or fp(os.stat(name,dir_fd=fd,follow_symlinks=False))!=fp(st)):
                    _deny()
                pins[name]=fp(st)
                return bytes(buf)
            finally:
                os.close(f)
        compose=read("active-compose.yml",512*1024)
        raw=read("controller-approval.json",8192)
        public=read("controller.pub",32)
        approval_sha=verify_isolated_packaged_service_stack_approval(
            expected_claim=expected_claim,raw=raw,public=public,
            public_sha=controller_public_sha,owner_public=owner_public,
            publisher_public=publisher_public)
        claim=expected_claim
        if (claim.get("schema")!="postmaster.v10.preproduction.packaged-service-stack-approval.v1"
            or claim.get("decision")!="APPROVE_ONE_ISOLATED_CORE_STACK_CREATE_AND_OWN_DELETE_ONLY"
            or claim.get("active_compose_sha256")!=_sha(compose)
            or type(claim.get("name")) is not str or not _NAME.fullmatch(claim["name"])
            or any(type(claim.get(k)) is not int or not 1<=claim[k]<=2**31-1
                   for k in ("old_stack_id","endpoint_id"))
            or not all(_is_sha(claim.get(k)) for k in
                ("old_stack_metadata_sha256","old_stack_compose_sha256"))):
            _deny()
        intent={"v9_metadata_sha256":claim["old_stack_metadata_sha256"],
                "v9_compose_sha256":claim["old_stack_compose_sha256"],
                "candidate_sha256":_sha(compose),"v9_stack_id":claim["old_stack_id"],
                "endpoint_id":claim["endpoint_id"],"candidate_stack_name":claim["name"],
                "operator_approval_sha256":approval_sha}
        prior="0"*64
        stack=None
        for index,name in enumerate(_FILES[:count]):
            raw=read(name,4096)
            if not raw.endswith(b"\n"):
                _deny()
            record=_unique(raw[:-1])
            if (set(record)!=_KEYS[index] or canonical(record)+b"\n"!=raw
                or record["schema"]!=_SCHEMA or record["state"]!=_STATES[index]
                or record["previous_mac"]!=prior):
                _deny()
            mac=record.pop("mac")
            if not _is_sha(mac) or not hmac.compare_digest(mac,hmac.new(
                    journal_key,b"v10-portainer-isolated-journal\0"+canonical(record),
                    hashlib.sha256).hexdigest()):
                _deny()
            body={k:v for k,v in record.items() if k not in ("schema","state","previous_mac")}
            if index==0:
                if canonical(body)!=canonical(intent):
                    _deny()
            else:
                value=body["stack_id"]
                if (type(value) is not int or not 1<=value<=2**31-1
                    or value==claim["old_stack_id"] or (stack is not None and value!=stack)):
                    _deny()
                stack=value
                expected={"stack_id":stack}
                if index==3:
                    expected.update(v9_metadata_sha256=intent["v9_metadata_sha256"],
                                    v9_compose_sha256=intent["v9_compose_sha256"])
                if canonical(body)!=canonical(expected):
                    _deny()
            if index+1==retained_count and not hmac.compare_digest(mac,retained_mac):
                _deny()
            prior=mac
        if (set(os.listdir(fd))!=entries or fp(os.fstat(fd))!=before[-1]
            or any(fp(root.lstat())!=old for root,old in zip(roots,before))
            or any(fp(os.stat(n,dir_fd=fd,follow_symlinks=False))!=p for n,p in pins.items())):
            _deny()
        return {"previous_process_journal_stage":_PHASES[count-1],
                "record_count":count,"last_mac":prior,"candidate_stack_id":stack,
                "controller_signature_reverified":True,
                "retained_prefix_reverified":True,
                "current_remote_state_verified":False,
                "automatic_create_or_delete_authorized":False,
                "production_ready":False,"live_cutover_authorized":False}
    except Exception:
        _deny()
    finally:
        if fd>=0:
            os.close(fd)
