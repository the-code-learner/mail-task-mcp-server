"""ACTUAL Portainer CE + Docker Engine API conformance, disposable GitHub CI only.

This intentionally does NOT call the user’s Portainer, original v9 or live
Postmaster. A fresh GitHub-hosted Docker runner gets TWO synthetic BusyBox
stacks, and the ORIGINAL restricted _LocalPortainer transport (not a mock)
creates/reads/deletes only a distinct candidate. A genuine Docker Engine
asserts the old stack is still running, with original Portainer Env and
Compose unchanged; candidate must be truly running (not just REST 200) and
absent after DELETE. No Core, plugin, mail credentials, user data or actual
Postmaster OCI image is deployed. No Docker socket enters any application.
"""
from __future__ import annotations

from datetime import datetime,timedelta,timezone
import hashlib
import http.client
import ipaddress
import json
import re
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from v10_portainer_isolated_stack_rehearsal import (
    _LocalPortainer,V10OriginalPortainerIsolatedLifecycleDenied,
)

_TAG="portainer/portainer-ce:2.39.0"
_SYNTHETIC_IMAGE="busybox:1.36.1"
_S="v10-real-portainer-ce-synthetic-ci"
_ORIGINAL_IMAGE="postmaster-v10-local-ci-only:smoke"
_SOURCE_SHA=re.compile(r"[a-f0-9]{40}\Z")
_DENIAL="actual disposable Portainer CE and Docker Engine compatibility refused"
_MAX=512*1024


class ActualPortainerCEIsolatedCITestDenied(RuntimeError):
    """Fixed refusal; do not expose credentials, Env, ports or Docker logs."""


def _deny()->None:
    raise ActualPortainerCEIsolatedCITestDenied(_DENIAL)


def _environment()->None:
    if (
        os.name!="posix"
        or os.geteuid()==0
        or os.environ.get("GITHUB_ACTIONS")!="true"
        or os.environ.get("RUNNER_OS")!="Linux"
        or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.environ.get("POSTMASTER_V10_PORTAINER_CE_REAL_CI")!="1"
        or os.environ.get("POSTMASTER_V10_OPERATOR_CI_ONLY")!="1"
        or not Path("/var/run/docker.sock").is_socket()
        or not shutil.which("docker")
        or Path("/data").exists()
        or any(os.getenv(v) for v in (
            "PORTAINER_API_TOKEN","PORTAINER_API_KEY","SMTP_HOST",
            "IMAP_HOST","MAIL_PASSWORD","CF_ACCESS_CLIENT_SECRET",
            "GITHUB_TOKEN","GHCR_TOKEN","CLOUDFLARE_API_TOKEN",
        ))
    ):
        _deny()


def _docker(*args:str,limit:int=2*1024*1024)->bytes:
    if (
        not args or any(type(s) is not str or len(s)>400 for s in args)
        or args[0] not in ("info","image","pull","run","ps","inspect","rm","logs")
    ):
        _deny()
    result=subprocess.run(
        ["docker",*args],check=False,stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,timeout=140,close_fds=True,
        env={k:v for k,v in os.environ.items()
             if k in ("PATH","HOME","DOCKER_HOST","DOCKER_CONFIG")},
    )
    if result.returncode or len(result.stdout)>limit:
        _deny()
    return result.stdout.strip()


def _server_certificate(root:Path)->tuple[Path,Path]:
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"127.0.0.1")])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(hours=1))
        .not_valid_after(now+timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        ]),critical=False).sign(private,hashes.SHA256()))
    public=root/"tls-server-cert.pem"
    key=root/"tls-server-private.key"
    public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    public.chmod(0o600)
    key.chmod(0o600)
    return public,key


def _json(raw:bytes)->object:
    if not raw or len(raw)>_MAX:
        _deny()
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:_deny()
            result[k]=v
        return result
    try:
        return json.loads(raw.decode("utf-8","strict"),
                          object_pairs_hook=unique,
                          parse_constant=lambda _: _deny())
    except (UnicodeError,ValueError,TypeError):
        _deny()


def _request(*,port:int,ca:Path,method:str,path:str,
             payload:dict|None=None,bearer:str|None=None,
             api_key:str|None=None,multipart:bytes|None=None,
             boundary:str|None=None,allowed:tuple[int,...]=(200,)):
    """Provisioning API only: JWT and token never appear in stack controller."""
    if (
        method not in ("GET","POST","DELETE")
        or not path.startswith("/api/")
        or not (bearer is None or api_key is None)
        or (payload is not None and multipart is not None)
    ):
        _deny()
    context=ssl.create_default_context(cafile=str(ca))
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    if not context.check_hostname or context.verify_mode!=ssl.CERT_REQUIRED:
        _deny()
    headers={"Accept":"application/json","Accept-Encoding":"identity",
             "Connection":"close"}
    if bearer is not None:
        headers["Authorization"]="Bearer "+bearer
    if api_key is not None:
        headers["X-API-Key"]=api_key
    raw=None
    if payload is not None:
        raw=json.dumps(payload,sort_keys=True,separators=(",",":")).encode()
        headers["Content-Type"]="application/json"
    if multipart is not None:
        raw=multipart
        headers["Content-Type"]="multipart/form-data; boundary="+boundary
    conn=http.client.HTTPSConnection(
        "127.0.0.1",port=port,context=context,timeout=10,
    )
    try:
        conn.request(method,path,body=raw,headers=headers)
        response=conn.getresponse()
        status=response.status
        if status not in allowed or response.getheader("Location"):
            _deny()
        if response.getheader("Content-Encoding","identity").lower()!="identity":
            _deny()
        n=response.getheader("Content-Length")
        if n and (not n.isdecimal() or int(n)>_MAX):
            _deny()
        data=response.read(_MAX+1)
        if len(data)>_MAX:
            _deny()
        return _json(data) if data else None
    finally:
        conn.close()


def _multipart(name:str,creation:int)->tuple[bytes,str]:
    boundary="v10Ci_"+secrets.token_hex(16)
    parts=[]
    for field,value in (("Name",name),("EndpointCreationType",str(creation))):
        parts.append(
            ("--"+boundary+"\r\n"
             'Content-Disposition: form-data; name="'+field+'"\r\n'
             "\r\n"+value+"\r\n").encode("ascii")
        )
    parts.append(("--"+boundary+"--\r\n").encode("ascii"))
    return b"".join(parts),boundary


def _container_health(label:str,*,must_exist:bool)->None:
    raw=_docker(
        "ps","--all","--quiet",
        "--filter","label=com.docker.compose.project="+label,
    )
    ids=[x for x in raw.decode("ascii").splitlines() if x]
    if not must_exist:
        if ids:_deny()
        return
    if len(ids)!=1:_deny()
    inspected=_json(_docker("inspect",ids[0]))
    if type(inspected) is not list or len(inspected)!=1:
        _deny()
    row=inspected[0]
    host=row.get("HostConfig",{})
    state=row.get("State",{})
    labels=row.get("Config",{}).get("Labels",{})
    if (
        type(host) is not dict or type(state) is not dict
        or type(labels) is not dict
        or labels.get("com.docker.compose.project")!=label
        or state.get("Running") is not True
        or host.get("NetworkMode")!="none"
        or host.get("ReadonlyRootfs") is not True
        or host.get("Privileged") is not False
        or host.get("Binds") not in (None,[])
        or row.get("Mounts") not in (None,[])
        or host.get("PortBindings") not in (None,{})
    ):
        _deny()



def _admit_real_original_image(expected_source_commit:str|None)->str|None:
    """Only reuse the source image already built, OCI-tar signed and verified.

    NEVER pull or substitute an image selected by the Portainer token,
    plugin, guest or from a web-supplied mutable registry reference.
    """
    if expected_source_commit is None:
        if os.environ.get("POSTMASTER_V10_CE_ORIGINAL_SOURCE_BUILT"):
            _deny()
        return None
    if (
        type(expected_source_commit) is not str
        or _SOURCE_SHA.fullmatch(expected_source_commit) is None
        or os.environ.get("POSTMASTER_V10_CE_ORIGINAL_SOURCE_BUILT")!="1"
        or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
    ):
        _deny()
    image=_json(_docker(
        "image","inspect",_ORIGINAL_IMAGE,"--format","{{json .}}",
    ))
    if type(image) is not dict:
        _deny()
    labels=(image.get("Config") or {}).get("Labels") or {}
    config=image.get("Config") or {}
    image_id=image.get("Id")
    if (
        type(labels) is not dict
        or type(image_id) is not str
        or re.fullmatch(r"sha256:[a-f0-9]{64}",image_id) is None
        or labels.get("org.opencontainers.image.revision")!=expected_source_commit
        or labels.get("com.postmaster.runtime.status")!="PREPRODUCTION-NOT-DEPLOYABLE"
        or labels.get("com.postmaster.runtime.cutover")!="DENIED"
        or labels.get("com.postmaster.runtime.migration")!="NOT-PERFORMED"
        or config.get("User")!="65532:65532"
        or config.get("Entrypoint")!=[
            "/opt/venv/bin/python",
            "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
        ]
        or image.get("Architecture")!="amd64"
        or image.get("Os")!="linux"
    ):
        _deny()
    return image_id


def _original_image_compose(*,scenario:str="smoke")->str:
    """Expose the real original source image ONLY in inert CI probe mode.

    The native v10 image intentionally DENIES --core. This Compose is NOT
    the immutable signed production Compose/Portainer live deployment.
    """
    if scenario not in ("smoke","refused_core") or type(scenario) is not str:
        _deny()
    command=(
        "--ci-synthetic-smoke" if scenario=="smoke"
        else "--core"
    )
    return (
        "services:\n"
        "  new-v10:\n"
        "    image: "+_ORIGINAL_IMAGE+"\n"
        "    pull_policy: never\n"
        "    init: true\n"
        "    command: ['"+command+"']\n"
        "    environment:\n"
        "      POSTMASTER_V10_DEV_ONLY: '1'\n"
        "      POSTMASTER_V10_PERSISTENCE_DEV_ONLY: '1'\n"
        "    network_mode: none\n"
        "    read_only: true\n"
        "    user: '65532:65532'\n"
        "    restart: 'no'\n"
        "    cap_drop: ['ALL']\n"
        "    security_opt: ['no-new-privileges:true']\n"
        "    tmpfs:\n"
        "      - /tmp:rw,nosuid,nodev,size=805306368,mode=1777\n"
    )


def _original_actual_docker_smoke(
    stack:str,expected_image_id:str,expected_commit:str,
    *,expected_exit_code:int=0,
)->None:
    if type(expected_exit_code) is not int or expected_exit_code not in (0,71):
        _deny()
    expected_cmd=(
        "--ci-synthetic-smoke" if expected_exit_code==0 else "--core"
    )
    """Observe actual original Python+Rust CI exit 0 inside real CE-created stack."""
    raw=_docker(
        "ps","--all","--quiet",
        "--filter","label=com.docker.compose.project="+stack,
    )
    ids=[x for x in raw.decode("ascii").splitlines() if x]
    if len(ids)!=1:_deny()
    for _ in range(150):
        image=_json(_docker("inspect",ids[0]))
        if type(image) is not list or len(image)!=1:
            _deny()
        row=image[0]
        if (
            row.get("Image")!=expected_image_id
            or type(row.get("HostConfig")) is not dict
            or type(row.get("Config")) is not dict
            or type(row.get("State")) is not dict
        ):
            _deny()
        host=row["HostConfig"]
        cfg=row["Config"]
        state=row["State"]
        labels=cfg.get("Labels") or {}
        if (
            type(labels) is not dict
            or labels.get("org.opencontainers.image.revision")!=expected_commit
            or labels.get("com.postmaster.runtime.cutover")!="DENIED"
            or cfg.get("User")!="65532:65532"
            or cfg.get("Cmd")!=[expected_cmd]
            or cfg.get("Entrypoint")!=[
                "/opt/venv/bin/python",
                "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
            ]
            or host.get("NetworkMode")!="none"
            or host.get("Init") is not True
            or type(host.get("RestartPolicy")) is not dict
            or host["RestartPolicy"].get("Name") not in ("no", "")
            or host.get("ReadonlyRootfs") is not True
            or host.get("Privileged") is not False
            or host.get("Binds") not in (None,[])
            or row.get("Mounts") not in (None,[])
            or host.get("PortBindings") not in (None,{})
        ):
            _deny()
        if state.get("Running") is False:
            if (
                state.get("Status")!="exited"
                or type(state.get("ExitCode")) is not int
                or state["ExitCode"]!=expected_exit_code
            ):
                # THIS candidate contains ONLY the original CI no-mail
                # Python+Rust smoke source and NO user v9 data/secrets.
                # Never dump raw Docker logs: extract only pre-reviewed
                # fixed source-owned failure categories and test counts.
                raw_log=_docker("logs",ids[0],limit=64*1024)
                fixed=(
                    "missing original CI artifact",
                    "original Git source SHA absent",
                    "nonroot Linux required",
                    "network-disabled container must expose loopback only",
                    "mounted source root must be read only",
                    "original 66-wheel MCP version drift",
                    "original Ed25519 dependency drift",
                    "original native Python wheel drift",
                    "actual Rust/Wasmtime Component Model self-test failed",
                    "original Wasmtime fixture was not actually invoked",
                    "original v10 Core lifespan and Rust IPC integration failed",
                    "legacy v9 runtime must never be imported in isolated Core tests",
                    "unsupported start arguments",
                    "missing explicit test-only authorization",
                    "pinned CPython 3.12 required",
                    "reviewed Debian trixie rootfs missing",
                    "Docker socket must never enter candidate",
                    "v9/mail data volumes must never enter candidate",
                    "mail, Access or deployment secrets are forbidden",
                )
                identified=[name for name in fixed
                            if name.encode("ascii") in raw_log]
                # All matching text is static first-party code, and
                # exit code is a public numeric Docker status.
                # NO email bodies/paths/credentials are ever printed.
                print(
                    "source-built Core Rust real CE smoke exit-code="+
                    str(state["ExitCode"])+
                    " approved_diagnostic_categories="+
                    json.dumps(identified,sort_keys=True),
                    flush=True,
                )
                _deny()
            if (
                type(row.get("RestartCount")) is not int
                or row["RestartCount"]!=0
                or state.get("Restarting") is not False
                or state.get("OOMKilled") is not False
            ):
                _deny()
            if expected_exit_code==71:
                # A nonzero Core refusal must STAY terminal. A Portainer
                # stack can exist even when its application never became
                # healthy: a 200/201 CREATE is NOT activation authority.
                # Observe real Docker again after a bounded hold.
                time.sleep(2)
                again=_json(_docker("inspect",ids[0]))
                if (
                    type(again) is not list or len(again)!=1
                    or type(again[0]) is not dict
                    or type(again[0].get("State")) is not dict
                    or again[0]["State"].get("Status")!="exited"
                    or again[0]["State"].get("ExitCode")!=71
                    or again[0].get("RestartCount")!=0
                ):
                    _deny()
            return
        time.sleep(1)
    _deny()


def _original_core_production_entrypoint_still_denied()->None:
    """Real original image must reject an unapproved live Core startup.

    This direct Docker negative case is independent of Portainer's real
    HTTP stack lifecycle; it never creates another Portainer stack.
    """
    args=[
        "docker","run","--rm","--network=none","--read-only",
        "--cap-drop=ALL","--security-opt=no-new-privileges:true",
        "--user","65532:65532","--pids-limit=128",
        "--tmpfs","/tmp:rw,nosuid,nodev,size=134217728,mode=1777",
        "--env","POSTMASTER_V10_DEV_ONLY=1",
        "--env","POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1",
        _ORIGINAL_IMAGE,"--core",
    ]
    completed=subprocess.run(
        args,check=False,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        timeout=30,close_fds=True,
        env={k:v for k,v in os.environ.items()
             if k in ("PATH","HOME","DOCKER_HOST","DOCKER_CONFIG")},
    )
    if (
        completed.returncode!=71
        or b"v10 isolated runtime entrypoint denied" not in completed.stderr
        or completed.stdout
    ):
        _deny()

def _compose(service:str)->str:
    if service not in ("old-v9","new-v10"):_deny()
    return (
        "services:\n"
        "  "+service+":\n"
        "    image: "+_SYNTHETIC_IMAGE+"\n"
        "    command: ['sleep', '3600']\n"
        "    network_mode: none\n"
        "    read_only: true\n"
        "    restart: 'no'\n"
        "    cap_drop: ['ALL']\n"
        "    security_opt: ['no-new-privileges:true']\n"
    )


def run_disposable_real_portainer_ce_compatibility(
    *,expected_source_built_commit:str|None=None,
    candidate_scenario:str="smoke",
    include_live_crash_review:bool=False,
)->dict[str,object]:
    _environment()
    if type(include_live_crash_review) is not bool:
        _deny()
    if (
        type(candidate_scenario) is not str
        or candidate_scenario not in ("smoke","refused_core")
        or (
            candidate_scenario=="refused_core"
            and expected_source_built_commit is None
        )
    ):
        _deny()
    expected_source_image_id=_admit_real_original_image(expected_source_built_commit)
    name="postmaster-v10-ci-"+secrets.token_hex(10)
    old_name="postmaster-v9-ci-"+secrets.token_hex(8)
    ce_name="postmaster-v10-ci-real-ce-"+secrets.token_hex(8)
    v9_fake_password=secrets.token_urlsafe(32)
    admin_password=secrets.token_urlsafe(36)
    ce_id=None
    journal_temp=None
    try:
        with tempfile.TemporaryDirectory(
            prefix="postmaster-v10-ce-real-ci-",dir="/tmp",
        ) as directory:
            root=Path(directory)
            root.chmod(0o700)
            ca,key=_server_certificate(root)
            sock=socket.socket()
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
            sock.close()
            _docker("info","--format","{{.ServerVersion}}")
            _docker("pull",_SYNTHETIC_IMAGE,limit=4096)
            # THE DOCKER SOCKET EXISTS ONLY INSIDE THE THROWAWAY
            # PORTAINER CONTAINER; NEVER CORE, PLUGIN, OR END USER.
            ce_id=_docker(
                "run","--detach","--name",ce_name,
                "--publish",f"127.0.0.1:{port}:9443",
                "--mount","type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock",
                "--mount",f"type=bind,src={ca},dst=/certs/server.crt,readonly",
                "--mount",f"type=bind,src={key},dst=/certs/server.key,readonly",
                "--tmpfs","/tmp:rw,noexec,nosuid,size=32m",
                _TAG,"--sslcert","/certs/server.crt",
                "--sslkey","/certs/server.key",
                limit=4096,
            ).decode("ascii")
            if len(ce_id)!=64 or any(c not in "0123456789abcdef" for c in ce_id):
                _deny()
            # An actual Portainer CE instance, not a local mock.
            ready=False
            for _ in range(35):
                try:
                    row=_request(
                        port=port,ca=ca,method="GET",path="/api/status",
                        allowed=(200,),
                    )
                    if type(row) is dict:
                        ready=True
                        break
                except (OSError,ssl.SSLError,TimeoutError,
                        ActualPortainerCEIsolatedCITestDenied):
                    pass
                time.sleep(2)
            if not ready:_deny()
            _request(port=port,ca=ca,method="POST",
                     path="/api/users/admin/init",
                     payload={"Username":"admin","Password":admin_password},
                     allowed=(200,201,204))
            authenticated=_request(port=port,ca=ca,method="POST",
                       path="/api/auth",
                       payload={"username":"admin","password":admin_password},
                       allowed=(200,))
            if type(authenticated) is not dict or type(authenticated.get("jwt")) is not str:
                _deny()
            jwt=authenticated["jwt"]
            user_id=1
            self_user=_request(port=port,ca=ca,method="GET",
                      path="/api/users/me",bearer=jwt)
            if type(self_user) is dict:
                user_id=self_user.get("Id")
            if type(user_id) is not int or user_id<1:_deny()
            token=_request(port=port,ca=ca,method="POST",
                    path=f"/api/users/{user_id}/tokens",
                    bearer=jwt,payload={
                        "description":"v10-disposable-ci-only",
                        "password":admin_password,
                    },allowed=(200,201))
            api_key=token.get("rawAPIKey") if type(token) is dict else None
            if type(api_key) is not str or not api_key.startswith("ptr_"):
                _deny()
            multipart,boundary=_multipart("v10-ci-local-docker",1)
            endpoint=_request(port=port,ca=ca,method="POST",
                         path="/api/endpoints",bearer=jwt,
                         multipart=multipart,boundary=boundary,
                         allowed=(200,201))
            eid=endpoint.get("Id") if type(endpoint) is dict else None
            if type(eid) is not int or eid<1:_deny()
            original_compose=_compose("old-v9")
            original=_request(
                port=port,ca=ca,method="POST",
                path=f"/api/stacks/create/standalone/string?endpointId={eid}",
                bearer=jwt,
                payload={
                    "Name":old_name,"StackFileContent":original_compose,
                    "Env":[{"name":"SYNTHETIC_V9_SECRET",
                            "value":v9_fake_password}],
                },allowed=(200,201),
            )
            old_id=original.get("Id") if type(original) is dict else None
            if type(old_id) is not int or old_id<1:_deny()
            _container_health(old_name,must_exist=True)
            # The exact real ptr_ token is constrained by the SAME
            # audited restricted X-API-Key client; no token bytes logged.
            from v10_portainer_isolated_stack_rehearsal import _SECRET
            if _SECRET.fullmatch(api_key) is None:
                _deny()
            client=_LocalPortainer(
                port=port,ca_file=ca,api_key=api_key.encode("ascii"),
                endpoint=eid,protected_original_v9_stack_id=old_id,
            )
            old_before=client.original(old_id,old_name)
            _,old_row=client.request("GET",f"/api/stacks/{old_id}")
            env=old_row.get("Env") if type(old_row) is dict else None
            if (
                type(env) is not list
                or not any(
                    type(item) is dict
                    and item.get("name")=="SYNTHETIC_V9_SECRET"
                    and item.get("value")==v9_fake_password
                    for item in env
                )
            ):
                _deny()
            _,listed=client.request("GET","/api/stacks")
            if not isinstance(listed,list) or not any(
                type(x) is dict and x.get("Id")==old_id
                for x in listed
            ):
                _deny()
            candidate_compose=(
                _original_image_compose(scenario=candidate_scenario)
                if expected_source_image_id is not None
                else _compose("new-v10")
            )
            # Genuine Portainer+Docker crash-journal observation fixture.
            # A *synthetic* operator approval digest is NOT a signer and
            # never grants deployment. Real HMAC intent is durable/fsynced
            # BEFORE the one-use POST. All observer requests are GET only.
            review_args=None
            journal=None
            hmac_key=None
            previous=None
            if include_live_crash_review:
                from v10_portainer_isolated_stack_rehearsal import _write_once
                from v10_portainer_original_live_get_only_review import (
                    review_original_v10_portainer_live_crash_status_get_only,
                )
                journal_temp=tempfile.TemporaryDirectory(
                    prefix="postmaster-v10-portainer-ci-live-review-",dir="/tmp",
                )
                private_root=Path(journal_temp.name)
                private_root.chmod(0o700)
                journal=private_root/"one-use-portainer"
                journal.mkdir(mode=0o700)
                hmac_key=secrets.token_bytes(32)
                approval_sha=hashlib.sha256(
                    b"synthetic CI-only opaque external approval digest"
                ).hexdigest()
                private_key_file=root/"readonly-review-api.key"
                private_key_file.write_bytes(api_key.encode("ascii"))
                private_key_file.chmod(0o600)
                review_args=dict(
                    exclusive_journal_root=private_root,
                    journal_hmac_key=hmac_key,
                    expected_original_v9_stack_id=old_id,
                    expected_original_v9_stack_name=old_name,
                    expected_endpoint_id=eid,
                    independently_pinned_v9_metadata_sha256=old_before[0],
                    independently_pinned_v9_compose_sha256=old_before[1],
                    independently_pinned_signed_candidate_yaml_sha256=
                        hashlib.sha256(candidate_compose.encode("ascii")).hexdigest(),
                    independently_pinned_operator_approval_sha256=approval_sha,
                    independently_pinned_new_candidate_name=name,
                    independently_pinned_private_tls_CA_sha256=
                        hashlib.sha256(ca.read_bytes()).hexdigest(),
                    independently_pinned_candidate_docker_image_id=(
                        expected_source_image_id or _docker(
                            "image","inspect","--format","{{.Id}}",
                            _SYNTHETIC_IMAGE,limit=4096,
                        ).decode("ascii")
                    ),
                    independently_pinned_candidate_terminal_exit_code=(
                        (0 if candidate_scenario=="smoke" else 71)
                        if expected_source_image_id is not None else None
                    ),
                    owner_private_tls_CA=ca,
                    owner_private_api_key_file=private_key_file,
                    localhost_portainer_port=port,
                    explicit_offline_preproduction_only=True,
                )
                previous=_write_once(
                    journal,"intent.v1.json",
                    {
                        "v9_metadata_sha256":old_before[0],
                        "v9_compose_sha256":old_before[1],
                        "candidate_sha256":hashlib.sha256(
                            candidate_compose.encode("ascii")
                        ).hexdigest(),
                        "operator_approval_sha256":approval_sha,
                        "v9_stack_id":old_id,
                        "endpoint_id":eid,
                        "candidate_stack_name":name,
                    },
                    hmac_key,"0"*64,
                )
            _,created=client.request(
                "POST",f"/api/stacks/create/standalone/string?endpointId={eid}",
                {"Name":name,
                 "StackFileContent":candidate_compose,
                 "Env":[]},
                statuses=(200,201),
            )
            new_id=created["Id"]
            if new_id==old_id:_deny()
            if expected_source_image_id is not None and include_live_crash_review:
                # The ORIGINAL source-compiled Core/Rust must reach its exact
                # terminal CI exit before comparing two immutable physical
                # Engine snapshots. The HMAC journal still contains INTENT
                # only: remote POST outcome remains ambiguous after a crash.
                # This is not permission to re-run Core or Portainer POST.
                _original_actual_docker_smoke(
                    name,expected_source_image_id,expected_source_built_commit,
                    expected_exit_code=(
                        0 if candidate_scenario=="smoke" else 71
                    ),
                )
                if candidate_scenario=="smoke":
                    _original_core_production_entrypoint_still_denied()
            if include_live_crash_review:
                # The actual POST *did* create the candidate, but only
                # INTENT was durable: if the previous process crashed
                # here, CREATE outcome was logically ambiguous.
                observed=review_original_v10_portainer_live_crash_status_get_only(
                    **review_args,
                )
                if (
                    observed["previous_process_journal_stage"]!=
                        "create_outcome_unknown_manual_only"
                    or observed["durably_journaled_candidate_id_known"] is not False
                    or observed["current_candidate_stack_visible_by_exact_name_and_id"]
                        is not True
                    or observed["operator_manual_review_required"] is not True
                    or observed["current_docker_engine_proxy_GET_only_two_snapshots_verified"] is not True
                    or observed["current_original_v9_docker_container_running_verified"] is not True
                    or observed["current_candidate_docker_image_SHA_verified_if_visible"] is not True
                    or observed["original_candidate_terminal_exit_0_or_71_verified_if_visible"]
                        is not (expected_source_image_id is not None)
                    or observed["resume_create_or_delete_automatically_authorized"]
                        is not False
                    or observed["new_portainer_mutating_request_executed_by_this_observer"]
                        is not False
                ):
                    _deny()
                previous=_write_once(
                    journal,"created.v1.json",{"stack_id":new_id},
                    hmac_key,previous,
                )
                seen=review_original_v10_portainer_live_crash_status_get_only(
                    **review_args,
                )
                if (
                    seen["previous_process_journal_stage"]!=
                        "created_candidate_known_manual_only"
                    or seen["durably_journaled_candidate_id_known"] is not True
                    or seen["current_candidate_signed_compose_verified_if_visible"]
                        is not True
                    or seen["original_candidate_terminal_exit_0_or_71_verified_if_visible"]
                        is not (expected_source_image_id is not None)
                    or seen["operator_manual_review_required"] is not True
                ):
                    _deny()
            _,new_row=client.request("GET",f"/api/stacks/{new_id}")
            _,new_file=client.request("GET",f"/api/stacks/{new_id}/file")
            if (
                type(new_row) is not dict or new_row.get("Name")!=name
                or type(new_file) is not dict
                or new_file.get("StackFileContent")!=candidate_compose
                or client.original(old_id,old_name)!=old_before
            ):
                _deny()
            if expected_source_image_id is None:
                # The disposable BusyBox candidate is a persistent service:
                # it MUST still be running at the rollback boundary.
                _container_health(name,must_exist=True)
            elif not include_live_crash_review:
                # Original Core/Rust is a deliberately terminal CI probe,
                # NOT a long-running service. Exact exit 0/71, source image,
                # no auto-restart and Docker confinement are asserted here.
                _original_actual_docker_smoke(
                    name,expected_source_image_id,expected_source_built_commit,
                    expected_exit_code=(
                        0 if candidate_scenario=="smoke" else 71
                    ),
                )
                if candidate_scenario=="smoke":
                    _original_core_production_entrypoint_still_denied()
            else:
                # The signed original image's terminal exit was already
                # checked by _original_actual_docker_smoke BEFORE two actual
                # Portainer/Docker GET-only HMAC observations at INTENT and
                # CREATED. Requiring Running=True would wrongly reject the
                # expected exited Core while weakening no-restart semantics.
                if (
                    seen["original_candidate_terminal_exit_0_or_71_verified_if_visible"]
                        is not True
                    or seen["current_candidate_docker_state_not_a_Core_health_certificate"]
                        is not True
                ):
                    _deny()
            # The protected synthetic old-v9 fixture, unlike the candidate,
            # must remain running with unchanged stack metadata and Compose.
            _container_health(old_name,must_exist=True)
            if include_live_crash_review:
                previous=_write_once(
                    journal,"rollback-intent.v1.json",
                    {"stack_id":new_id},hmac_key,previous,
                )
                held=review_original_v10_portainer_live_crash_status_get_only(
                    **review_args,
                )
                if (
                    held["previous_process_journal_stage"]!=
                        "candidate_delete_outcome_unknown_manual_only"
                    or held["current_candidate_stack_visible_by_exact_name_and_id"]
                        is not True
                    or held["previous_process_delete_may_have_happened"] is not True
                    or held["original_candidate_terminal_exit_0_or_71_verified_if_visible"]
                        is not (expected_source_image_id is not None)
                ):
                    _deny()
            client.request(
                "DELETE",
                f"/api/stacks/{new_id}?endpointId={eid}&removeVolumes=false",
                statuses=(200,204),
            )
            _,after=client.request("GET","/api/stacks")
            if (
                type(after) is not list
                or any(type(x) is dict and x.get("Id")==new_id for x in after)
                or client.original(old_id,old_name)!=old_before
            ):
                _deny()
            _container_health(name,must_exist=False)
            _container_health(old_name,must_exist=True)
            if include_live_crash_review:
                # Actual DELETE happened, but the prior journal still
                # records an unknown outcome until completed is fsynced.
                unknown=review_original_v10_portainer_live_crash_status_get_only(
                    **review_args,
                )
                if (
                    unknown["previous_process_journal_stage"]!=
                        "candidate_delete_outcome_unknown_manual_only"
                    or unknown["current_candidate_stack_visible_by_exact_name_and_id"]
                        is not False
                    or unknown["current_candidate_docker_container_absence_verified"]
                        is not False
                    or unknown["current_candidate_container_not_listed_in_two_engine_snapshots"]
                        is not True
                    or unknown["operator_manual_review_required"] is not True
                ):
                    _deny()
                previous=_write_once(
                    journal,"completed.v1.json",
                    {
                        "stack_id":new_id,
                        "v9_metadata_sha256":old_before[0],
                        "v9_compose_sha256":old_before[1],
                    },hmac_key,previous,
                )
                complete=review_original_v10_portainer_live_crash_status_get_only(
                    **review_args,
                )
                if (
                    complete["previous_process_journal_stage"]!=
                        "disposable_cleanup_complete_in_previous_process_not_reverified_now"
                    or complete["current_candidate_stack_visible_by_exact_name_and_id"]
                        is not False
                    or complete["current_candidate_docker_container_absence_verified"]
                        is not False
                    or complete["operator_manual_review_required"] is not True
                    or complete["resume_create_or_delete_automatically_authorized"]
                        is not False
                ):
                    _deny()
            # NEVER send a Portainer DELETE for the protected "old v9",
            # even though this is a synthetic CI-only fixture. Dispose
            # the fixture strictly through GitHub runner's local Docker
            # test teardown after proving it stayed original and running.
            # The disposable Portainer CE instance is itself discarded.
            original_ids=_docker(
                "ps","--all","--quiet",
                "--filter","label=com.docker.compose.project="+old_name,
            ).decode("ascii").splitlines()
            if len(original_ids)!=1:
                _deny()
            _docker("rm","--force",original_ids[0],limit=4096)
            _container_health(old_name,must_exist=False)
            return {
                "kind":_S,
                "actual_portainer_ce_docker_engine_executed":True,
                "original_restricted_tls_api_client_executed":True,
                "actual_two_disposable_stacks_started_and_removed":True,
                "synthetic_old_v9_full_portainer_metadata_and_compose_preserved":True,
                "synthetic_old_v9_secret_env_preserved_until_explicit_cleanup":True,
                "candidate_created_only_once_deleted_only_own_id":True,
                "no_original_v9_stack_delete_request_ever_sent_to_portainer":True,
                "actual_docker_candidate_no_network_no_volumes_no_privilege":True,
                "operator_real_portainer_instance_or_user_v9_contacted":False,
                "real_original_v9_DATA_CODE_or_signed_v10_OCI_image_used":False,
                "original_source_built_same_image_id_verified_in_real_Portainer_CE":
                    expected_source_image_id is not None,
                "source_built_original_Core_Rust_CI_smoke_exited_zero":
                    expected_source_image_id is not None
                    and candidate_scenario=="smoke",
                "original_v10_production_core_unapproved_entrypoint_denied":
                    expected_source_image_id is not None,
                "real_original_core_refused_by_Portainer_CE_Docker_exit_71":
                    expected_source_image_id is not None
                    and candidate_scenario=="refused_core",
                "real_failed_original_candidate_never_auto_restarted":
                    expected_source_image_id is not None
                    and candidate_scenario=="refused_core",
                "real_failed_candidate_removed_only_its_own_stack_id":
                    expected_source_image_id is not None
                    and candidate_scenario=="refused_core",
                "real_original_v9_upgrade_tested_in_Portainer_CE":False,
                "original_source_built_Core_Rust_image_and_exit_bound_to_real_CE_Docker_GET_only":
                    include_live_crash_review and expected_source_image_id is not None,
                "original_source_built_failed_Core_exit_71_CE_Docker_GET_only_manual":
                    include_live_crash_review and expected_source_image_id is not None
                    and candidate_scenario=="refused_core",
                "real_disposable_Portainer_live_five_HMAC_crash_observations_GET_only":
                    include_live_crash_review,
                "real_disposable_Portainer_INTENT_unknown_POST_observed_candidate":
                    include_live_crash_review,
                "real_disposable_Portainer_rollback_unknown_DELETE_is_manual_only":
                    include_live_crash_review,
                "real_disposable_Portainer_completed_journal_no_health_or_absence_claim":
                    include_live_crash_review,
                "operator_production_deployment_approved":False,
                "live_cutover_authorized":False,
                "production_ready":False,
            }
    except BaseException:
        _deny()
    finally:
        # The HMAC crash records are synthetic CI-only, owner-private,
        # fsynced then destroyed on the disposable runner. Never reuse
        # them to authorize another network mutation.
        if journal_temp is not None:
            try:journal_temp.cleanup()
            except BaseException:pass
        # Cleanup only names generated here, on THIS disposable runner.
        # This is CI fixture disposal, NOT the operator retry algorithm.
        for own_stack in (name,old_name):
            try:
                raw=_docker(
                    "ps","--all","--quiet",
                    "--filter","label=com.docker.compose.project="+own_stack,
                )
                for container_id in raw.decode("ascii").splitlines():
                    if len(container_id)>=12 and all(
                        c in "0123456789abcdef" for c in container_id
                    ):
                        _docker("rm","--force",container_id,limit=4096)
            except BaseException:
                pass
        if ce_id:
            try:_docker("rm","--force",ce_id,limit=4096)
            except BaseException:pass


if __name__=="__main__":
    result=run_disposable_real_portainer_ce_compatibility()
    expected=(
        "actual_portainer_ce_docker_engine_executed",
        "original_restricted_tls_api_client_executed",
        "actual_two_disposable_stacks_started_and_removed",
        "synthetic_old_v9_full_portainer_metadata_and_compose_preserved",
        "synthetic_old_v9_secret_env_preserved_until_explicit_cleanup",
        "candidate_created_only_once_deleted_only_own_id",
        "no_original_v9_stack_delete_request_ever_sent_to_portainer",
        "actual_docker_candidate_no_network_no_volumes_no_privilege",
    )
    if any(result.get(x) is not True for x in expected):
        _deny()
    if result["production_ready"] or result["live_cutover_authorized"]:
        _deny()
    print("Actual ephemeral Portainer CE+Docker two-stack lifecycle: PASS; "
          "original restricted HTTPS Portainer client, candidate single create/"
          "read/health/delete, synthetic v9 unchanged and then cleaned. "
          "NOT original v9, signed v10 image, or production.")
