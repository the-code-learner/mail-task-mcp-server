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
        or args[0] not in ("info","image","pull","run","ps","inspect","rm")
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


def _compose(service:str)->str:
    if service not in ("old-v9","new-v10"):_deny()
    return (
        "services:\n"
        "  "+service+":\n"
        "    image: "+_SYNTHETIC_IMAGE+"\n"
        "    command: ['sh', '-c', 'sleep 3600']\n"
        "    network_mode: none\n"
        "    read_only: true\n"
        "    restart: 'no'\n"
        "    cap_drop: ['ALL']\n"
        "    security_opt: ['no-new-privileges:true']\n"
    )


def run_disposable_real_portainer_ce_compatibility()->dict[str,object]:
    _environment()
    name="postmaster-v10-ci-"+secrets.token_hex(10)
    old_name="postmaster-v9-ci-"+secrets.token_hex(8)
    ce_name="postmaster-v10-ci-real-ce-"+secrets.token_hex(8)
    v9_fake_password=secrets.token_urlsafe(32)
    admin_password=secrets.token_urlsafe(36)
    ce_id=None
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
            # If a new real Portainer API key has a different wire syntax
            # from our *synthetic* token policy, report ONLY public format
            # characteristics and no secret bytes or token fragments.
            from v10_portainer_isolated_stack_rehearsal import _SECRET
            accepted_syntax=_SECRET.fullmatch(api_key) is not None
            if not accepted_syntax:
                print(
                    "Real Portainer API-token wire compatibility discrepancy: "
                    "length_bucket="+(
                        "under32" if len(api_key)<32 else
                        "32to160" if len(api_key)<=160 else "over160"
                    )+
                    " ascii="+str(api_key.isascii())+
                    " contains_dot="+str("." in api_key)+
                    " contains_slash="+str("/" in api_key)+
                    " contains_plus="+str("+" in api_key)+
                    " contains_padding="+str("=" in api_key),
                )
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
            candidate_compose=_compose("new-v10")
            _,created=client.request(
                "POST",f"/api/stacks/create/standalone/string?endpointId={eid}",
                {"Name":name,
                 "StackFileContent":candidate_compose,
                 "Env":[]},
                statuses=(200,201),
            )
            new_id=created["Id"]
            if new_id==old_id:_deny()
            _,new_row=client.request("GET",f"/api/stacks/{new_id}")
            _,new_file=client.request("GET",f"/api/stacks/{new_id}/file")
            if (
                type(new_row) is not dict or new_row.get("Name")!=name
                or type(new_file) is not dict
                or new_file.get("StackFileContent")!=candidate_compose
                or client.original(old_id,old_name)!=old_before
            ):
                _deny()
            _container_health(name,must_exist=True)
            _container_health(old_name,must_exist=True)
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
            # Only synthetic old v9 from THIS disposable GitHub runner
            # may now be cleaned up, never any user or shared stack.
            _request(
                port=port,ca=ca,method="DELETE",
                path=f"/api/stacks/{old_id}?endpointId={eid}&removeVolumes=false",
                bearer=jwt,allowed=(200,204),
            )
            _container_health(old_name,must_exist=False)
            return {
                "kind":_S,
                "actual_portainer_ce_docker_engine_executed":True,
                "original_restricted_tls_api_client_executed":True,
                "actual_two_disposable_stacks_started_and_removed":True,
                "synthetic_old_v9_full_portainer_metadata_and_compose_preserved":True,
                "synthetic_old_v9_secret_env_preserved_until_explicit_cleanup":True,
                "candidate_created_only_once_deleted_only_own_id":True,
                "actual_docker_candidate_no_network_no_volumes_no_privilege":True,
                "operator_real_portainer_instance_or_user_v9_contacted":False,
                "real_original_v9_DATA_CODE_or_signed_v10_OCI_image_used":False,
                "operator_production_deployment_approved":False,
                "live_cutover_authorized":False,
                "production_ready":False,
            }
    except BaseException:
        _deny()
    finally:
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
