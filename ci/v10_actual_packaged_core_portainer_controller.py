"""Actual isolated Portainer transport for the signed packaged service plan.

The existing restricted one-create/one-exact-delete X509 API transport
remains the only Portainer mutation path. Separate ephemeral CI owner key
signs the reviewed active Compose. Never reach the user's Portainer.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from v10_actual_portainer_ce_docker_engine_compatibility import (
    _server_certificate,_request,_multipart,_compose,_container_health,
)
from v10_portainer_isolated_stack_rehearsal import _LocalPortainer,_write_once
from v10_portainer_active_custody_readback import _SCHEMA as _CUSTODY_SCHEMA
from v10_active_portainer_custody_keeper import (
    new_pin_root,retain_checkpoint_via_exec,verify_checkpoint_via_exec,finish_successful_custody,
)
from v10_portainer_packaged_service_plan import (
    _DOMAIN,canonical,review_isolated_packaged_service_stack,ActivePackagedPlanDenied,
    verify_isolated_packaged_service_stack_approval,readback_isolated_packaged_service_journal,
)

_DENY="v10 disposable signed active Portainer service denied"


def _deny():
    raise PermissionError(_DENY)


class IsolatedPortainerServiceController:
    def __init__(self,*,root,run_command,inspect,run,source,archive_sha,leaf,image_id,archive):
        if (os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true"
            or os.getenv("GITHUB_RUN_ID")!=run
            or not root.parent.name.startswith("v10-ci-actual-core-container-"+run+"-")
            or root.name!="external-controller" or root.exists()):
            _deny()
        root.mkdir(mode=0o700)
        self.root=root
        self.run_command=run_command
        self.inspect=inspect
        self.run=run
        self.source=source
        self.archive_sha=archive_sha
        self.leaf=leaf
        self.image_id=image_id
        self.archive=archive
        self.ce_id=None
        self.old_container=None
        self.active={}
        self.attempted=set()
        self.diagnostic_stage="open"
        self.diagnostic_client=None
        self.owner=Ed25519PrivateKey.generate()
        self.pub=self.owner.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        self.pub_pin=hashlib.sha256(self.pub).hexdigest()
        self.journal_key=secrets.token_bytes(32)
        self.custody_pin_root=new_pin_root()
        self.custody_receipts={}
        try:
            self._open()
        except BaseException:
            self.close()
            raise

    def _open(self):
        ca,key=_server_certificate(self.root)
        self.ca=ca
        self.ca_sha=hashlib.sha256(ca.read_bytes()).hexdigest()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            self.port=sock.getsockname()[1]
        self.old_name="postmaster-v9-ci-"+secrets.token_hex(8)
        password=secrets.token_urlsafe(36)
        name="postmaster-v10-ci-real-ce-"+secrets.token_hex(8)
        self.ce_id=self.run_command(
            "docker","run","--detach","--name",name,"--pull=never",
            "--publish",f"127.0.0.1:{self.port}:9443",
            "--mount","type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock",
            "--mount",f"type=bind,src={ca},dst=/certs/server.crt,readonly",
            "--mount",f"type=bind,src={key},dst=/certs/server.key,readonly",
            "--tmpfs","/tmp:rw,noexec,nosuid,size=32m",
            "portainer/portainer-ce:2.39.0","--sslcert","/certs/server.crt",
            "--sslkey","/certs/server.key").stdout.strip()
        if re.fullmatch(r"[0-9a-f]{64}",self.ce_id) is None:
            _deny()
        def request(method,path,**kwargs):
            return _request(port=self.port,ca=ca,method=method,path=path,**kwargs)
        for _ in range(40):
            try:
                if type(request("GET","/api/status")) is dict:
                    break
            except Exception:
                time.sleep(1)
        else:
            _deny()
        request("POST","/api/users/admin/init",payload={"Username":"admin","Password":password},allowed=(200,201,204))
        jwt=request("POST","/api/auth",payload={"username":"admin","password":password})["jwt"]
        user=request("GET","/api/users/me",bearer=jwt)["Id"]
        self.token=request("POST",f"/api/users/{user}/tokens",bearer=jwt,
            payload={"description":"v10-isolated-active-stack","password":password},allowed=(200,201))["rawAPIKey"]
        payload,boundary=_multipart("v10-ci-local-docker",1)
        self.endpoint=request("POST","/api/endpoints",bearer=jwt,multipart=payload,boundary=boundary,allowed=(200,201))["Id"]
        old=request("POST",f"/api/stacks/create/standalone/string?endpointId={self.endpoint}",
            bearer=jwt,payload={"Name":self.old_name,"StackFileContent":_compose("old-v9"),
            "Env":[{"name":"SYNTHETIC_V9_SECRET","value":secrets.token_urlsafe(32)}]},allowed=(200,201))
        self.old_id=old["Id"]
        self.old_container=self._container(self.old_name)
        _container_health(self.old_name,must_exist=True)
        self.old_hashes=self.client().original(self.old_id,self.old_name)

    def client(self):
        return _LocalPortainer(port=self.port,ca_file=self.ca,api_key=self.token.encode("ascii"),
            endpoint=self.endpoint,protected_original_v9_stack_id=self.old_id)

    def _container(self,name):
        rows=self.run_command("docker","ps","--all","--quiet","--no-trunc",
            "--filter","label=com.docker.compose.project="+name).stdout.splitlines()
        if len(rows)!=1 or re.fullmatch(r"[0-9a-f]{64}",rows[0]) is None:
            _deny()
        return rows[0]

    def _old_unchanged(self,client):
        if (client.original(self.old_id,self.old_name)!=self.old_hashes
            or self._container(self.old_name)!=self.old_container
            or not self.inspect(self.old_container)["State"]["Running"]):
            _deny()

    def create(self,*,mode,action,args,state):
        self.diagnostic_stage="one-use-identity"
        identity=(mode,action)
        if identity in self.attempted:
            _deny()
        self.attempted.add(identity)
        client=self.client()
        self.diagnostic_client=client
        self.diagnostic_stage="protected-old-stack"
        self._old_unchanged(client)
        name="postmaster-v10-ci-"+secrets.token_hex(10)
        job="v10-stack-"+mode+"-"+action+"-"+secrets.token_hex(6)
        _,listed=client.request("GET","/api/stacks")
        if type(listed) is not list or any(x.get("Name")==name for x in listed if type(x) is dict):
            _deny()
        def image_inspect():
            images=json.loads(self.run_command("docker","image","inspect",self.image_id).stdout)
            if type(images) is not list or len(images)!=1 or images[0].get("Id")!=self.image_id:
                _deny()
            return images[0]
        parameters=dict(name=name,mode=mode,action=action,args=args,state=state,archive=self.archive,
            run=self.run,source=self.source,archive_sha=self.archive_sha,leaf=self.leaf,
            image_id=self.image_id,image_inspect=image_inspect(),old_stack_id=self.old_id,old_hashes=self.old_hashes,
            endpoint=self.endpoint,port=self.port,ca_sha=self.ca_sha,job=job)
        self.diagnostic_stage="review-exact-owner-grant"
        compose,claim,core_pub,publisher=review_isolated_packaged_service_stack(**parameters)
        sig=self.owner.sign(_DOMAIN+canonical(claim))
        approval=canonical({"claim":claim,"signature_ed25519_base64":base64.b64encode(sig).decode("ascii")})
        # External controller re-reviews the exact immutable input and
        # verifies signature before touching the one-use TLS transport.
        self.diagnostic_stage="re-review-exact-owner-grant"
        current,expected,current_core,current_publisher=review_isolated_packaged_service_stack(
            **{**parameters,"image_inspect":image_inspect()})
        if current!=compose or current_core!=core_pub or current_publisher!=publisher:
            _deny()
        self.diagnostic_stage="verify-controller-signature"
        pin=verify_isolated_packaged_service_stack_approval(expected_claim=expected,raw=approval,
            public=self.pub,public_sha=self.pub_pin,owner_public=core_pub,publisher_public=publisher)
        self.diagnostic_stage="durable-signed-intent"
        journal=self.root/job
        journal.mkdir(mode=0o700)
        for filename,raw in (("active-compose.yml",compose),("controller-approval.json",approval),("controller.pub",self.pub)):
            fd=os.open(journal/filename,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
            with os.fdopen(fd,"wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
        self._old_unchanged(client)
        # Persist all signed bytes and the job directory before the first POST.
        for folder in (journal,self.root):
            fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        prior=_write_once(journal,"intent.v1.json",{
            "v9_metadata_sha256":self.old_hashes[0],"v9_compose_sha256":self.old_hashes[1],
            "candidate_sha256":hashlib.sha256(compose).hexdigest(),"v9_stack_id":self.old_id,
            "endpoint_id":self.endpoint,"candidate_stack_name":name,"operator_approval_sha256":pin,
        },self.journal_key,"0"*64)
        review=dict(journal=journal,run=self.run,expected_claim=expected,
            controller_public_sha=self.pub_pin,owner_public=core_pub,publisher_public=publisher,
            journal_key=self.journal_key,explicit_offline_preproduction_only=True)
        def verify_journal(count,mac,stack=None):
            result=readback_isolated_packaged_service_journal(
                **review,retained_count=count,retained_mac=mac)
            if (result["record_count"]!=count or result["last_mac"]!=mac
                or result["candidate_stack_id"]!=stack
                or result["automatic_create_or_delete_authorized"] is not False):
                _deny()
            identity=(job,count)
            if identity in self.custody_receipts:
                if verify_checkpoint_via_exec(self.custody_receipts[identity])["record_count"]!=count:
                    _deny()
                return
            checkpoint={"schema":_CUSTODY_SCHEMA,"run":self.run,"journal":str(journal),
                "expected_claim":expected,"controller_public_sha":self.pub_pin,
                "owner_public_hex":core_pub.hex(),"publisher_public_hex":publisher.hex(),
                "journal_key_hex":self.journal_key.hex(),"retained_count":count,"retained_mac":mac}
            self.custody_receipts[identity]=retain_checkpoint_via_exec(
                checkpoint=checkpoint,pin_root=self.custody_pin_root)
        verify_journal(1,prior)
        self.diagnostic_stage="portainer-create"
        _,created=client.request("POST",f"/api/stacks/create/standalone/string?endpointId={self.endpoint}",
            {"Name":name,"StackFileContent":compose.decode("ascii"),"Env":[]},statuses=(200,201))
        self.diagnostic_stage="durable-created-id"
        stack_id=created["Id"]
        prior=_write_once(journal,"created.v1.json",{"stack_id":stack_id},self.journal_key,prior)
        verify_journal(2,prior,stack_id)
        self.diagnostic_stage="portainer-readback"
        _,row=client.request("GET",f"/api/stacks/{stack_id}")
        _,file=client.request("GET",f"/api/stacks/{stack_id}/file")
        if row.get("Name")!=name or row.get("EndpointId")!=self.endpoint or file.get("StackFileContent")!=compose.decode("ascii"):
            _deny()
        self._old_unchanged(client)
        self.diagnostic_stage="exact-engine-container"
        cid=self._container(name)
        # Exact candidate identity before handing control to the actual
        # Docker lifecycle verifier. No Portainer token enters the Core.
        self.diagnostic_stage="portainer-engine-readback"
        _,engine=client.request("GET",f"/api/endpoints/{self.endpoint}/docker/containers/{cid}/json")
        if engine.get("Id")!=cid or engine.get("Image")!=self.image_id:
            _deny()
        self.active[cid]=(client,stack_id,name,journal,prior,verify_journal)
        self.diagnostic_stage="created-and-verified"
        return cid

    def delete_stopped(self,cid):
        self.diagnostic_stage="delete-stopped-check"
        if cid not in self.active:
            _deny()
        client,stack_id,name,journal,prior,verify_journal=self.active[cid]
        verify_journal(2,prior,stack_id)
        self.diagnostic_client=client
        if self._container(name)!=cid:
            _deny()
        row=self.inspect(cid)
        if (row["Image"]!=self.image_id or row["State"]["Running"] or row["State"]["ExitCode"]!=0
            or row["RestartCount"]!=0):
            _deny()
        self._old_unchanged(client)
        _,file=client.request("GET",f"/api/stacks/{stack_id}/file")
        if file.get("StackFileContent")!=(journal/"active-compose.yml").read_text(encoding="ascii"):
            _deny()
        prior=_write_once(journal,"rollback-intent.v1.json",{"stack_id":stack_id},self.journal_key,prior)
        verify_journal(3,prior,stack_id)
        self.diagnostic_stage="portainer-delete"
        client.request("DELETE",f"/api/stacks/{stack_id}?endpointId={self.endpoint}&removeVolumes=false",statuses=(200,204))
        _,after=client.request("GET","/api/stacks")
        if type(after) is not list or any(x.get("Id")==stack_id for x in after if type(x) is dict):
            _deny()
        _container_health(name,must_exist=False)
        self._old_unchanged(client)
        final_mac=_write_once(journal,"completed.v1.json",{"stack_id":stack_id,
            "v9_metadata_sha256":self.old_hashes[0],"v9_compose_sha256":self.old_hashes[1]},self.journal_key,prior)
        verify_journal(4,final_mac,stack_id)
        del self.active[cid]
        self.diagnostic_stage="deleted-and-verified"

    def finish_custody(self):
        if self.active or len(self.attempted)!=4 or len(self.custody_receipts)!=16:
            _deny()
        jobs={job for job,_ in self.custody_receipts}
        if len(jobs)!=4 or set(self.custody_receipts)!={(job,n) for job in jobs for n in range(1,5)}:
            _deny()
        finish_successful_custody(pin_root=self.custody_pin_root,
            receipts=tuple(self.custody_receipts.values()))
        print("Actual isolated Portainer 4 lifetimes: 16 separately retained custody prefixes reverified",flush=True)

    def report_refusal(self,exc):
        stages={"open","one-use-identity","protected-old-stack","review-exact-owner-grant",
                "re-review-exact-owner-grant","verify-controller-signature","durable-signed-intent",
                "portainer-create","durable-created-id","portainer-readback","exact-engine-container",
                "portainer-engine-readback","created-and-verified","delete-stopped-check",
                "portainer-delete","deleted-and-verified"}
        plan_phases={"environment","fixture-roots","controller-parameters","archive-image-graph",
                     "exact-cli-flags","owner-public-pins","owner-grant-envelope","owner-grant-binding",
                     "recovery-grant-binding","active-compose","validation"}
        stage=self.diagnostic_stage if self.diagnostic_stage in stages else "unknown"
        phase=exc.phase if type(exc) is ActivePackagedPlanDenied and exc.phase in plan_phases else "none"
        status=getattr(self.diagnostic_client,"_last_http_status",None)
        status=status if type(status) is int and 100<=status<=599 else 0
        print("Synthetic-only Portainer refusal stage="+stage+" plan-phase="+phase+" HTTP-status="+str(status),flush=True)

    def close(self):
        # No ambiguous Portainer request may be replayed. CI teardown
        # only removes the known synthetic old fixture and CE itself;
        # unresolved candidate effects stay on the disposable runner.
        if self.old_container is not None:
            self.run_command("docker","rm","--force",self.old_container,timeout=30)
            self.old_container=None
        if self.ce_id is not None and re.fullmatch(r"[0-9a-f]{64}",self.ce_id):
            self.run_command("docker","rm","--force",self.ce_id,timeout=30)
            self.ce_id=None
