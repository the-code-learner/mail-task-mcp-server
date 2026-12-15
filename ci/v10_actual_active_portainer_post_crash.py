"""Actual CI active controller death after successful CE POST, before ID WAL.

Fork only the disposable signed activation controller, not the user's
Portainer. The parent retains its independent custody receipt, kills the
actual mutating process and observes exact remote state using GET only.
The observer cannot resume CREATE/DELETE. The caller owns separate CI
fixture teardown; no live deployment authority is produced.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import time

import v10_actual_packaged_core_portainer_controller as controller_module
from v10_active_portainer_custody_keeper import verify_checkpoint_via_exec
from v10_portainer_isolated_stack_rehearsal import _LocalPortainer
from v10_portainer_original_live_get_only_review import _filtered_ids
from v10_portainer_packaged_service_plan import canonical,_unique

_DENIAL="v10 disposable active Portainer post-crash observation denied"


def _deny():
    raise PermissionError(_DENIAL)


def _observe(*,controller,packet,state,args,wait_ready):
    receipt=packet["receipt"]
    claim=packet["claim"]
    if (type(receipt) is not dict or type(claim) is not dict
        or receipt.get("retained_count")!=1 or receipt.get("job")!=claim.get("job")
        or claim.get("mode")!="fresh" or claim.get("action")!="serve"
        or claim.get("old_stack_id")!=controller.old_id
        or claim.get("endpoint_id")!=controller.endpoint
        or claim.get("localhost_TLS_port")!=controller.port
        or claim.get("TLS_CA_sha256")!=controller.ca_sha
        or claim.get("old_stack_metadata_sha256")!=controller.old_hashes[0]
        or claim.get("old_stack_compose_sha256")!=controller.old_hashes[1]
        or claim.get("local_image_store_id")!=controller.image_id
        or claim.get("source_commit")!=controller.source
        or claim.get("archive_sha256")!=controller.archive_sha
        or claim.get("signed_OCI_leaf_sha256")!=controller.leaf
        or claim.get("production_ready") is not False or claim.get("live_cutover_authorized") is not False):
        _deny()
    prior=verify_checkpoint_via_exec(receipt)
    if (prior.get("record_count")!=1
        or prior.get("controller_claim_sha256")!=hashlib.sha256(canonical(claim)).hexdigest()
        or prior.get("previous_process_journal_stage")!="create_outcome_unknown_manual_only"
        or prior.get("automatic_create_or_delete_authorized") is not False):
        _deny()
    # No created ID exists in the durable journal. The identity of the
    # candidate must come from the live GET inventory, never a guessed ID.
    journal=controller.root/claim["job"]
    if (journal/"created.v1.json").exists() or (journal/"created.v1.json").is_symlink():
        _deny()
    if hashlib.sha256(controller.ca.read_bytes()).hexdigest()!=claim["TLS_CA_sha256"]:
        _deny()
    class GetOnly(_LocalPortainer):
        def request(self,method,path,body=None,statuses=(200,)):
            if method!="GET" or body is not None or statuses!=(200,):
                _deny()
            return super().request(method,path,body,statuses)
    client=GetOnly(port=controller.port,ca_file=controller.ca,
        api_key=controller.token.encode("ascii"),endpoint=controller.endpoint,
        protected_original_v9_stack_id=controller.old_id)
    name=claim["name"]
    base=f"/api/endpoints/{controller.endpoint}/docker/containers"
    def snapshot():
        if client.original(controller.old_id,controller.old_name)!=controller.old_hashes:
            _deny()
        _,rows=client.request("GET","/api/stacks")
        _,stack=_filtered_ids(rows,old_id=controller.old_id,old_name=controller.old_name,
            candidate_name=name,candidate_id=None,endpoint=controller.endpoint)
        if stack is None:
            _deny()
        _,record=client.request("GET",f"/api/stacks/{stack}")
        _,body=client.request("GET",f"/api/stacks/{stack}/file")
        if (record.get("Id")!=stack or record.get("Name")!=name
            or record.get("EndpointId")!=controller.endpoint or record.get("Type")!=2
            or type(body.get("StackFileContent")) is not str
            or hashlib.sha256(body["StackFileContent"].encode("ascii")).hexdigest()!=claim["active_compose_sha256"]):
            _deny()
        _,containers=client.request("GET",base+"/json?all=1")
        if type(containers) is not list or not 1<=len(containers)<=1000:
            _deny()
        candidates=[r for r in containers if type(r) is dict and type(r.get("Labels")) is dict
                    and r["Labels"].get("com.docker.compose.project")==name]
        if len(candidates)!=1:
            _deny()
        cid=candidates[0].get("Id")
        if type(cid) is not str or re.fullmatch(r"[a-f0-9]{64}",cid) is None or cid==controller.old_container:
            _deny()
        _,old=client.request("GET",base+"/"+controller.old_container+"/json")
        _,row=client.request("GET",base+"/"+cid+"/json")
        h=row["HostConfig"]
        c=row["Config"]
        if (old.get("Id")!=controller.old_container or old["State"]["Running"] is not True
            or row.get("Id")!=cid or row.get("Image")!=controller.image_id
            or candidates[0].get("ImageID")!=controller.image_id
            or c["Labels"].get("com.docker.compose.project")!=name
            or c.get("User")!="65532:65532"
            or c.get("Entrypoint")!=["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"]
            or c.get("Cmd")!=["--core","fresh","serve",*args]
            or h.get("NetworkMode")!="none" or h.get("ReadonlyRootfs") is not True
            or h.get("Init") is not True or h.get("Privileged") is not False
            or h.get("CapDrop")!=["ALL"] or h.get("CapAdd") not in (None,[])
            or "no-new-privileges:true" not in h.get("SecurityOpt",[])
            or h.get("PortBindings") or h["RestartPolicy"]["Name"] not in ("no","")
            or row.get("RestartCount")!=0 or row["State"]["Running"] is not True
            or {(m["Source"],m["Destination"],m["RW"]) for m in row["Mounts"]}!={
                (str(state),"/tmp",True),(str(controller.archive),"/mnt/v10-real-source-oci",False)}):
            _deny()
        return stack,cid
    before=snapshot()
    # The independent owner-signed Core is allowed to finish booting;
    # this test is not a new health/cutover grant or retry.
    port=wait_ready(before[1])
    if type(port) is not int or not 1<=port<=65535:
        _deny()
    if snapshot()!=before or client._create_attempted or client._delete_attempted:
        _deny()
    if verify_checkpoint_via_exec(receipt)!=prior:
        _deny()
    print("Actual isolated active controller SIGKILL after CE POST before ID WAL; exact signed candidate and old stack GET-only reverified; no replay",flush=True)
    return before[1]


def _crash_mutation(*,controller,method_to_interrupt,count,invoke):
    if (os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true"
        or os.getenv("GITHUB_RUN_ID")!=controller.run
        or (method_to_interrupt,count) not in (("POST",1),("DELETE",3))):
        _deny()
    reader,writer=os.pipe()
    pid=os.fork()
    if pid==0:
        try:
            os.close(reader)
            retained={}
            keep=controller_module.retain_checkpoint_via_exec
            request=_LocalPortainer.request
            def record(*,checkpoint,pin_root):
                receipt=keep(checkpoint=checkpoint,pin_root=pin_root)
                if checkpoint["retained_count"]==count:
                    retained.update(receipt=receipt,claim=checkpoint["expected_claim"])
                return receipt
            def intercept(self,method,path,body=None,statuses=(200,)):
                result=request(self,method,path,body,statuses)
                if method==method_to_interrupt:
                    # The real TLS CE call completed successfully, but
                    # the controller has not received its result or
                    # written the next durable journal record.
                    if set(retained)!={"receipt","claim"}:
                        _deny()
                    raw=canonical(retained)+b"\n"
                    if len(raw)>8192:
                        _deny()
                    with os.fdopen(writer,"wb",closefd=False) as stream:
                        stream.write(raw)
                        stream.flush()
                    while True:
                        signal.pause()
                return result
            controller_module.retain_checkpoint_via_exec=record
            _LocalPortainer.request=intercept
            invoke()
        except BaseException:
            os._exit(91)
        os._exit(92)
    os.close(writer)
    try:
        raw=bytearray()
        deadline=time.monotonic()+600
        while not raw.endswith(b"\n"):
            remaining=deadline-time.monotonic()
            if remaining<=0 or not select.select([reader],[],[],remaining)[0]:
                _deny()
            part=os.read(reader,8193-len(raw))
            if not part:
                _deny()
            raw.extend(part)
            if len(raw)>8192:
                _deny()
        packet=_unique(bytes(raw[:-1]))
        if set(packet)!={"receipt","claim"} or canonical(packet)+b"\n"!=bytes(raw):
            _deny()
    finally:
        os.close(reader)
        try:
            os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        _,status=os.waitpid(pid,0)
    if not os.WIFSIGNALED(status) or os.WTERMSIG(status)!=signal.SIGKILL:
        _deny()
    return packet


def crash_after_actual_create(*,controller,args,state,wait_ready):
    if controller.active or controller.attempted:
        _deny()
    packet=_crash_mutation(controller=controller,method_to_interrupt="POST",count=1,
        invoke=lambda:controller.create(mode="fresh",action="serve",args=args,state=state))
    # Parent must not reuse a fresh mutation session after child death.
    controller.attempted.add(("fresh","serve"))
    return _observe(controller=controller,packet=packet,state=state,args=args,wait_ready=wait_ready)


def crash_after_actual_delete(*,controller,cid,state):
    """Actual DELETE of clean stopped upgrade, lost before completion WAL.

    No absent candidate is a proof of no effects. Two consistent GET-only
    observations classify the prior outcome for manual review only.
    """
    if set(controller.active)!={cid} or controller.attempted!={("upgrade","serve")}:
        _deny()
    client,stack_id,name,journal,_,_=controller.active[cid]
    before_state=state.stat()
    before_archive=controller.archive.stat()
    before=controller.inspect(cid)
    if (before["State"]["Running"] is not False or before["State"]["ExitCode"]!=0
        or before["Image"]!=controller.image_id or before["RestartCount"]!=0
        or client._created_id!=stack_id or client._delete_attempted):
        _deny()
    known=controller.custody_receipts[(journal.name,2)]
    prior=verify_checkpoint_via_exec(known)
    if prior["record_count"]!=2 or prior["previous_process_journal_stage"]!="created_candidate_known_manual_only":
        _deny()
    packet=_crash_mutation(controller=controller,method_to_interrupt="DELETE",count=3,
        invoke=lambda:controller.delete_stopped(cid))
    # Retire the parent's inherited transport immediately: the child
    # spent its one DELETE, but copy-on-write memory does not reflect it.
    # This fixture has no path to resume a mutation after observation.
    client._delete_attempted=True
    receipt,claim=packet["receipt"],packet["claim"]
    if (receipt.get("retained_count")!=3 or receipt.get("job")!=journal.name
        or claim.get("job")!=journal.name or claim.get("name")!=name
        or claim.get("mode")!="upgrade" or claim.get("action")!="serve"
        or claim.get("old_stack_id")!=controller.old_id
        or claim.get("endpoint_id")!=controller.endpoint
        or claim.get("TLS_CA_sha256")!=controller.ca_sha
        or claim.get("localhost_TLS_port")!=controller.port
        or claim.get("old_stack_metadata_sha256")!=controller.old_hashes[0]
        or claim.get("old_stack_compose_sha256")!=controller.old_hashes[1]
        or claim.get("local_image_store_id")!=controller.image_id
        or claim.get("source_commit")!=controller.source
        or claim.get("archive_sha256")!=controller.archive_sha
        or claim.get("signed_OCI_leaf_sha256")!=controller.leaf
        or claim.get("production_ready") is not False or claim.get("live_cutover_authorized") is not False):
        _deny()
    latest=verify_checkpoint_via_exec(receipt)
    earlier=verify_checkpoint_via_exec(known)
    if (latest["record_count"]!=3 or earlier!=latest
        or latest["previous_process_journal_stage"]!="candidate_delete_outcome_unknown_manual_only"
        or latest["controller_claim_sha256"]!=prior["controller_claim_sha256"]
        or latest["controller_claim_sha256"]!=hashlib.sha256(canonical(claim)).hexdigest()
        or latest["automatic_create_or_delete_authorized"] is not False
        or (journal/"completed.v1.json").exists() or (journal/"completed.v1.json").is_symlink()
        or hashlib.sha256(controller.ca.read_bytes()).hexdigest()!=claim["TLS_CA_sha256"]):
        _deny()
    class GetOnly(_LocalPortainer):
        def request(self,method,path,body=None,statuses=(200,)):
            if method!="GET" or body is not None or statuses!=(200,):
                _deny()
            return super().request(method,path,body,statuses)
    observer=GetOnly(port=controller.port,ca_file=controller.ca,
        api_key=controller.token.encode("ascii"),endpoint=controller.endpoint,
        protected_original_v9_stack_id=controller.old_id)
    base=f"/api/endpoints/{controller.endpoint}/docker/containers"
    def snapshot():
        if observer.original(controller.old_id,controller.old_name)!=controller.old_hashes:
            _deny()
        _,rows=observer.request("GET","/api/stacks")
        _,found=_filtered_ids(rows,old_id=controller.old_id,old_name=controller.old_name,
            candidate_name=name,candidate_id=stack_id,endpoint=controller.endpoint)
        if found is not None:
            _deny()
        _,containers=observer.request("GET",base+"/json?all=1")
        if type(containers) is not list or not 1<=len(containers)<=1000:
            _deny()
        old=[]
        for row in containers:
            if type(row) is not dict or type(row.get("Labels")) is not dict:
                _deny()
            if row.get("Id")==cid or row["Labels"].get("com.docker.compose.project")==name:
                _deny()
            if row["Labels"].get("com.docker.compose.project")==controller.old_name:
                old.append(row)
        if len(old)!=1 or old[0].get("Id")!=controller.old_container:
            _deny()
        _,original=observer.request("GET",base+"/"+controller.old_container+"/json")
        if (original.get("Id")!=controller.old_container
            or original["State"]["Running"] is not True or original["RestartCount"]!=0):
            _deny()
        return original["Id"],original["Image"],original["State"]["StartedAt"]
    a=snapshot()
    if snapshot()!=a or observer._create_attempted or observer._delete_attempted:
        _deny()
    if verify_checkpoint_via_exec(receipt)!=latest:
        _deny()
    after_state=state.stat()
    after_archive=controller.archive.stat()
    if ((before_state.st_dev,before_state.st_ino)!=(after_state.st_dev,after_state.st_ino)
        or (before_archive.st_dev,before_archive.st_ino)!=(after_archive.st_dev,after_archive.st_ino)):
        _deny()
    # Do NOT forge completion or remove retained evidence. Parent's CI
    # cleanup must not attempt a second DELETE or docker rm of absent ID.
    del controller.active[cid]
    print("Actual isolated upgrade controller SIGKILL after CE DELETE before completion WAL; two GET-only inventories, original stack running; no replay",flush=True)

