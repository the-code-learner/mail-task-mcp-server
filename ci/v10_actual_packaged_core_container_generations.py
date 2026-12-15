"""Actual Docker init-supervised owner-file Core and independent signed recovery.

Runs exclusively on disposable Actions source-built fixture, no Docker
socket inside guests, no real host source/Portainer/provider access.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

_IMAGE="postmaster-v10-local-ci-only:smoke"
_ARCHIVE_TARGET="/mnt/v10-real-source-oci"
_PYTHON="/opt/venv/bin/python"
_FIXTURE="/opt/postmaster/tests/v10_packaged_container_handoff_fixture.py"
_CID=re.compile(r"[0-9a-f]{64}")
_DENY="v10 synthetic actual Core container generation refused"
_PHASE="preflight"


def _deny():
    raise PermissionError(_DENY)


def _run(*args,timeout=300,check=True):
    p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,text=True,
                     timeout=timeout,close_fds=True)
    if (check and p.returncode!=0) or len(p.stdout)>1024*1024 or len(p.stderr)>1024*1024:
        _deny()
    return p


def _json(raw):
    obj=json.loads(raw)
    if type(obj) is not dict:
        _deny()
    return obj


def _inspect(cid):
    if not _CID.fullmatch(cid):
        _deny()
    rows=json.loads(_run("docker","inspect",cid).stdout)
    if type(rows) is not list or len(rows)!=1 or rows[0].get("Id")!=cid:
        _deny()
    return rows[0]


def _wait_file(control,name,owner,timeout=500):
    p=control/name
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if p.exists():
            s=p.lstat()
            if (not stat.S_ISREG(s.st_mode) or s.st_uid!=65532 or s.st_nlink!=1
                or stat.S_IMODE(s.st_mode)!=0o600 or not 1<=s.st_size<=65536):
                _deny()
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            with os.fdopen(fd,"rb") as f:
                raw=f.read(65537)
                if len(raw)!=s.st_size:
                    _deny()
            return _json(raw)
        if not _inspect(owner)["State"]["Running"]:
            _deny()
        time.sleep(.2)
    _deny()


def _publish(control,name,obj):
    # Atomic rename from a new owner-private file; guest cannot see a
    # partially written receipt. Only the exact CI-owned directory.
    s=control.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=65532 or stat.S_IMODE(s.st_mode)!=0o700:
        _deny()
    dest=control/name
    temp=control/(name+".host-new")
    if dest.exists() or dest.is_symlink():
        _deny()
    fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:
        os.fchown(f.fileno(),65532,65532)
        f.write(json.dumps(obj,sort_keys=True,separators=(",",":")).encode())
        f.flush()
        os.fsync(f.fileno())
    os.rename(temp,dest)
    d=os.open(control,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        os.fsync(d)
    finally:
        os.close(d)


def _logs(cid):
    r=_run("docker","logs",cid,timeout=15)
    if len(r.stdout)>65536:
        _deny()
    return r.stdout.splitlines()


def _wait_ready(cid,timeout=350):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        lines=_logs(cid)
        if lines:
            if len(lines)!=1:
                _deny()
            row=_json(lines[0])
            port=row.get("loopback_port")
            if (row.get("event")!="ready" or row.get("production_ready") is not False
                or row.get("live_cutover_authorized") is not False
                or type(port) is not int or not 1<=port<=65535):
                _deny()
            if not _inspect(cid)["State"]["Running"]:
                _deny()
            return port
        if not _inspect(cid)["State"]["Running"]:
            _deny()
        time.sleep(.25)
    _deny()


def _main(*,via_portainer=False,crash_after_create=False,crash_after_delete=False,operator_lab=False):
    global _PHASE
    if operator_lab and (via_portainer or crash_after_create or crash_after_delete):
        _deny()
    role="--operator-core-lab" if operator_lab else "--core"
    run=os.getenv("GITHUB_RUN_ID","")
    source=os.getenv("V10_CONTAINER_SOURCE","")
    sha=os.getenv("V10_CONTAINER_ARCHIVE_SHA","")
    leaf=os.getenv("V10_CONTAINER_LEAF","")
    if (os.geteuid()!=0 or os.getenv("GITHUB_ACTIONS")!="true"
        or not re.fullmatch(r"[0-9]{1,18}",run)
        or not re.fullmatch(r"[0-9a-f]{40}",source)
        or not re.fullmatch(r"[0-9a-f]{64}",sha)
        or not re.fullmatch(r"[0-9a-f]{64}",leaf)):
        _deny()
    archive=Path("/tmp/v10-real-original-oci-handoff-"+run)
    if (archive.is_symlink() or archive.lstat().st_uid!=65532
        or stat.S_IMODE(archive.lstat().st_mode)!=0o700
        or {p.name for p in archive.iterdir()}!={"image.oci.tar"}):
        _deny()
    original=archive/"image.oci.tar"
    st=original.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=65532 or st.st_nlink!=1 or stat.S_IMODE(st.st_mode)!=0o600:
        _deny()
    image=json.loads(_run("docker","image","inspect",_IMAGE).stdout)[0]
    image_id=image["Id"]
    if (image["Config"]["User"]!="65532:65532"
        or image["Config"]["Labels"]["org.opencontainers.image.revision"]!=source
        or image["Config"]["Labels"]["com.postmaster.runtime.cutover"]!="DENIED"
        or image["Config"]["Entrypoint"]!=[_PYTHON,"/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"]):
        _deny()
    # Only the disposable lab role uses the actual independently read-back
    # registry root. The CI registry has already been torn down; no pull,
    # tag fallback, network access or mutable alias is permitted here.
    registry_ref=None
    pulled_id=None
    if operator_lab:
        from v10_local_registry_pulled_identity import verify_original_v10_docker_pulled_registry_identity
        top=os.environ.get("V10_CONTAINER_REGISTRY_ROOT","")
        child=os.environ.get("V10_CONTAINER_REGISTRY_CHILD","")
        config=os.environ.get("V10_CONTAINER_REGISTRY_CONFIG","")
        if any(not re.fullmatch(r"sha256:[0-9a-f]{64}",v) for v in (top,child,config)):
            _deny()
        registry_ref="127.0.0.1:50417/postmaster-v10-local-ci-only@"+top
        pulled=json.loads(_run("docker","image","inspect",registry_ref).stdout)[0]
        pulled_id=pulled["Id"]
        proof=verify_original_v10_docker_pulled_registry_identity(
            pulled_id=pulled_id,pulled_repo_digests=pulled["RepoDigests"],
            pulled_rootfs_diff_ids=pulled["RootFS"]["Layers"],pulled_runtime=pulled["Config"],
            source_image_id=image_id,source_rootfs_diff_ids=image["RootFS"]["Layers"],
            source_runtime=image["Config"],verified_remote_top_digest=top,
            verified_remote_runnable_digest=child,verified_remote_config_digest=config,
            explicit_preproduction_only=True)
        if proof["actual_pulled_full_first_party_runtime_contract_match"] is not True:
            _deny()
    parent=Path(tempfile.mkdtemp(prefix="v10-ci-actual-core-container-"+run+"-",dir="/tmp"))
    owned=set()
    controller=None
    completed=False
    try:
        if via_portainer:
            from v10_actual_packaged_core_portainer_controller import IsolatedPortainerServiceController
            controller=IsolatedPortainerServiceController(root=parent/"external-controller",
                run_command=_run,inspect=_inspect,run=run,source=source,archive_sha=sha,
                leaf=leaf,image_id=image_id,archive=archive)
        for mode in (("fresh",) if crash_after_create else ("upgrade",) if crash_after_delete else ("fresh","upgrade")):
            _PHASE=mode+"-prepare"
            state=parent/mode
            state.mkdir(mode=0o700)
            os.chown(state,65532,65532)
            state.chmod(0o1777)
            control=state/"v10-container-owner-control"
            common=["--pull=never","--network=none","--read-only","--user","65532:65532",
                    "--cap-drop=ALL","--security-opt=no-new-privileges:true",
                    "--pids-limit=256","--memory=3g","--cpus=2","--restart=no",
                    "--mount",f"type=bind,source={state},target=/tmp",
                    "--mount",f"type=bind,source={archive},target={_ARCHIVE_TARGET},readonly",
                    "--env","POSTMASTER_V10_DEV_ONLY=1","--env","POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1",
                    "--env","POSTMASTER_V10_OPERATOR_CI_ONLY=1",
                    "--env",f"POSTMASTER_V10_REAL_IMAGE_ARCHIVE={_ARCHIVE_TARGET}/image.oci.tar",
                    "--env",f"POSTMASTER_V10_REAL_IMAGE_SOURCE={source}",
                    "--env",f"POSTMASTER_V10_REAL_IMAGE_SHA256={sha}",
                    "--env",f"POSTMASTER_V10_REAL_IMAGE_LEAF={leaf}"]
            def start(suffix,args,entry=None,*,init=True):
                name="v10-actual-owner-container-"+run+"-"+mode+"-"+suffix
                override=[] if entry is None else ["--entrypoint",entry]
                via_compose=operator_lab and suffix in ("first","second")
                if via_compose:
                    if not init or entry is not None or args[:2]!=[role,mode] or args[2] not in ("serve","recover"):
                        _deny()
                    from v10_owner_lab_compose_shape import owner_lab_service_shape
                    project="postmaster-v10-ci-"+run+"-"+mode+"-"+suffix
                    if _run("docker","ps","-aq","--filter","label=com.docker.compose.project="+project).stdout.strip():
                        _deny()
                    plan=parent/(mode+"-"+suffix+".yaml")
                    shape=owner_lab_service_shape(image_ref=registry_ref,command=args,state=state,
                        archive_dir=archive,source=source,archive_sha=sha,leaf=leaf)
                    raw=json.dumps({"services":{"core":shape}},sort_keys=True,separators=(",",":"))+"\n"
                    with plan.open("x",encoding="ascii") as stream:
                        os.fchmod(stream.fileno(),0o600)
                        stream.write(raw)
                        stream.flush()
                        os.fsync(stream.fileno())
                    command=["docker","compose","--project-directory",str(parent),"--env-file","/dev/null",
                        "--project-name",project,"--profile","operator-lab","-f",str(plan)]
                    normalized=_json(_run(*command,"config","--format","json").stdout)
                    service=normalized["services"]["core"]
                    if (set(normalized["services"])!={"core"} or service["image"]!=registry_ref
                        or service["command"]!=args or service["network_mode"]!="none"
                        or service["pull_policy"]!="never" or service.get("ports")):
                        _deny()
                    # Create, inspect, then start the exact container. No
                    # Compose down, implicit build, pull or arbitrary cleanup.
                    _run(*command,"create","--no-build","--pull","never","core")
                    cid=_run(*command,"ps","--all","--quiet","core").stdout.strip()
                    if not _CID.fullmatch(cid):
                        _deny()
                elif controller is not None and suffix in ("first","second"):
                    if not init or entry is not None or args[:2]!=["--core",mode]:
                        _deny()
                    cid=controller.create(mode=mode,action=args[2],args=args[3:],state=state)
                else:
                    options=common.copy()
                    if operator_lab and suffix!="owner":
                        i=options.index("POSTMASTER_V10_OPERATOR_CI_ONLY=1")
                        del options[i-1:i+1]
                    cid=_run("docker","run","--detach","--name",name,*options,"--init="+("true" if init else "false"),*override,_IMAGE,*args).stdout.strip()
                if not _CID.fullmatch(cid):
                    _deny()
                owned.add(cid)
                row=_inspect(cid)
                hc=row["HostConfig"]
                checks={
                    "image-id":row["Image"]==(pulled_id if via_compose else image_id),
                    "registry-root-ref":not via_compose or (row["Config"]["Image"]==registry_ref and not row["State"]["Running"]),
                    "no-ambient-ci":not operator_lab or suffix=="owner" or not any(v.partition("=")[0] in ("POSTMASTER_V10_OPERATOR_CI_ONLY","GITHUB_ACTIONS","GITHUB_RUN_ID","RUNNER_OS") for v in row["Config"]["Env"]),
                    "user":row["Config"]["User"]=="65532:65532",
                    "network":hc["NetworkMode"]=="none",
                    "readonly-root":hc["ReadonlyRootfs"] is True,
                    "init":hc.get("Init") is init,
                    "restart-policy":hc["RestartPolicy"]["Name"] in ("no",""),
                    "no-privilege":hc["Privileged"] is False,
                    "no-ports":not hc.get("PortBindings"),
                    "cap-drop":hc.get("CapDrop")==["ALL"],
                    "cap-add":hc.get("CapAdd") in (None,[]),
                    "no-restart":row.get("RestartCount")==0,
                    "no-new-privileges":"no-new-privileges:true" in hc.get("SecurityOpt",[]),
                    "exact-mounts":{(m["Source"],m["Destination"],m["RW"]) for m in row["Mounts"]}=={
                        (str(state),"/tmp",True),(str(archive),_ARCHIVE_TARGET,False)},
                }
                failed=tuple(k for k,v in checks.items() if not v)
                if failed:
                    # Only fixed predicate names, no inspected values.
                    print("Synthetic-only actual container policy refusal: "+",".join(failed),flush=True)
                    _deny()
                if via_compose:
                    if _run("docker","start",cid).stdout.strip()!=cid:
                        _deny()
                    print("Actual isolated "+mode+" "+suffix+" Compose service created from verified registry root; original baked owner approval required",flush=True)
                return cid
            def stop(cid,expected=0):
                code=_run("docker","wait",cid,timeout=350).stdout.strip()
                if code!=str(expected) or _inspect(cid)["State"]["Running"]:
                    _deny()
            def remove(cid):
                if controller is not None and cid in controller.active:
                    controller.delete_stopped(cid)
                elif _run("docker","rm",cid).stdout.strip()!=cid:
                    _deny()
                owned.remove(cid)
            owner=start("owner",[_FIXTURE,"prepare-operator-lab" if operator_lab else "prepare",mode],entry=_PYTHON)
            launch=_wait_file(control,"launch.json",owner)
            if launch.get("mode")!=mode or type(launch.get("flags")) is not list or type(launch.get("approval")) is not list:
                _deny()
            flags=launch["flags"]
            approval=launch["approval"]
            if any(type(x) is not str or len(x)>2048 for x in flags+approval):
                _deny()
            if crash_after_create:
                if controller is None or mode!="fresh":
                    _deny()
                _PHASE="fresh-actual-Portainer-create-controller-SIGKILL"
                from v10_actual_active_portainer_post_crash import crash_after_actual_create
                candidate=crash_after_actual_create(controller=controller,args=[*flags,*approval],
                    state=state,wait_ready=_wait_ready)
                # Separate disposable-runner teardown ONLY after successful
                # observation. No Portainer DELETE or recovery replay.
                if _run("docker","rm","--force",candidate,timeout=30).stdout.strip()!=candidate:
                    _deny()
                print("Synthetic-only exact candidate container teardown; ambiguous journal and custody retained",flush=True)
                return True
            def core(suffix,action,extra,*,init=True):
                cid=start(suffix,[role,mode,action,*flags,*extra],init=init)
                row=_inspect(cid)
                if (row["Path"]!=_PYTHON or row["Args"][:4]!=[
                    "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",role,mode,action]):
                    _deny()
                return cid
            # A real, otherwise valid approval must survive a misconfigured
            # PID1 start: refuse BEFORE the durable spend or any profile SQL.
            _PHASE=mode+"-missing-init-refusal"
            refused=core("missing-init","serve",approval,init=False)
            stop(refused,71)
            if _logs(refused):
                _deny()
            remove(refused)
            if operator_lab:
                _PHASE=mode+"-wrong-owner-intent-pin"
                index=flags.index("--expected-intent-sha256")+1
                saved=flags[index]
                flags[index]="0"*64
                wrong=core("wrong-pin","serve",approval)
                stop(wrong,71)
                if _logs(wrong):
                    _deny()
                remove(wrong)
                flags[index]=saved
            _PHASE=mode+"-first-init-start"
            first=core("first","serve",approval)
            _PHASE=mode+"-first-readiness"
            port=_wait_ready(first)
            _PHASE=mode+"-first-MCP-probe"
            if _run("docker","exec",first,_PYTHON,_FIXTURE,"probe","1",str(port)).stdout.strip()!="SYNTHETIC_INIT_CORE_RUST_MCP_GENERATION_1":
                _deny()
            _PHASE=mode+"-first-stop"
            if operator_lab:
                from v10_actual_packaged_private_ingress import prove_private_ingress_then_stop
                def stop_through_ingress():
                    _run("docker","kill","--signal=TERM",first)
                    stop(first)
                prove_private_ingress_then_stop(container_pid=_inspect(first)["State"]["Pid"],
                    core_port=port,state=state,profile=_wait_file(control,"probe.json",owner),
                    stop_core=stop_through_ingress)
            else:
                _run("docker","kill","--signal=TERM",first)
                stop(first)
            lines=_logs(first)
            if len(lines)!=2:
                _deny()
            clean1=_json(lines[1])
            _publish(control,"clean-1.json",clean1)
            _PHASE=mode+"-signed-recovery"
            recovery=_wait_file(control,"recovery-ready.json",owner)
            if recovery.get("generation")!=2 or type(recovery.get("pins")) is not list:
                _deny()
            if crash_after_delete:
                if controller is None or mode!="upgrade":
                    _deny()
                _PHASE="upgrade-actual-Portainer-delete-controller-SIGKILL"
                from v10_actual_active_portainer_post_crash import crash_after_actual_delete
                crash_after_actual_delete(controller=controller,cid=first,state=state)
                owned.remove(first)
                # Independent original owner already verified generation
                # 1 before deletion; reopen same signed stopped-state proof
                # after the actual stack and its container were removed.
                proof=_json(_run("docker","exec",owner,_PYTHON,
                    "/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py",
                    "--core",mode,"verify-stopped",*flags,*recovery["pins"]).stdout)
                if proof.get("upgrade_full_Core_generation_read_only_verified") is not True:
                    _deny()
                print("Actual isolated migrated upgrade clean generation reverified after ambiguous DELETE; custody retained",flush=True)
                return True
            remove(first)
            # New independent container. Deliberately refuse replay of
            # original serve with consumed approval before recovery.
            replay=core("replay","serve",approval)
            stop(replay,71)
            if _logs(replay):
                _deny()
            remove(replay)
            recovered=core("second","recover",[*recovery["pins"],"--signed-recovery-approval-file",launch["recovery_file"]])
            _PHASE=mode+"-second-readiness"
            port=_wait_ready(recovered)
            _PHASE=mode+"-second-MCP-probe"
            if _run("docker","exec",recovered,_PYTHON,_FIXTURE,"probe","2",str(port)).stdout.strip()!="SYNTHETIC_INIT_CORE_RUST_MCP_GENERATION_2":
                _deny()
            _PHASE=mode+"-second-stop"
            if operator_lab:
                from v10_actual_packaged_private_ingress import prove_private_ingress_then_stop
                def stop_through_ingress():
                    _run("docker","kill","--signal=TERM",recovered)
                    stop(recovered)
                prove_private_ingress_then_stop(container_pid=_inspect(recovered)["State"]["Pid"],
                    core_port=port,state=state,profile=_wait_file(control,"probe.json",owner),
                    stop_core=stop_through_ingress)
            else:
                _run("docker","kill","--signal=TERM",recovered)
                stop(recovered)
            lines=_logs(recovered)
            if len(lines)!=2:
                _deny()
            clean2=_json(lines[1])
            if (clean2.get("explicit_native_recovery_performed") is not True
                or clean2.get("trusted_independent_host_generation_head_sha256")==clean1.get("trusted_independent_host_generation_head_sha256")):
                _deny()
            _publish(control,"clean-2.json",clean2)
            final=_wait_file(control,"final.json",owner)
            if final!={"both_stopped_generations_independently_verified":True,"original_fixture_unchanged":True,"production_ready":False}:
                _deny()
            remove(recovered)
            _publish(control,"finish.json",{"finish":True})
            stop(owner)
            if _logs(owner)!=["SYNTHETIC_OWNER_READY","SYNTHETIC_OWNER_COMPLETE"]:
                _deny()
            remove(owner)
            print("Actual isolated "+mode+(" Portainer CE " if via_portainer else " registry-root Compose " if operator_lab else " Docker ")+"init/Core/Rust generations 1 and 2, no replay, original fixture preserved",flush=True)
        if controller is not None:
            if controller.active:
                _deny()
            controller.finish_custody()
        completed=True
        return True
    except BaseException as exc:
        if controller is not None:
            controller.report_refusal(exc)
        raise
    finally:
        # Only exact containers created here and the private disposable
        # fixture root. Never remove an arbitrary Docker name or volume.
        try:
            for cid in list(owned):
                if controller is not None and cid in controller.active:
                    # An unfinished signed Portainer lifecycle is not a
                    # license to replay/guess a stack operation.
                    continue
                if _run("docker","rm","--force",cid,timeout=30).stdout.strip()!=cid:
                    _deny()
        finally:
            if controller is not None:
                controller.close()
        if parent.parent!=Path("/tmp") or parent.is_symlink() or not parent.name.startswith("v10-ci-actual-core-container-"+run+"-"):
            _deny()
        # Retain exact journal/state on ambiguous CI failure until runner
        # disposal. No cleanup of a potentially still-mounted state root.
        if completed or not via_portainer:
            shutil.rmtree(parent)


if __name__=="__main__":
    try:
        if sys.argv[1:] not in (["host"],["host-operator-lab"],["portainer"],["portainer-crash"],["portainer-delete-crash"]) or _main(
                via_portainer=sys.argv[1:] not in (["host"],["host-operator-lab"]),
                operator_lab=sys.argv[1:]==["host-operator-lab"],
                crash_after_create=sys.argv[1:]==["portainer-crash"],
                crash_after_delete=sys.argv[1:]==["portainer-delete-crash"]) is not True:
            _deny()
    except BaseException:
        raise SystemExit(_DENY+" at "+_PHASE) from None
