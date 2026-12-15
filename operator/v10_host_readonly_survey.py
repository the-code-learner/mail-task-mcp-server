#!/usr/bin/env python3
"""One operator-side read-only survey before scheduling a v10 rehearsal.

No production approval, source reads, process control, Docker mutation,
or installer invocation. The two component observations remain independent
and a refused component never silently becomes a successful observation.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import v10_host_storage_topology_preflight as storage
import v10_host_docker_writer_observation as docker

_KIND="postmaster.v10.preproduction.unified-host-readonly-survey.v1"


def _denied():
    raise PermissionError("v10 unified host read-only survey refused") from None


def survey(*,source,data,code,backup,candidate,minimum_backup_bytes,
           minimum_candidate_bytes,explicit_readonly_observation=False):
    if (sys.platform!="linux" or explicit_readonly_observation is not True
        or any(type(n) is not int or not 1<=n<=2**60 for n in
               (minimum_backup_bytes,minimum_candidate_bytes))):
        _denied()
    # Validate the same canonical paths before either observation, and
    # retain directory identities around both. Never allow two unrelated
    # component reports to masquerade as observations of one source.
    try:
        paths=tuple(map(storage._path,(source,data,code,backup,candidate)))
        source,data,code,backup,candidate=paths
        if (len(set(paths))!=5 or not data.is_relative_to(source)
            or not code.is_relative_to(source) or data.is_relative_to(code)
            or code.is_relative_to(data) or any(
                a.is_relative_to(b) or b.is_relative_to(a) for a,b in
                ((source,backup),(source,candidate),(backup,candidate)))):
            _denied()
        marker=tuple(storage._identity(p) for p in paths)
        if len({v[:2] for v in marker})!=5:
            _denied()
        mountinfo=storage._mountinfo()
        namespace=storage._namespace()
    except Exception:
        _denied()
    results={}
    failures=[]
    refusal_phases={}
    try:
        results["storage"]=storage.observe(source=source,data=data,code=code,
            backup=backup,candidate=candidate,minimum_backup_bytes=minimum_backup_bytes,
            minimum_candidate_bytes=minimum_candidate_bytes,explicit_readonly_observation=True)
    except PermissionError:
        failures.append("STORAGE_OBSERVATION_REFUSED")
    try:
        results["docker"]=docker.observe(data=data,code=code,explicit_readonly_observation=True)
    except docker.DockerObservationDenied as exc:
        failures.append("DOCKER_OBSERVATION_REFUSED")
        refusal_phases["docker"]=exc.phase
    except PermissionError:
        failures.append("DOCKER_OBSERVATION_REFUSED")
    # Cross-component drift invalidates both reports. Do not retry
    # automatically, nor return stale component observations as current.
    try:
        stable=(storage._mountinfo()==mountinfo and storage._namespace()==namespace
                and tuple(storage._identity(storage._path(p)) for p in paths)==marker)
    except Exception:
        stable=False
    if not stable:
        results={}
        failures=["HOST_TOPOLOGY_CHANGED_DURING_SURVEY"]
        refusal_phases={}
    checks=(("storage","visible_topology_checks_passed"),
            ("docker","visible_inventory_checks_passed"))
    blockers=list(failures)
    for name,key in checks:
        if name in results:
            if results[name].get(key) is not True:
                blockers.extend(results[name]["blocking_observations"])
    return {"kind":_KIND,"observations":results,
            "observation_refusals":failures,"refusal_phases":refusal_phases,
            "blocking_observations":sorted(set(blockers)),
            "both_observations_completed":set(results)=={"storage","docker"},
            "cross_component_topology_stable":stable,
            "visible_checks_passed":not blockers and set(results)=={"storage","docker"},
            "global_writer_quiescence_verified":False,
            "native_process_writer_inventory_verified":False,
            "physical_backup_and_restore_verified":False,
            "source_payload_read":False,"host_mutation_performed":False,
            "installer_invoked":False,"production_ready":False,
            "live_cutover_authorized":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ("source","data","code","backup","candidate"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--minimum-backup-bytes",type=int,required=True)
    p.add_argument("--minimum-candidate-bytes",type=int,required=True)
    p.add_argument("--explicit-readonly-observation",action="store_true")
    try:
        r=survey(**vars(p.parse_args(argv)))
        print(json.dumps(r,sort_keys=True,separators=(",",":")),flush=True)
        return 71 if r["observation_refusals"] else 0 if r["visible_checks_passed"] else 72
    except PermissionError:
        print("v10 unified host read-only survey refused",file=sys.stderr)
        return 71


if __name__=="__main__":
    raise SystemExit(main())
