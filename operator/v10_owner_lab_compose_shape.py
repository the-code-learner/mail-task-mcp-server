"""Shared inert service shape; NOT admission, signatures, or Docker authority."""
from pathlib import Path

_ARCHIVE="/mnt/v10-real-source-oci/image.oci.tar"

def owner_lab_service_shape(*,image_ref,command,state,archive_dir,source,archive_sha,leaf):
    """Call only after independent caller's admission. No I/O or Docker."""
    return {"profiles":["operator-lab"],"image":image_ref,
        "pull_policy":"never","entrypoint":["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"],
        "command":list(command),"network_mode":"none","read_only":True,"init":True,"user":"65532:65532",
        "restart":"no","cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
        "pids_limit":256,"mem_limit":"3g","cpus":2,
        "environment":{"POSTMASTER_V10_DEV_ONLY":"1","POSTMASTER_V10_PERSISTENCE_DEV_ONLY":"1",
            "POSTMASTER_V10_REAL_IMAGE_ARCHIVE":_ARCHIVE,"POSTMASTER_V10_REAL_IMAGE_SOURCE":source,
            "POSTMASTER_V10_REAL_IMAGE_SHA256":archive_sha,"POSTMASTER_V10_REAL_IMAGE_LEAF":leaf},
        "volumes":[{"type":"bind","source":str(state),"target":"/tmp","bind":{"create_host_path":False}},
            {"type":"bind","source":str(archive_dir),"target":str(Path(_ARCHIVE).parent),
             "read_only":True,"bind":{"create_host_path":False}}]}
