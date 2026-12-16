"""Read-only project organization preview on the original verified source mount."""
from postmaster.core_v10_project_organization import preview_legacy_organization
from v10_original_stage_sqlite_core_mount import OriginalV10MountedEightSQLiteSource


def preview_from_verified_original_mount(mount,*,explicit_development_opt_in=False):
    if explicit_development_opt_in is not True or type(mount) is not OriginalV10MountedEightSQLiteSource:
        raise PermissionError("verified original project organization preview required")
    before=mount.audit_by_core()
    stores=mount._stores
    result=preview_legacy_organization(scheduler=stores["scheduler"].connection,
        knowledge=stores["knowledge"].connection,files=stores["files"].connection,
        contacts=stores["contacts"].connection,analytics=stores["analytics"].connection)
    if mount.audit_by_core()!=before:
        raise PermissionError("original project organization source changed")
    return result
