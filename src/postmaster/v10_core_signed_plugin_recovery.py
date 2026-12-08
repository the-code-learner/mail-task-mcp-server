"""Original native v10 Core signed-plugin recovery gate (NO automatic execution).

A persisted installation marked enabled is NOT evidence of a living,
signature-verified, kernel-attested Rust Runner after a Core restart. This
trusted original Core-only adapter reads its own private broker SQLite,
checks internal lifecycle consistency, and exposes ONLY coarse current-tenant
counts. It does not start a child, create/revoke grants, mutate an audit row,
rehydrate an IPC socket, trust old WIT contracts or authorize network/mail.

SQLite audit rows give internal consistency only; they are NOT cryptographic
external witnesses. A future production recovery protocol must independently
verify the publisher signature, canonical WIT digest, exact signed artifact,
owner grants, cgroup/namespace/Landlock/seccomp and live Core-parent PID anew.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_tool_catalog_v10 import TrustedCaller, TENANT_RE

_MAX_AUDITED_INSTALLATIONS=1024
_MAX_AUDITED_SIGNED_CANDIDATES=64
_MAX_SIGNED_PACKAGE_BYTES=8*1024*1024
_AUDIT_ACTIVE=frozenset({"activate"})
_AUDIT_DISABLED=frozenset({"disable","remove"})


class NativeV10SignedPluginRecoveryDenied(PermissionError):
    """Core broker state needs manual operator recovery before MCP startup."""


@dataclass(frozen=True)
class NativeV10SignedPluginRecoveryState:
    """Counts-only host observation, NEVER an execution grant."""

    observed_installed: int
    enabled_not_kernel_attested: int
    disabled_preserved: int
    signed_candidate_staged: int=0
    signed_candidate_failed: int=0
    signed_package_active_unattested: int=0
    signed_package_disabled_preserved: int=0

    def summary(self)->dict[str,int|bool]:
        return {
            "signed_plugin_installation_count":self.observed_installed,
            "signed_candidate_staged_unactivated_count":self.signed_candidate_staged,
            "signed_candidate_failed_preserved_count":self.signed_candidate_failed,
            "signed_package_active_unattested_count":self.signed_package_active_unattested,
            "signed_package_disabled_preserved_count":self.signed_package_disabled_preserved,
            "signed_candidate_boot_bytes_sha256_verified":True,
            "signed_candidate_boot_signature_revalidated":False,
            "signed_candidate_boot_never_runs_wasm":True,
            "signed_plugin_disabled_records_preserved":self.disabled_preserved,
            "signed_plugin_unattested_installations":
                self.enabled_not_kernel_attested,
            "signed_plugin_recovery_is_read_only":True,
            "signed_plugin_auto_restart_enabled":False,
            "signed_plugin_old_grants_do_not_reauthorize_runner":True,
            "signed_plugin_running_kernel_workers":0,
            "signed_plugin_lifecycle_internal_consistency_checked":True,
            "signed_plugin_live_package_signature_revalidated":False,
            "signed_plugin_external_kernel_attestation_complete":False,
        }


class NativeV10SignedPluginRecovery:
    """Require verified internal ledger consistency and quarantine all installs.

    Construction shares exactly the original native Core authority object,
    its scoped tenant, and the SAME original private broker SQLite lock.
    This is not a guest API, WIT import, Core permission broker or executor.
    """

    def __init__(
        self, *, authority:CoreAuthorityLedger, caller:TrustedCaller,
    )->None:
        if (
            not isinstance(authority,CoreAuthorityLedger)
            or not isinstance(caller,TrustedCaller)
            or type(caller.tenant_id) is not str
            or not TENANT_RE.fullmatch(caller.tenant_id)
        ):
            raise NativeV10SignedPluginRecoveryDenied(
                "original Core authority and host-scoped tenant required"
            )
        self._authority=authority
        self._caller=caller

    def snapshot_by_host(self)->NativeV10SignedPluginRecoveryState:
        """Read-only; verifies each installation's last lifecycle audit row.

        Never silently infer that 'enabled=1' authorizes a live process,
        and never erase old grants or historical enabled state on startup.
        """
        broker=self._authority._broker
        try:
            with broker._lock, broker._connect() as db:
                rows=db.execute(
                    """SELECT installation_id,tenant_id,plugin_id,artifact_sha256,
                              generation,revision,enabled
                       FROM v10_plugin_installations
                       WHERE tenant_id=?
                       ORDER BY installation_id
                       LIMIT ?""",
                    (self._caller.tenant_id,_MAX_AUDITED_INSTALLATIONS+1),
                ).fetchall()
                if len(rows)>_MAX_AUDITED_INSTALLATIONS:
                    raise NativeV10SignedPluginRecoveryDenied(
                        "unbounded original Core plugin ledger: explicit recovery required"
                    )
                enabled=0
                disabled=0
                for item in rows:
                    audited=db.execute(
                        """SELECT installation_id,tenant_id,plugin_id,
                                  artifact_sha256,generation,revision,event
                           FROM v10_plugin_lifecycle_audit
                           WHERE installation_id=? AND tenant_id=?
                           ORDER BY id DESC LIMIT 1""",
                        (item["installation_id"],self._caller.tenant_id),
                    ).fetchone()
                    if audited is None or any(
                        audited[field]!=item[field] for field in (
                            "installation_id","tenant_id","plugin_id",
                            "artifact_sha256","generation","revision",
                        )
                    ):
                        raise NativeV10SignedPluginRecoveryDenied(
                            "original signed plugin ledger inconsistent with lifecycle audit"
                        )
                    state=item["enabled"]
                    if state==1 and audited["event"] in _AUDIT_ACTIVE:
                        enabled+=1
                    elif state==0 and audited["event"] in _AUDIT_DISABLED:
                        disabled+=1
                    else:
                        raise NativeV10SignedPluginRecoveryDenied(
                            "original plugin lifecycle enable state mismatch"
                        )
                # An independently SIGNED package archive can now be
                # persisted by the trusted host without ever installing
                # a plugin. Verify bytes/SHA and latest original SQL
                # lifecycle on every native Core reboot. This checks only
                # Core-private internal consistency, not live Ed25519 trust
                # (no signing root is auto-loaded) or actual kernel guest.
                tables={
                    r["name"] for r in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' "
                        "AND name IN ('v10_signed_packages','v10_signed_package_audit')"
                    ).fetchall()
                }
                if tables and tables!={
                    "v10_signed_packages","v10_signed_package_audit",
                }:
                    raise NativeV10SignedPluginRecoveryDenied(
                        "partial original signed package journal unavailable"
                    )
                staged=failed=active=retired=0
                if tables:
                    packages=db.execute(
                        """SELECT tenant_id,installation_id,plugin_id,
                                  artifact_sha256,package_sha256,package_bytes,
                                  generation,revision,status
                           FROM v10_signed_packages
                           WHERE tenant_id=?
                           ORDER BY installation_id LIMIT ?""",
                        (self._caller.tenant_id,_MAX_AUDITED_SIGNED_CANDIDATES+1),
                    ).fetchall()
                    if len(packages)>_MAX_AUDITED_SIGNED_CANDIDATES:
                        raise NativeV10SignedPluginRecoveryDenied(
                            "original Core signed candidate inventory exceeds safe boot audit"
                        )
                    for candidate in packages:
                        raw=candidate["package_bytes"]
                        if (
                            type(raw) is not bytes
                            or not 1<=len(raw)<=_MAX_SIGNED_PACKAGE_BYTES
                            or type(candidate["package_sha256"]) is not str
                            or hashlib.sha256(raw).hexdigest()!=candidate["package_sha256"]
                        ):
                            raise NativeV10SignedPluginRecoveryDenied(
                                "original Core signed candidate archive SHA mismatch"
                            )
                        audit=db.execute(
                            """SELECT tenant_id,installation_id,plugin_id,
                                      artifact_sha256,package_sha256,generation,event
                               FROM v10_signed_package_audit
                               WHERE tenant_id=? AND installation_id=?
                               ORDER BY id DESC LIMIT 1""",
                            (self._caller.tenant_id,candidate["installation_id"]),
                        ).fetchone()
                        if audit is None or any(
                            audit[key]!=candidate[key] for key in (
                                "tenant_id","installation_id","plugin_id",
                                "artifact_sha256","package_sha256","generation"
                            )
                        ):
                            raise NativeV10SignedPluginRecoveryDenied(
                                "original signed package journal audit mismatch"
                            )
                        state=candidate["status"]
                        event=audit["event"]
                        if (
                            state=="staged" and event=="stage"
                            and candidate["generation"]==1
                            and candidate["revision"]==1
                        ):
                            # Staging MUST NOT itself be an installation.
                            reused=db.execute(
                                "SELECT 1 FROM v10_plugin_installations "
                                "WHERE installation_id=? LIMIT 1",
                                (candidate["installation_id"],),
                            ).fetchone()
                            if reused is not None:
                                raise NativeV10SignedPluginRecoveryDenied(
                                    "staged signed candidate was silently installed"
                                )
                            staged+=1
                        elif state=="failed" and event=="failed":
                            failed+=1
                        elif state=="active" and event=="promote":
                            installed=db.execute(
                                """SELECT 1 FROM v10_plugin_installations
                                   WHERE tenant_id=? AND installation_id=?
                                   AND plugin_id=? AND artifact_sha256=?
                                   AND generation=? AND enabled=1""",
                                (self._caller.tenant_id,candidate["installation_id"],
                                 candidate["plugin_id"],candidate["artifact_sha256"],
                                 candidate["generation"]),
                            ).fetchone()
                            if installed is None:
                                raise NativeV10SignedPluginRecoveryDenied(
                                    "signed package active without exact original Core authority"
                                )
                            active+=1
                        elif state=="disabled" and event=="worker_failed":
                            installed=db.execute(
                                """SELECT 1 FROM v10_plugin_installations
                                   WHERE installation_id=? AND enabled=1""",
                                (candidate["installation_id"],),
                            ).fetchone()
                            if installed is not None:
                                raise NativeV10SignedPluginRecoveryDenied(
                                    "disabled signed package retains active Core authority"
                                )
                            retired+=1
                        else:
                            raise NativeV10SignedPluginRecoveryDenied(
                                "original signed package archive state inconsistent with lifecycle"
                            )
                return NativeV10SignedPluginRecoveryState(
                    observed_installed=len(rows),
                    enabled_not_kernel_attested=enabled,
                    disabled_preserved=disabled,
                    signed_candidate_staged=staged,
                    signed_candidate_failed=failed,
                    signed_package_active_unattested=active,
                    signed_package_disabled_preserved=retired,
                )
        except NativeV10SignedPluginRecoveryDenied:
            raise
        except Exception as exc:
            # NEVER echo private plugin IDs, SQLite contents or credential
            # paths in an agent-facing status or CI log.
            raise NativeV10SignedPluginRecoveryDenied(
                "original signed plugin ledger unavailable"
            ) from exc


__all__=[
    "NativeV10SignedPluginRecovery",
    "NativeV10SignedPluginRecoveryState",
    "NativeV10SignedPluginRecoveryDenied",
]
