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

from .plugin_authority_ledger_v10 import CoreAuthorityLedger
from .plugin_tool_catalog_v10 import TrustedCaller, TENANT_RE

_MAX_AUDITED_INSTALLATIONS=1024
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

    def summary(self)->dict[str,int|bool]:
        return {
            "signed_plugin_installation_count":self.observed_installed,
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
                return NativeV10SignedPluginRecoveryState(
                    observed_installed=len(rows),
                    enabled_not_kernel_attested=enabled,
                    disabled_preserved=disabled,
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
