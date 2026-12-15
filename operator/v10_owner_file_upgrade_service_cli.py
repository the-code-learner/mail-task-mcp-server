"""Independent first-boot and recovery process for the signed original v9 upgrade Core.

Explicit CI only. No installer, real source, provider, plugin dispatch,
automatic restart, Docker/Portainer API or production --core role.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack
from pathlib import Path
import sys

from v10_offline_handoff_cli import _require_ci,_admit_owner_core_lab
from v10_owner_file_bound_core_activation import (
    _canonical, assemble_original_v10_owner_file_core_activation_by_host,
    preview_original_v10_owner_file_core_activation_by_host,
    verify_stopped_original_v10_owner_file_core_by_host,
    preview_upgrade_owner_file_recovery_by_host,assemble_upgrade_owner_file_recovery_by_host,
)

_PATH_ARGS=(
    "intent_file","trusted_release_root_file","operator_public_key_file",
    "ledger_root","runtime_profile_file","runtime_profile_key_root",
    "runtime_profile_state_root","upgrade_native_bootstrap_root","upgrade_native_ipc_root",
)


async def _serve(activation)->dict:
    service=asyncio.create_task(activation.serve())
    ready=asyncio.create_task(activation.wait_until_ready())
    try:
        finished,_=await asyncio.wait(
            (service,ready),timeout=120,return_when=asyncio.FIRST_COMPLETED,
        )
        if ready not in finished or service.done():
            raise PermissionError("upgrade Core did not reach readiness")
        port=ready.result()
        if type(port) is not int or not 1<=port<=65535:
            raise PermissionError("upgrade Core readiness refused")
        # No credentials or private paths. Readiness is distinct from a
        # clean generation receipt; the parent must still authenticate TLS.
        print(_canonical({
            "event":"ready","loopback_port":port,"production_ready":False,
            "live_cutover_authorized":False,
        }).decode("ascii"),flush=True)
        return await service
    finally:
        for task in (service,ready):
            if not task.done():
                task.cancel()
        await asyncio.gather(service,ready,return_exceptions=True)


class _PrivateParser(argparse.ArgumentParser):
    def error(self,message):
        raise PermissionError("v10 private owner service arguments refused")


def main(argv=None,*,require_packaged_image_binding:bool=False,
         isolated_operator_lab:bool=False)->int:
    parser=_PrivateParser(description="Signed upgrade Core process (CI only)",allow_abbrev=False,
                          add_help=not require_packaged_image_binding)
    parser.add_argument("action",choices=("preview","serve","verify-stopped","recovery-preview","recover"))
    for name in _PATH_ARGS:
        parser.add_argument("--"+name.replace("_","-"),type=Path,required=True)
    parser.add_argument("--independent-operator-key-sha256",required=True)
    parser.add_argument("--signed-operator-approval-file",type=Path)
    parser.add_argument("--expected-clean-head-sha256")
    parser.add_argument("--expected-clean-profile-receipt-sha256")
    parser.add_argument("--expected-clean-generation",type=int)
    parser.add_argument("--signed-recovery-approval-file",type=Path)
    parser.add_argument("--explicit-preproduction-only",action="store_true",required=True)
    if isolated_operator_lab:
        parser.add_argument("--expected-intent-sha256",required=True)
        parser.add_argument("--expected-release-key-sha256",required=True)
        parser.add_argument("--explicit-isolated-operator-lab",action="store_true",required=True)
        parser.add_argument("--expected-backup-manifest-sha256",required=True)
        parser.add_argument("--explicit-detached-v9-backup-copy",action="store_true",required=True)
    stack=ExitStack()
    try:
        args=vars(parser.parse_args(argv))
        if isolated_operator_lab:
            if require_packaged_image_binding is not True:
                raise PermissionError("packaged operator lab required")
            names=("expected_intent_sha256","expected_release_key_sha256",
                   "explicit_isolated_operator_lab","expected_backup_manifest_sha256",
                   "explicit_detached_v9_backup_copy")
            admission={name:args.pop(name) for name in names}
            stack.enter_context(_admit_owner_core_lab(mode="upgrade",
                intent_file=args["intent_file"],trusted_release_root_file=args["trusted_release_root_file"],
                **admission))
        else:
            _require_ci()
        if require_packaged_image_binding is True:
            from v10_owner_packaged_runtime_image import bind_packaged_owner_runtime_image_by_host
            args["packaged_runtime_image_pin"]=bind_packaged_owner_runtime_image_by_host(
                mode="upgrade",intent_file=args["intent_file"],
                trusted_release_root_file=args["trusted_release_root_file"],
            )
        action=args.pop("action")
        approval=args.pop("signed_operator_approval_file")
        head=args.pop("expected_clean_head_sha256")
        receipt=args.pop("expected_clean_profile_receipt_sha256")
        generation=args.pop("expected_clean_generation")
        recovery_approval=args.pop("signed_recovery_approval_file")
        if action in ("recovery-preview","recover"):
            if approval is None or head is None or receipt is None or generation is None:
                raise PermissionError("independent recovery inputs required")
            recovery_args=dict(signed_operator_approval_file=approval,expected_clean_head_sha256=head,
                expected_clean_profile_receipt_sha256=receipt,expected_clean_generation=generation,**args)
            if action=="recovery-preview":
                if recovery_approval is not None:
                    raise PermissionError("recovery approval not needed for preview")
                claim=preview_upgrade_owner_file_recovery_by_host(**recovery_args)
                print(_canonical(claim).decode("ascii"),flush=True)
                return 0
            if recovery_approval is None:
                raise PermissionError("new independent recovery approval required")
            activation=assemble_upgrade_owner_file_recovery_by_host(
                signed_recovery_approval_file=recovery_approval,**recovery_args)
            report=asyncio.run(_serve(activation))
            if (report.get("explicit_native_recovery_performed") is not True
                or report.get("clean_signed_generation")!=generation+1
                or report.get("first_party_profile_clean_state_verified") is not True
                or report.get("production_ready") is not False
                or report.get("live_cutover_authorized") is not False):
                raise PermissionError("upgrade recovery clean receipt refused")
            print(_canonical({"event":"clean_stop",**report}).decode("ascii"),flush=True)
            return 0
        if recovery_approval is not None:
            raise PermissionError("recovery approval only accepted for recover")
        if action=="verify-stopped":
            if approval is None or head is None or receipt is None:
                raise PermissionError("independently retained clean state pins required")
            report=verify_stopped_original_v10_owner_file_core_by_host(
                signed_operator_approval_file=approval,expected_clean_head_sha256=head,
                expected_clean_profile_receipt_sha256=receipt,
                expected_clean_generation=1 if generation is None else generation,**args,
            )
            if report.get("install_mode")!="upgrade" or report.get("read_only_recovery_admission") is not True:
                raise PermissionError("clean state verification refused")
            print(_canonical({"event":"verified_stopped",**report}).decode("ascii"),flush=True)
            return 0
        if head is not None or receipt is not None or generation is not None:
            raise PermissionError("clean pins only accepted for verification")
        if action=="preview":
            if approval is not None:
                raise PermissionError("approval not needed for preview")
            claim=preview_original_v10_owner_file_core_activation_by_host(**args)
            if claim.get("mode")!="upgrade" or claim.get(
                "first_party_native_upgrade_initial_boot_only"
            ) is not True:
                raise PermissionError("upgrade native bootstrap required")
            print(_canonical(claim).decode("ascii"),flush=True)
        else:
            if approval is None:
                raise PermissionError("independent owner approval required")
            activation=assemble_original_v10_owner_file_core_activation_by_host(
                signed_operator_approval_file=approval,**args,
            )
            report=asyncio.run(_serve(activation))
            if (
                report.get("install_mode")!="upgrade"
                or report.get("clean_process_signal_shutdown_by_host") is not True
                or report.get("first_party_native_upgrade_loaded_from_signed_files") is not True
                or report.get("first_party_profile_clean_state_verified") is not True
                or report.get("production_ready") is not False
                or report.get("live_cutover_authorized") is not False
            ):
                raise PermissionError("upgrade service clean receipt refused")
            print(_canonical({"event":"clean_stop",**report}).decode("ascii"),flush=True)
        return 0
    except BaseException:
        print("v10 upgrade owner-file service refused; no deployment",file=sys.stderr)
        return 71
    finally:
        stack.close()


if __name__=="__main__":
    raise SystemExit(main())
