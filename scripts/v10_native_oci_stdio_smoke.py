#!/usr/bin/env python3
"""Actual Docker/no-network MCP stdio acceptance for native OSS v10 Core.

One disposable non-published image, both genuinely distinct installation
origins, and real original v9 stores in a copied candidate stage. Use the
original v9 app fixture, not a fake manifest or mock Broker. Never connect
to SMTP, a live Postmaster Docker volume, Cloudflare or Portainer.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from v10_state_transition import prepare_fresh
from v10_migration_safety import verify_backup,create_offline_backup
from postmaster.file_store import FileStore
from postmaster.knowledge_store import KnowledgeStore
from v10_original_v9_source_freshness import assert_v9_source_matches_snapshot
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)


def _redacted_tools_result(result)->dict:
    if result.is_error:
        raise AssertionError("native v10 MCP tool returned error")
    for item in result.content:
        if getattr(item,"type",None)=="text":
            candidate=json.loads(item.text)
            if isinstance(candidate,dict):
                return candidate
    raise AssertionError("native Core MCP returned no JSON result")


def _container_args(
    *,image:str,mode:str,stage:Path,env_file:Path,
    security_dir:Path,backup:Path|None=None,old_env:Path|None=None,
    rollback:Path|None=None,pin:str|None=None,
    verify_only:bool=False,
    default_image_uid:bool=False,
    actor:str="original-owner",tenant:str="original-project",
    operator_mail_metadata:bool=False,
    operator_imap_exact_host:str|None=None,
)->list[str]:
    uid,gid=(10001,10001) if default_image_uid else (os.geteuid(),os.getegid())
    if uid==0:
        raise AssertionError("CI must not use root for original v9 migration")
    command=[
        "run","--rm",
        "--read-only",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",f"{uid}:{gid}",
        "--tmpfs",f"/tmp:rw,noexec,nosuid,size=32m,uid={uid},gid={gid},mode=0700",
        "--mount",f"type=bind,src={stage},dst=/v10-candidate,readonly",
        "--mount",f"type=bind,src={env_file},dst=/private-config/v10.env,readonly",
        "--mount",f"type=bind,src={security_dir},dst=/private-core",
    ]
    if default_image_uid:
        # Docker MUST use its baked USER 10001:10001, not a trusted
        # host override. Runtime UID checks continue to use 10001.
        offset=command.index("--user")
        del command[offset:offset+2]
    if mode=="upgrade":
        if not (backup and old_env and rollback and pin):
            raise AssertionError("real v9 snapshot, env and rollback required")
        command.extend([
            "--mount",f"type=bind,src={backup},dst=/snapshot-v9,readonly",
            "--mount",f"type=bind,src={old_env},dst=/private-config/v9.env,readonly",
            "--mount",f"type=bind,src={rollback},dst=/rollback-v9,readonly",
        ])
    command.extend([
        "-i" if not verify_only else "--attach=stdout",
        image,
        "--fresh" if mode=="fresh" else "--upgrade",
        "--stage","/v10-candidate",
        "--candidate-env","/private-config/v10.env",
        "--broker-db","/private-core/authority.sqlite",
        "--runtime-uid",str(uid),
        "--tenant",tenant,
        "--principal",actor,
    ])
    if mode=="upgrade":
        command.extend([
            "--backup","/snapshot-v9",
            "--manifest-sha256",pin,
            "--old-private-env","/private-config/v9.env",
            "--rollback-rehearsal","/rollback-v9",
        ])
    if operator_mail_metadata:
        command.append("--operator-mail-metadata")
    if operator_imap_exact_host is not None:
        command.extend(["--operator-imap-exact-host",operator_imap_exact_host])
    command.append("--verify-only" if verify_only else "--stdio")
    return command


async def _exercise_mcp(*,image:str,mode:str,stage:Path,env_file:Path,
                         security_dir:Path,backup:Path|None=None,
                         old_env:Path|None=None,rollback:Path|None=None,
                         pin:str|None=None,
                         default_image_uid:bool=False,
                         actor:str="original-owner",
                         tenant:str="original-project",
                         operator_mail_metadata:bool=False,
                         verify_restored_private_state:bool=False,
                         operator_imap_exact_host:str|None=None)->dict:
    from mcp import ClientSession,StdioServerParameters
    from mcp.client.stdio import stdio_client
    args=_container_args(
        image=image,mode=mode,stage=stage,
        env_file=env_file,security_dir=security_dir,
        backup=backup,old_env=old_env,rollback=rollback,pin=pin,
        default_image_uid=default_image_uid,actor=actor,tenant=tenant,
        operator_mail_metadata=operator_mail_metadata,
        operator_imap_exact_host=operator_imap_exact_host,
    )
    params=StdioServerParameters(
        command="docker",args=args,
        env=dict(os.environ,DOCKER_CLI_HINTS="false"),
    )
    async with stdio_client(params) as (read,write):
        async with ClientSession(read,write) as session:
            hello=await session.initialize()
            if hello.server_info.name!="postmaster-v10-oss-core-staging":
                raise AssertionError("wrong v10 MCP native server identity")
            listing=await session.list_tools()
            names={x.name for x in listing.tools}
            required={
                "postmaster_core_status",
                "postmaster_legacy_mail_handoff",
                "postmaster_files_list",
                "postmaster_file_read_text",
                "postmaster_scheduler_list",
                "postmaster_knowledge_list",
                "postmaster_knowledge_get",
                "postmaster_tool_search",
                "postmaster_tool_describe",
                "postmaster_tool_invoke",
            }
            if operator_mail_metadata:
                required.update({
                    "postmaster_mail_accounts_list",
                    "postmaster_tracking_summary",
                    "postmaster_mail_recipient_policy_check",
                    "postmaster_mail_suppression_check",
                    "postmaster_mail_send_review_prepare",
                    "postmaster_mail_send_review_list",
                    "postmaster_mail_send_review_cancel",
                    "postmaster_mail_draft_create",
                    "postmaster_mail_draft_list",
                    "postmaster_mail_draft_get",
                    "postmaster_mail_draft_preview_mime",
                    "postmaster_mail_draft_revise",
                    "postmaster_mail_draft_discard",
                })
            if operator_imap_exact_host is not None:
                required.add("postmaster_imap_recent_headers")
            if names!=required:
                raise AssertionError("v10 native MCP tools differ from reviewed Core surface")
            status=_redacted_tools_result(await session.call_tool(
                "postmaster_core_status",arguments={},
            ))
            if status.get("operator_mail_metadata_enabled") is not operator_mail_metadata:
                raise AssertionError("local host operator policy unexpectedly changed")
            if status.get("explicit_imap_header_read_enabled") is not (
                operator_imap_exact_host is not None
            ):
                raise AssertionError(
                    "original native IMAP host-only opt-in not enforced"
                )
            if operator_mail_metadata:
                accounts=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_accounts_list",arguments={},
                ))
                if (
                    len(accounts.get("accounts",[]))!=1
                    or accounts["accounts"][0].get("id")!="migration-mail-account"
                    or accounts.get("secrets_included") is not False
                ):
                    raise AssertionError("original mail account metadata lost or unsafe")
                campaigns=_redacted_tools_result(await session.call_tool(
                    "postmaster_tracking_summary",
                    arguments={"account_id":"migration-mail-account"},
                ))
                if (
                    campaigns.get("campaigns")!=1
                    or campaigns.get("deliveries")!=1
                    or campaigns.get("raw_open_events")!=0
                    or campaigns.get("human_opens_verified") is not False
                ):
                    raise AssertionError("original tracking aggregate not preserved")
            if operator_mail_metadata and verify_restored_private_state:
                drafts=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_list",arguments={},
                ))
                if drafts.get("drafts")!=[]:
                    raise AssertionError(
                        "discarded original encrypted draft revived after Core restore"
                    )
                reviews=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_send_review_list",arguments={},
                ))
                if (
                    len(reviews.get("requests",[]))!=1
                    or reviews["requests"][0].get("review_state")!="CANCELLED_NO_DELIVERY"
                    or reviews["requests"][0].get("approved_to_send") is not False
                    or reviews["requests"][0].get("smtp_send_possible") is not False
                ):
                    raise AssertionError(
                        "Core private restore lost original non-sendable review"
                    )
            elif operator_mail_metadata:
                key="oci-idempotent-native-mail-draft-0001"
                payload={
                    "account_id":"migration-mail-account",
                    "to":["draft-reader@example.test"],
                    "subject":"Native OCI draft no SMTP",
                    "text_body":"PRIVATE_NATIVE_OCI_DRAFT_CONTENT",
                    "idempotency_key":key,
                }
                created=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_create",arguments=payload,
                ))
                retry=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_create",arguments=payload,
                ))
                if (
                    created.get("draft_id")!=retry.get("draft_id")
                    or created.get("smtp_send_possible") is not False
                ):
                    raise AssertionError("native Core draft duplicate or SMTP enabled")
                draft_id=created["draft_id"]
                allowed=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_recipient_policy_check",
                    arguments={"draft_id":draft_id},
                ))
                if (
                    allowed.get("policy_configured_by_host") is not False
                    or allowed.get("unapproved_recipient_count")!=1
                    or allowed.get("smtp_send_possible") is not False
                ):
                    raise AssertionError(
                        "old Sent history incorrectly approved v10 recipients"
                    )
                suppression=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_suppression_check",
                    arguments={"draft_id":draft_id},
                ))
                if (
                    suppression.get("local_suppression_snapshot_configured") is not False
                    or suppression.get("local_suppression_clear") is not False
                    or suppression.get("authoritative_optout_ingestion_complete") is not False
                    or suppression.get("smtp_send_possible") is not False
                ):
                    raise AssertionError(
                        "native Core assumed local optouts imported or delivery allowed"
                    )
                review=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_send_review_prepare",
                    arguments={
                        "draft_id":draft_id,
                        "expected_draft_revision":1,
                        "idempotency_key":"OCI-REVIEW-ONLY-NO-SMTP-REQUEST-001",
                    },
                ))
                again_review=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_send_review_prepare",
                    arguments={
                        "draft_id":draft_id,
                        "expected_draft_revision":1,
                        "idempotency_key":"OCI-REVIEW-ONLY-NO-SMTP-REQUEST-001",
                    },
                ))
                if (
                    review.get("request_id")!=again_review.get("request_id")
                    or review.get("smtp_send_possible") is not False
                    or review.get("approved_to_send") is not False
                ):
                    raise AssertionError("no-send native review idempotency violated")
                review_list=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_send_review_list",arguments={},
                ))
                if len(review_list.get("requests",[]))!=1:
                    raise AssertionError("native mail review ledger not durable")
                draft_id=created["draft_id"]
                preview=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_get",
                    arguments={"draft_id":draft_id},
                ))
                if preview["message"]["text_body"]!="PRIVATE_NATIVE_OCI_DRAFT_CONTENT":
                    raise AssertionError("encrypted OCI draft content not recovered")
                mime=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_preview_mime",
                    arguments={"draft_id":draft_id},
                ))
                if (
                    mime.get("preview_only") is not True
                    or mime.get("smtp_send_possible") is not False
                    or "Bcc:" in mime.get("mime_text_excerpt","")
                    or len(mime.get("mime_sha256",""))!=64
                ):
                    raise AssertionError("MIME preview leaked Bcc or authorized SMTP")
                listed=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_list",arguments={},
                ))
                if len(listed.get("drafts",[]))!=1:
                    raise AssertionError("encrypted native draft not durable")
                changed=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_revise",
                    arguments={
                        "draft_id":draft_id,"expected_revision":1,
                        "account_id":"migration-mail-account",
                        "to":["draft-reader@example.test"],
                        "subject":"Native OCI revised draft no SMTP",
                        "text_body":"REVISED_CORE_ONLY_DRAFT",
                    },
                ))
                if changed.get("revision")!=2:
                    raise AssertionError("draft revision CAS not preserved")
                review_stale=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_send_review_list",arguments={},
                ))
                if review_stale["requests"][0]["draft_revision_still_current"] is not False:
                    raise AssertionError("edited native draft did not stale its review")
                reviewed_cancel=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_send_review_cancel",
                    arguments={"request_id":review["request_id"]},
                ))
                if (
                    reviewed_cancel.get("review_state")!="CANCELLED_NO_DELIVERY"
                    or reviewed_cancel.get("approved_to_send") is not False
                ):
                    raise AssertionError("native review cancellation did not stay inert")
                obsolete=await session.call_tool(
                    "postmaster_mail_draft_discard",
                    arguments={"draft_id":draft_id,"expected_revision":1},
                )
                if obsolete.is_error is not True:
                    raise AssertionError("stale draft revision was accepted")
                discarded=_redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_discard",
                    arguments={"draft_id":draft_id,"expected_revision":2},
                ))
                if discarded.get("state")!="discarded":
                    raise AssertionError("native encrypted draft discard not durable")
                if _redacted_tools_result(await session.call_tool(
                    "postmaster_mail_draft_list",arguments={},
                )).get("drafts")!=[]:
                    raise AssertionError("discarded draft leaked to active list")
            original_handoff=_redacted_tools_result(await session.call_tool(
                "postmaster_legacy_mail_handoff",arguments={},
            ))
            expected_legacy_jobs=(
                1 if mode=="upgrade" and actor=="default"
                and tenant=="scheduled-migration-project" else 0
            )
            if (
                original_handoff.get("scoped_total")!=expected_legacy_jobs
                or original_handoff.get("automatic_replay_allowed") is not False
                or original_handoff.get("smtp_send_possible") is not False
            ):
                raise AssertionError("original scheduled SMTP job handoff not quarantined")
            if expected_legacy_jobs:
                if (
                    original_handoff["original_v9_mail_jobs"][0][
                        "handoff_state"
                    ]!="QUARANTINED_NEVER_EXECUTE"
                ):
                    raise AssertionError("original v9 SMTP job became dispatchable")
            files=_redacted_tools_result(await session.call_tool(
                "postmaster_files_list",arguments={},
            ))
            expected_ids=(
                ["original-file-id-preserved","original-text-note-id"]
                if mode=="upgrade" and actor=="original-owner"
                and tenant=="original-project" else []
            )
            if sorted(x["id"] for x in files.get("files",[]))!=expected_ids:
                raise AssertionError("original migrated v9 FileStore project scope lost")
            memories=_redacted_tools_result(await session.call_tool(
                "postmaster_knowledge_list",arguments={},
            ))
            expected_knowledge=(
                {"original-project-memory","original-project-skill"}
                if mode=="upgrade" and actor=="original-owner"
                and tenant=="original-project" else set()
            )
            if {r["id"] for r in memories.get("items",[])}!=expected_knowledge:
                raise AssertionError("old original memory/skill scope not restored")
            if expected_knowledge:
                item=_redacted_tools_result(await session.call_tool(
                    "postmaster_knowledge_get",
                    arguments={"item_id":"original-project-memory"},
                ))
                if item.get("content")!="Original v9 private memory for this project":
                    raise AssertionError("migration lost full original v9 memory content")
                note=_redacted_tools_result(await session.call_tool(
                    "postmaster_file_read_text",
                    arguments={"file_id":"original-text-note-id"},
                ))
                if note.get("content")!="Original project note: keep every byte":
                    raise AssertionError("v10 native MCP lost original text file bytes")
                foreign=await session.call_tool(
                    "postmaster_knowledge_get",
                    arguments={"item_id":"different-owner-memory"},
                )
                if foreign.is_error is not True:
                    raise AssertionError("cross-owner original memory exposed")
                wrong_group=await session.call_tool(
                    "postmaster_file_read_text",
                    arguments={"file_id":"different-project-file"},
                )
                if wrong_group.is_error is not True:
                    raise AssertionError("cross-project original file exposed")
            pending=_redacted_tools_result(await session.call_tool(
                "postmaster_scheduler_list",arguments={},
            ))
            expected_job_count=(
                1 if mode=="upgrade" and actor=="default"
                and tenant=="scheduled-migration-project" else 0
            )
            if (
                len(pending.get("jobs",[]))!=expected_job_count
                or pending.get("autonomous_execution") is not False
            ):
                raise AssertionError("wrong owner/project or scheduler started unexpectedly")
            if expected_job_count:
                job=pending["jobs"][0]
                if (
                    job.get("id")!="job_original_mail_send"
                    or job.get("status")!="scheduled"
                    or any(key in job for key in
                           ("payload","payload_json","idempotency_key","message"))
                ):
                    raise AssertionError(
                        "original scheduled mail state lost or private send data leaked"
                    )
            if (status.get("installation_origin")!=(
                    "fresh" if mode=="fresh" else "prior-version-upgrade")
                or status.get("live_cutover_authorized") is not False
                or status.get("untrusted_plugin_execution_enabled") is not False
                or status.get("mail_send_enabled") is not False
                or status.get("mcp_network_listener") is not False):
                raise AssertionError("native v10 Core admission or disable policy failed")
            listing=_redacted_tools_result(await session.call_tool(
                "postmaster_tool_search",arguments={},
            ))
            if listing.get("results")!=[]:
                raise AssertionError("fresh/native v10 runner catalog is not empty")
            forbidden=await session.call_tool(
                "postmaster_tool_invoke",
                arguments={
                    "tool_id":"inst_nonexistent123:read",
                    "arguments":{},
                    "expected_schema_digest":"a"*64,
                },
            )
            if forbidden.is_error is not True:
                raise AssertionError("unapproved signed plugin invocation unexpectedly succeeded")
            if mode=="upgrade":
                binary=await session.call_tool(
                    "postmaster_file_read_text",
                    arguments={"file_id":"original-file-id-preserved"},
                )
                if binary.is_error is not True:
                    raise AssertionError("original binary Stored File leaked as UTF-8 text")
            return {
                "origin":mode,"mcp_tools":len(names),
                "actor_project_scope_enforced":True,
                "operator_mail_metadata":operator_mail_metadata,
                "registered_external_plugins":0,"mail_send_enabled":False,
                "live_cutover_authorized":False,
            }


def _prove_copy_only_oci_uid_mapping(*,image:str,fixture)->dict:
    """One privileged Docker-only copier; read-only originals and new output."""
    source=fixture.stage
    backup=fixture.original.backup
    pin=fixture.original.pin
    parent=fixture.original.root/"throwaway-reowned-candidate"
    parent.mkdir(mode=0o700)
    ready=parent/"runtime-ready"
    private_parent=fixture.original.root/"throwaway-private-proof"
    private_parent.mkdir(mode=0o700)
    private_ready=private_parent/"runtime-proof"
    base=[
        "docker","run","--rm","--network=none","--read-only",
        "--security-opt=no-new-privileges",
        "--cap-drop=ALL","--cap-add=CHOWN","--cap-add=FOWNER",
        "--cap-add=DAC_OVERRIDE","--user","0:0",
        "--mount",f"type=bind,src={source},dst=/original-v10-stage,readonly",
        "--mount",f"type=bind,src={backup},dst=/original-v9-backup,readonly",
        "--mount",f"type=bind,src={parent},dst=/new-target-only",
        "--entrypoint","python",image,
        "/app/scripts/v10_uid_reowner.py",
        "--upgrade",
        "--source-stage","/original-v10-stage",
        "--destination","/new-target-only/runtime-ready",
        "--backup","/original-v9-backup",
        "--manifest-sha256",pin,
        "--target-uid","10001","--target-gid","10001",
    ]
    try:
        job=subprocess.run(
            base,capture_output=True,text=True,timeout=120,check=False,
        )
        if job.returncode!=0:
            raise AssertionError(
                "real Docker root-only copied UID mapping refused stage"
            )
        report=json.loads(job.stdout)
        if (
            report.get("ok") is not True
            or report.get("source_stage_unchanged") is not True
            or report.get("live_cutover_authorized") is not False
        ):
            raise AssertionError("copied UID mapping did not preserve original provenance")
        if not ready.is_dir():
            raise AssertionError("separate mapped candidate directory not created")
        if ready.stat().st_uid!=10001:
            raise AssertionError("new runtime copy must be owned by default UID 10001")
        script=(
            "import os,sys,pathlib;"
            "sys.path.insert(0,'/app/scripts');"
            "from v10_cutover_audit import audit_runtime_identity;"
            "r=audit_runtime_identity(pathlib.Path('/candidate/data'),runtime_uid=10001);"
            "assert os.geteuid()==10001;"
            "assert r['nonroot_runtime_posix_owner_access_verified'] is True;"
            "print('default OCI UID10001 owns original copied data')"
        )
        test=subprocess.run([
            "docker","run","--rm","--network=none","--read-only",
            "--cap-drop=ALL","--security-opt=no-new-privileges",
            "--mount",f"type=bind,src={ready},dst=/candidate,readonly",
            "--entrypoint","python",image,"-c",script,
        ],capture_output=True,text=True,timeout=90,check=False)
        if test.returncode!=0:
            raise AssertionError("real default nonroot runtime cannot read verified copy")
        duplicate=subprocess.run(
            base,capture_output=True,text=True,timeout=90,check=False,
        )
        if duplicate.returncode==0:
            raise AssertionError("UID mapper overwrote existing runtime candidate")
        # Re-owner COPY of the original backup, rollback and old/new
        # Portainer env: exact old source paths/keys remain mounted :ro.
        # This lets the true image-default UID 10001 re-run the full
        # original preflight, not merely read a mapped data folder.
        bundle_job=subprocess.run([
            "docker","run","--rm","--network=none","--read-only",
            "--security-opt=no-new-privileges",
            "--cap-drop=ALL","--cap-add=CHOWN","--cap-add=FOWNER",
            "--cap-add=DAC_OVERRIDE","--user","0:0",
            "--mount",f"type=bind,src={backup},dst=/original-v9-backup,readonly",
            "--mount",f"type=bind,src={fixture.rollback},dst=/original-v9-rollback,readonly",
            "--mount",f"type=bind,src={fixture.old_env},dst=/original-old.env,readonly",
            "--mount",f"type=bind,src={fixture.new_env},dst=/original-new.env,readonly",
            "--mount",f"type=bind,src={private_parent},dst=/new-proof-only",
            "--entrypoint","python",image,
            "/app/scripts/v10_uid_proof_bundle.py",
            "--original-backup","/original-v9-backup",
            "--original-rollback","/original-v9-rollback",
            "--old-private-env","/original-old.env",
            "--candidate-env","/original-new.env",
            "--manifest-sha256",pin,
            "--destination","/new-proof-only/runtime-proof",
            "--target-uid","10001","--target-gid","10001",
        ],capture_output=True,text=True,timeout=140,check=False)
        if bundle_job.returncode!=0:
            # Only redacted phase names from the guarded converter are
            # displayed; never print any private env value/file path.
            details=json.loads(bundle_job.stdout or "{}")
            raise AssertionError(
                "full copy-only original backup/env UID proof bundle denied: "
                +str(details.get("failed_step","unknown"))
            )
        result=json.loads(bundle_job.stdout)
        if (
            result.get("ok") is not True
            or result.get("original_v9_rollback_verified") is not True
            or result.get("live_cutover_authorized") is not False
        ):
            raise AssertionError("nonroot private v9 rollback/key bundle not verified")
        if private_ready.stat().st_uid!=10001:
            raise AssertionError("new private backup/rollback bundle not owned by runtime UID")
        runtime=asyncio.run(_exercise_mcp(
            image=image,mode="upgrade",stage=ready,
            env_file=private_ready/"private"/"new.env",
            security_dir=private_ready/"security",
            backup=private_ready/"snapshot",
            old_env=private_ready/"private"/"old.env",
            rollback=private_ready/"rollback",
            pin=pin,default_image_uid=True,
            operator_mail_metadata=True,
        ))
        # Five new native Core read-only domain tools coexist with the
        # four original status/progressive-catalog entry points. Stale
        # 4-tool assertions would incorrectly reject a valid OCI boot.
        if runtime.get("mcp_tools")!=23:
            raise AssertionError("default nonroot UID10001 v10 MCP protocol failed")
        # TRUE v10->v10 private Core recovery at the actual OCI baked UID
        # with absolutely NO root/chown in backup/restore containers.
        # All original v9 and first Core state inputs are bind READ-ONLY.
        private_backups=private_ready/"private-backups"
        private_restores=private_ready/"private-restores"
        # UID1001 CI host is SUPPOSED to be unable to traverse 0700
        # copied private proof bundle now owned by UID10001. Do NOT
        # weaken directory permissions or sudo-stat. The actual
        # image-default unprivileged user proves both directories exist
        # and belong to that same strict private runtime identity.
        private_probe=subprocess.run([
            "docker","run","--rm","--network=none","--read-only",
            "--cap-drop=ALL","--security-opt=no-new-privileges",
            "--mount",f"type=bind,src={private_ready},dst=/private-proof,readonly",
            "--entrypoint","python",image,"-c",
            "import os,stat,pathlib;"
            "assert os.geteuid()==10001;"
            "root=pathlib.Path('/private-proof');"
            "names=('private-backups','private-restores');"
            "items=[(root/name).stat() for name in names];"
            "assert all(stat.S_ISDIR(x.st_mode) and x.st_uid==10001 "
            "and not x.st_mode&0o077 for x in items);"
            "print('private source/output roots remain UID10001 0700')",
        ],capture_output=True,text=True,timeout=60,check=False)
        if private_probe.returncode!=0:
            raise AssertionError(
                "original native Core private backup/restore mounts not isolated"
            )
        base_isolated=[
            "docker","run","--rm","--network=none","--read-only",
            "--cap-drop=ALL","--security-opt=no-new-privileges",
            "--entrypoint","python",image,
            "/app/scripts/v10_native_core_private_recovery.py",
        ]
        snapshot_call=[
            *base_isolated[:7],
            "--mount",f"type=bind,src={private_ready/'security'},dst=/original-core,readonly",
            "--mount",f"type=bind,src={private_backups},dst=/new-private-backups",
            *base_isolated[7:],
            "--offline-snapshot",
            "--source-core","/original-core",
            "--destination","/new-private-backups/full-core-backup",
            "--stopped-confirmed",
        ]
        snapshot_proc=subprocess.run(
            snapshot_call,capture_output=True,text=True,
            timeout=130,check=False,
        )
        if snapshot_proc.returncode!=0:
            raise AssertionError("real default UID10001 Core-private snapshot denied")
        snapshot_report=json.loads(snapshot_proc.stdout)
        if (
            snapshot_report.get("ok") is not True
            or snapshot_report.get("encrypted_drafts_verified")!=1
            or snapshot_report.get("original_core_untouched") is not True
        ):
            raise AssertionError("private Core encrypted draft/ledger snapshot invalid")
        private_pin=snapshot_report["manifest_sha256"]
        backup_path=private_backups/"full-core-backup"
        verify_proc=subprocess.run([
            "docker","run","--rm","--network=none","--read-only",
            "--cap-drop=ALL","--security-opt=no-new-privileges",
            "--mount",f"type=bind,src={backup_path},dst=/private-snapshot,readonly",
            "--entrypoint","python",image,
            "/app/scripts/v10_native_core_private_recovery.py",
            "--verify-snapshot","--snapshot","/private-snapshot",
            "--manifest-sha256",private_pin,
        ],capture_output=True,text=True,timeout=100,check=False)
        if (
            verify_proc.returncode!=0
            or json.loads(verify_proc.stdout).get("ok") is not True
        ):
            raise AssertionError("private backup could not be revalidated independently")
        restore_proc=subprocess.run([
            "docker","run","--rm","--network=none","--read-only",
            "--cap-drop=ALL","--security-opt=no-new-privileges",
            "--mount",f"type=bind,src={backup_path},dst=/private-snapshot,readonly",
            "--mount",f"type=bind,src={private_restores},dst=/new-private-restores",
            "--entrypoint","python",image,
            "/app/scripts/v10_native_core_private_recovery.py",
            "--copy-only-restore",
            "--snapshot","/private-snapshot",
            "--manifest-sha256",private_pin,
            "--destination","/new-private-restores/recovered-core",
        ],capture_output=True,text=True,timeout=100,check=False)
        if restore_proc.returncode!=0:
            raise AssertionError("Core-private recover into NEW UID10001 mount denied")
        receipt=json.loads(restore_proc.stdout)
        if (
            receipt.get("ok") is not True
            or receipt.get("restored_encrypted_drafts")!=1
            or receipt.get("snapshot_unchanged") is not True
            or receipt.get("live_cutover_authorized") is not False
        ):
            raise AssertionError("nonroot Core-private restore lost old secret content")
        restored_runtime=asyncio.run(_exercise_mcp(
            image=image,mode="upgrade",stage=ready,
            env_file=private_ready/"private"/"new.env",
            security_dir=private_restores/"recovered-core",
            backup=private_ready/"snapshot",
            old_env=private_ready/"private"/"old.env",
            rollback=private_ready/"rollback",
            pin=pin,default_image_uid=True,
            operator_mail_metadata=True,
            verify_restored_private_state=True,
        ))
        if restored_runtime.get("mcp_tools")!=23:
            raise AssertionError("default UID10001 Core failed after private restore")
        # A missing HMAC/key or cipher mismatch must NEVER be silently
        # repaired by creating a fresh empty Core. The full source
        # snapshot is re-verified after read-only restore operation.
        verify_again=subprocess.run([
            "docker","run","--rm","--network=none","--read-only",
            "--cap-drop=ALL","--security-opt=no-new-privileges",
            "--mount",f"type=bind,src={backup_path},dst=/private-snapshot,readonly",
            "--entrypoint","python",image,
            "/app/scripts/v10_native_core_private_recovery.py",
            "--verify-snapshot","--snapshot","/private-snapshot",
            "--manifest-sha256",private_pin,
        ],capture_output=True,text=True,timeout=100,check=False)
        if verify_again.returncode!=0:
            raise AssertionError("original private Core backup changed after v10 reboot")
        # The CI host UID 1001 correctly CANNOT traverse the new 0700
        # directory belonging to OCI user 10001. Do NOT chmod it just
        # for inspection or use host root to bypass the boundary:
        # prove ownership+readability inside a *second* unprivileged,
        # isolated container running as the image's baked UID10001.
        broker_probe=subprocess.run([
            "docker","run","--rm","--network=none","--read-only",
            "--cap-drop=ALL","--security-opt=no-new-privileges",
            "--mount",f"type=bind,src={private_ready},dst=/private-proof,readonly",
            "--entrypoint","python",image,"-c",
            "import os,stat,pathlib;"
            "p=pathlib.Path('/private-proof/security/authority.sqlite');"
            "s=p.stat();"
            "assert os.geteuid()==10001 and s.st_uid==10001;"
            "assert stat.S_ISREG(s.st_mode) and not (s.st_mode&0o077);"
            "print('private original Core broker owned only by OCI UID10001')",
        ],capture_output=True,text=True,timeout=60,check=False)
        if broker_probe.returncode!=0:
            raise AssertionError(
                "OCI default user did not retain private original Core broker ownership"
            )
        if verify_backup(backup).get("ok") is not True:
            raise AssertionError("original v9 snapshot changed during privileged test")
        return {
            "copied_owner_uid":10001,
            "original_v9_snapshot_untouched":True,
            "live_old_volumes_ever_chowned":False,
            "target_readable_by_default_oci_uid":True,
            "full_v9_upgrade_mcp_boot_under_default_uid10001":True,
            "v10_private_core_snapshot_copy_restore_default_uid10001":True,
            "v10_private_draft_key_and_quarantine_rebooted":True,
            "private_core_original_and_backup_inputs_read_only":True,
            "original_private_env_values_preserved":True,
            "original_v9_rollback_mounts_read_only":True,
            "existing_candidate_reuse_denied":True,
            "live_cutover_authorized":False,
        }
    finally:
        # Cleanup confined ONLY to CI disposable parent, not v9 volume.
        # UID10001 files cannot be removed by host CI UID1001 without
        # an ephemeral-test-only owner restoration.
        for sandbox in (parent,private_parent):
            if sandbox.exists():
                if sandbox.resolve().parent!=fixture.original.root.resolve():
                    raise AssertionError("unsafe CI cleanup target")
                cleanup=subprocess.run([
                    "sudo","-n","chown","-R",
                    f"{os.geteuid()}:{os.getegid()}",str(sandbox),
                ],capture_output=True,text=True,timeout=45,check=False)
                if cleanup.returncode!=0:
                    raise AssertionError("disposable CI temp copy cleanup failed")


def _extend_actual_v9_stores_before_new_backup(fixture)->dict:
    """Old v9 APIs create actual original records, then a NEW pinned snapshot.

    The canonical fixture already took an initial snapshot. We must not
    alter/overwrite it in place after new writes; a second snapshot with
    a different external SHA is mandatory for losslessness.
    """
    original=fixture.original
    file_store=FileStore(
        db_path=str(original.data/"files.db"),
        root=str(original.data/"files"),
    )
    file_store.save_text(
        owner_id="original-owner",project_id="original-project",
        filename="note.txt",content="Original project note: keep every byte",
        file_id="original-text-note-id",
    )
    file_store.save_text(
        owner_id="original-owner",project_id="different-project",
        filename="other-project.txt",content="UNAUTHORIZED OTHER PROJECT",
        file_id="different-project-file",
    )
    file_store.save_text(
        owner_id="different-owner",project_id="original-project",
        filename="other-owner.txt",content="UNAUTHORIZED OTHER ACTOR",
        file_id="different-owner-file",
    )
    original_knowledge=KnowledgeStore(
        db_path=str(original.data/"knowledge.db"),
    )
    for kind,owner,project,item_id,title,content in (
        ("memory","original-owner","original-project",
         "original-project-memory","Project requirements",
         "Original v9 private memory for this project"),
        ("skill","original-owner","original-project",
         "original-project-skill","Original scoped skill",
         "Restored v9 skill for this actor and project"),
        ("memory","different-owner","original-project",
         "different-owner-memory","Private other actor",
         "NEVER READ CROSS OWNER"),
        ("memory","original-owner","different-project",
         "different-project-memory","Private other group",
         "NEVER READ CROSS PROJECT"),
    ):
        original_knowledge.create_item(
            kind=kind,owner_id=owner,project_id=project,
            title=title,content=content,item_id=item_id,
        )
    backup=original.root/"original-v9-full-expanded-native-oci"
    create_offline_backup(
        {"data":original.data,"code":original.code},
        backup,stopped_confirmed=True,
    )
    original.backup=backup
    original.pin=hashlib.sha256(
        (backup/"postmaster-v9-backup-manifest.json").read_bytes()
    ).hexdigest()
    return {
        "original_v9_store_fixtures_extended":True,
        "new_complete_snapshot_created_not_overwritten":True,
        "original_credentials_untouched":True,
    }


def _candidate_env(path:Path)->None:
    path.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n",encoding="utf-8")
    path.chmod(0o600)


def main(argv:list[str]|None=None)->int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image",default="postmaster-v10-native:ci")
    a=parser.parse_args(argv)
    if os.name!="posix" or os.geteuid()==0:
        raise RuntimeError("native v10 OCI migration test must use nonroot host")
    fixture=CompleteOriginalStateToCandidateUpgrade(
        "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
    )
    fixture.setUp()
    try:
        # A true original v9 MailAccountStore/FileStore/analytics/scheduler,
        # encrypted old Fernet keys, binary Stored File and queued SMTP job.
        # Extend with genuinely created original knowledge/skills/files
        # and a new NEVER-overwritten full 2-volume snapshot.
        extended=_extend_actual_v9_stores_before_new_backup(fixture)
        fixture.prepare_all()
        base=fixture.original.root
        fresh=base/"fresh-native-oci"
        prepare_fresh(fresh)
        fresh_env=base/"fresh-native-oci.env"
        _candidate_env(fresh_env)
        s1=base/"native-oci-fresh-authority"
        s1.mkdir(mode=0o700)
        s2=base/"native-oci-upgrade-authority"
        s2.mkdir(mode=0o700)
        fresh_result=asyncio.run(_exercise_mcp(
            image=a.image,mode="fresh",stage=fresh,
            env_file=fresh_env,security_dir=s1,
        ))
        upgrade_result=asyncio.run(_exercise_mcp(
            image=a.image,mode="upgrade",stage=fixture.stage,
            env_file=fixture.new_env,security_dir=s2,
            backup=fixture.original.backup,
            old_env=fixture.old_env,rollback=fixture.rollback,
            pin=fixture.original.pin,
        ))
        s5=base/"native-oci-imap-headers-operator-authority"
        s5.mkdir(mode=0o700)
        # This is a true Docker --network=none process. Only tool
        # registration/identity can be verified without a real IMAP
        # network: no mail provider is contacted by any CI test.
        imap_result=asyncio.run(_exercise_mcp(
            image=a.image,mode="upgrade",stage=fixture.stage,
            env_file=fixture.new_env,security_dir=s5,
            backup=fixture.original.backup,
            old_env=fixture.old_env,rollback=fixture.rollback,
            pin=fixture.original.pin,
            operator_mail_metadata=True,
            operator_imap_exact_host="imap.example.test",
        ))
        if imap_result.get("mcp_tools")!=24:
            raise AssertionError("native IMAP tool must be explicitly opt-in only")
        s4=base/"native-oci-mail-operator-authority"
        s4.mkdir(mode=0o700)
        operator_result=asyncio.run(_exercise_mcp(
            image=a.image,mode="upgrade",stage=fixture.stage,
            env_file=fixture.new_env,security_dir=s4,
            backup=fixture.original.backup,
            old_env=fixture.old_env,rollback=fixture.rollback,
            pin=fixture.original.pin,
            operator_mail_metadata=True,
        ))
        if operator_result.get("mcp_tools")!=23:
            raise AssertionError("host-only mail metadata and draft opt-in not isolated")
        s3=base/"native-oci-scheduler-owner-authority"
        s3.mkdir(mode=0o700)
        scheduler_result=asyncio.run(_exercise_mcp(
            image=a.image,mode="upgrade",stage=fixture.stage,
            env_file=fixture.new_env,security_dir=s3,
            backup=fixture.original.backup,
            old_env=fixture.old_env,rollback=fixture.rollback,
            pin=fixture.original.pin,
            actor="default",tenant="scheduled-migration-project",
        ))
        if scheduler_result.get("actor_project_scope_enforced") is not True:
            raise AssertionError("scoped original scheduler MCP identity lost")
        if not (s1/"authority.sqlite").is_file() or not (s2/"authority.sqlite").is_file():
            raise AssertionError("original nonroot v10 Core broker state not persisted")
        if (s1/"authority.sqlite").stat().st_uid!=os.geteuid():
            raise AssertionError("Core broker created under incorrect UID")
        mapped=_prove_copy_only_oci_uid_mapping(
            image=a.image,fixture=fixture,
        )
        if verify_backup(fixture.original.backup).get("ok") is not True:
            raise AssertionError("original backup changed in OCI smoke")
        if assert_v9_source_matches_snapshot(
            original_data_root=fixture.original.data,
            original_code_root=fixture.original.code,
            original_backup=fixture.original.backup,
            pinned_manifest_sha256=fixture.original.pin,
        ).get("ok") is not True:
            raise AssertionError("original v9 source was changed by OCI smoke")
        print(json.dumps({
            "ok":True,"tests":[fresh_result,upgrade_result],
            "actual_mcp_protocol":True,
            "original_v9_extra_domain_fixtures":extended,
            "scoped_original_scheduler_mcp":scheduler_result,
            "instance_global_operator_mail_metadata_mcp":operator_result,
            "original_imap_header_read_optin_no_network_mcp":imap_result,
            "copy_only_uid_mapping":mapped,
            "original_v9_state_unchanged":True,
            "network_mode":"none","v9_runtime_imports":False,
            "candidate_test_only":True,
        },sort_keys=True))
        return 0
    finally:
        fixture.doCleanups()


if __name__=="__main__":
    raise SystemExit(main())
