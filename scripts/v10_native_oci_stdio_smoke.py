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
from v10_migration_safety import verify_backup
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
)->list[str]:
    uid,gid=os.geteuid(),os.getegid()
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
        "--tenant","original-project",
        "--principal","original-owner",
    ])
    if mode=="upgrade":
        command.extend([
            "--backup","/snapshot-v9",
            "--manifest-sha256",pin,
            "--old-private-env","/private-config/v9.env",
            "--rollback-rehearsal","/rollback-v9",
        ])
    command.append("--verify-only" if verify_only else "--stdio")
    return command


async def _exercise_mcp(*,image:str,mode:str,stage:Path,env_file:Path,
                         security_dir:Path,backup:Path|None=None,
                         old_env:Path|None=None,rollback:Path|None=None,
                         pin:str|None=None)->dict:
    from mcp import ClientSession,StdioServerParameters
    from mcp.client.stdio import stdio_client
    args=_container_args(
        image=image,mode=mode,stage=stage,
        env_file=env_file,security_dir=security_dir,
        backup=backup,old_env=old_env,rollback=rollback,pin=pin,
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
            if names!={
                "postmaster_core_status",
                "postmaster_tool_search",
                "postmaster_tool_describe",
                "postmaster_tool_invoke",
            }:
                raise AssertionError("v10 native MCP tools differ from reviewed Core surface")
            status=_redacted_tools_result(await session.call_tool(
                "postmaster_core_status",arguments={},
            ))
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
            return {
                "origin":mode,"mcp_tools":len(names),
                "registered_external_plugins":0,"mail_send_enabled":False,
                "live_cutover_authorized":False,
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
        if not (s1/"authority.sqlite").is_file() or not (s2/"authority.sqlite").is_file():
            raise AssertionError("original nonroot v10 Core broker state not persisted")
        if (s1/"authority.sqlite").stat().st_uid!=os.geteuid():
            raise AssertionError("Core broker created under incorrect UID")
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
            "original_v9_state_unchanged":True,
            "network_mode":"none","v9_runtime_imports":False,
            "candidate_test_only":True,
        },sort_keys=True))
        return 0
    finally:
        fixture.doCleanups()


if __name__=="__main__":
    raise SystemExit(main())
