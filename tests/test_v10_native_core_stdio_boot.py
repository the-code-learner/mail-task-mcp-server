"""Native OSS v10 standalone Core: real original state and actual MCP SDK.

No v9 server imports, no v9 mail action, no plugin execution, no HTTP
listener, no production data or live Portainer access.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"scripts"))
sys.path.insert(0,str(ROOT/"tests"))

from postmaster.v10_core_standalone import (
    NativeV10Core,NativeV10CoreSettings,NativeV10CoreDenied,
)
from postmaster.plugin_tool_catalog_v10 import (
    TrustedCaller,VerifiedArtifact,CatalogDenied,
)
from test_v10_full_real_app_upgrade_pipeline import (
    CompleteOriginalStateToCandidateUpgrade,
)
from v10_state_transition import prepare_fresh
from v10_candidate_stager import prepare_candidate_by_host


@unittest.skipIf(not hasattr(os,"geteuid") or os.geteuid()==0,
                 "real original v9 migration and broker must use nonroot CI UID")
class NativeV10CoreStdioBootTests(unittest.TestCase):
    def setUp(self):
        fixture=CompleteOriginalStateToCandidateUpgrade(
            "test_complete_real_app_snapshot_staging_config_and_rollback_gate"
        )
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture=fixture
        self.root=fixture.original.root
        self.security_dir=self.root/"private-native-v10-core"
        self.security_dir.mkdir(mode=0o700)
        self.db=self.security_dir/"broker.sqlite"
        self.caller=TrustedCaller("original-owner","original-project")

    def upgrade_settings(self,**changes):
        self.fixture.prepare_all()
        opts=dict(
            mode="upgrade",staged=self.fixture.stage,
            candidate_environment=self.fixture.new_env,
            original_backup=self.fixture.original.backup,
            original_environment=self.fixture.old_env,
            rollback_rehearsal=self.fixture.rollback,
            pinned_manifest_sha256=self.fixture.original.pin,
            broker_db=self.db,runtime_uid=os.geteuid(),
            tenant_id=self.caller.tenant_id,
            principal_id=self.caller.principal_id,
        )
        opts.update(changes)
        return NativeV10CoreSettings(**opts)

    def fresh_settings(self,**changes):
        root=self.root/"native-fresh-v10"
        prepare_fresh(root)
        e=self.root/"native-fresh.env"
        e.write_text("TZ=Europe/Rome\nENABLE_SEND=false\n")
        e.chmod(0o600)
        opts=dict(
            mode="fresh",staged=root,candidate_environment=e,
            broker_db=self.db,runtime_uid=os.geteuid(),
            tenant_id=self.caller.tenant_id,
            principal_id=self.caller.principal_id,
        )
        opts.update(changes)
        return NativeV10CoreSettings(**opts)

    def test_real_v9_upgrade_starts_independent_v10_core_broker(self):
        settings=self.upgrade_settings()
        core=NativeV10Core(settings=settings)
        status=core.status()
        self.assertEqual(status["installation_origin"],"prior-version-upgrade")
        self.assertEqual(status["preserved_email_jobs"],1)
        self.assertFalse(status["mail_send_enabled"])
        self.assertFalse(status["live_cutover_authorized"])
        self.assertTrue(status["original_v9_rollback_verified"])
        self.assertEqual(core.catalog.search(self.caller)["results"],[])
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode)&0o077,0)
        self.assertNotEqual(self.db,self.fixture.stage/"data"/"files.db")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM v10_plugin_installations"
            ).fetchone()[0],0)
        # Reboot re-opens same durable original broker state, never
        # reinitializes v9 account/file/tracking DBs.
        again=NativeV10Core(settings=settings)
        self.assertEqual(again.status()["installation_origin"],
                         "prior-version-upgrade")

    def test_fresh_core_boot_never_creates_original_v9_stores(self):
        settings=self.fresh_settings()
        core=NativeV10Core(settings=settings)
        self.assertEqual(core.status()["installation_origin"],"fresh")
        self.assertEqual(core.status()["preserved_email_jobs"],0)
        self.assertFalse((settings.staged/"data"/"mail_accounts.db").exists())
        self.assertTrue(self.db.is_file())
        self.assertFalse(core.status()["mcp_network_listener"])

    def test_native_untouched_full_and_explicit_compact_sdk_tool_exposure(self):
        settings=self.fresh_settings()
        full=NativeV10Core(settings=settings)
        full_tools=asyncio.run(full.build_mcp().list_tools())
        self.assertGreaterEqual(len(full_tools),10)
        self.assertEqual(full.status()["mcp_tool_exposure"],"full")
        compact=NativeV10Core(settings=NativeV10CoreSettings(
            **{**settings.__dict__,"mcp_tool_exposure":"compact"}
        ))
        app=compact.build_mcp()
        names={tool.name for tool in asyncio.run(app.list_tools())}
        self.assertEqual(names,{
            "postmaster_core_status","postmaster_compact_find",
            "postmaster_compact_describe","postmaster_compact_invoke",
        })
        self.assertEqual(compact.status()["mcp_tool_exposure"],"compact")
        self.assertFalse(compact.status()["live_cutover_authorized"])
        # The original native Core commands are STILL callable by name,
        # but their normal original permissions are NOT changed.
        old=asyncio.run(app.call_tool("postmaster_core_status",{}))
        self.assertFalse(old.structured_content["mail_send_enabled"])
        discover=asyncio.run(app.call_tool(
            "postmaster_compact_find",{"query":"files", "limit":8},
        ))
        self.assertFalse(discover.is_error,[
            x.text for x in discover.content if getattr(x,"type","")=="text"
        ])
        # MCP SDK 2.x can represent plain-dict tool output as JSON text
        # rather than structured_content, depending on registration shape.
        page=discover.structured_content or json.loads(next(
            x.text for x in discover.content if getattr(x,"type","")=="text"
        ))
        self.assertIn("postmaster_files_list",[
            x["name"] for x in page["results"]
        ])
        result=asyncio.run(app.call_tool(
            "postmaster_compact_describe",{"name":"postmaster_files_list"},
        ))
        self.assertFalse(result.is_error)
        described=result.structured_content or json.loads(next(
            x.text for x in result.content if getattr(x,"type","")=="text"
        ))
        self.assertIn("input_schema",described)
        self.assertIn("schema_digest",described)

    def test_unknown_native_tool_mode_fails_before_creating_core_database(self):
        settings=self.fresh_settings(mcp_tool_exposure="unsupported")
        with self.assertRaises(NativeV10CoreDenied):
            NativeV10Core(settings=settings)
        self.assertFalse(self.db.exists())

    def test_incorrect_runtime_uid_fails_before_creating_broker(self):
        settings=self.fresh_settings(runtime_uid=os.geteuid()+20)
        with self.assertRaises(NativeV10CoreDenied):
            NativeV10Core(settings=settings)
        self.assertFalse(self.db.exists())

    def test_missing_original_rollback_blocks_broker_initialization(self):
        settings=self.upgrade_settings()
        (self.fixture.rollback/"data"/"mail_accounts.key").unlink()
        with self.assertRaises(PermissionError):
            NativeV10Core(settings=settings)
        self.assertFalse(self.db.exists())

    def test_store_db_cannot_be_original_user_file_database_or_symlink(self):
        settings=self.upgrade_settings()
        for bad in (
            self.fixture.stage/"data"/"files.db",
            self.fixture.stage/"data"/"scheduler.db",
            self.fixture.original.backup/"data"/"mail_accounts.db",
        ):
            with self.subTest(path=bad):
                with self.assertRaises(NativeV10CoreDenied):
                    NativeV10Core(settings=NativeV10CoreSettings(
                        **{**settings.__dict__,"broker_db":bad}
                    ))
        path=self.security_dir/"alias.sqlite"
        path.symlink_to(self.fixture.stage/"data"/"files.db")
        with self.assertRaises(NativeV10CoreDenied):
            NativeV10Core(settings=NativeV10CoreSettings(
                **{**settings.__dict__,"broker_db":path}
            ))

    def test_insecure_world_readable_broker_directory_is_denied(self):
        settings=self.fresh_settings()
        self.security_dir.chmod(0o755)
        with self.assertRaises(NativeV10CoreDenied):
            NativeV10Core(settings=settings)
        self.assertFalse(self.db.exists())

    def test_invalid_fresh_origin_cannot_inherit_upgrade_snapshot(self):
        s=self.fresh_settings(original_backup=self.fixture.original.backup)
        with self.assertRaises(NativeV10CoreDenied):
            NativeV10Core(settings=s)
        self.assertFalse(self.db.exists())

    def test_native_mcp_never_activates_plugins_even_with_fake_registered_metadata(self):
        core=NativeV10Core(settings=self.fresh_settings())
        artifact=VerifiedArtifact(
            "com.postmaster.files","inst_example123","a"*64
        )
        from postmaster.plugin_tool_catalog_v10 import ToolDeclaration
        core.catalog.register(artifact,[ToolDeclaration(
            "read","Test read","Host-only fixture read",
            {"type":"object","properties":{},"additionalProperties":False},
        )],tenant_id=self.caller.tenant_id)
        # No durable verified installation => metadata invisible.
        self.assertEqual(core.catalog.search(self.caller)["results"],[])
        core.authority.activate_installation_by_host(
            artifact,tenant_id=self.caller.tenant_id,generation=1,
            authorized_actor=self.caller.principal_id,user_confirmed=True,
        )
        # Even if the host deliberately inserted an active identity in
        # test-only Core state, no plugin Runner/executor is enabled.
        # A trusted Core host test can deliberately install an artifact
        # and register corresponding metadata. Discovery is allowed, but
        # the native preview's invoke callback is ALWAYS disabled.
        visible=core.catalog.search(self.caller)["results"]
        self.assertEqual(len(visible),1)
        self.assertFalse(core.status()["untrusted_plugin_execution_enabled"])
        description=core.catalog.describe(self.caller,visible[0]["tool_id"])
        with self.assertRaises(CatalogDenied):
            asyncio.run(core.catalog.invoke(
                self.caller,visible[0]["tool_id"],{},
                description["schema_digest"],
            ))

    def test_real_native_stdio_compact_discovery_schema_and_original_handler(self):
        from mcp import ClientSession,StdioServerParameters
        from mcp.client.stdio import stdio_client
        settings=self.fresh_settings()
        params=StdioServerParameters(
            command=sys.executable,
            args=[
                "-m","postmaster.v10_core_standalone",
                "--fresh","--stage",str(settings.staged),
                "--candidate-env",str(settings.candidate_environment),
                "--broker-db",str(settings.broker_db),
                "--runtime-uid",str(settings.runtime_uid),
                "--tenant",settings.tenant_id,
                "--principal",settings.principal_id,
                "--compact-tools","--stdio",
            ],
            env={
                "PATH":os.environ.get("PATH","/usr/bin:/bin"),
                "PYTHONPATH":str(ROOT/"src"),
                "PYTHONDONTWRITEBYTECODE":"1",
            },
        )

        def decode(result):
            self.assertFalse(result.is_error,[
                x.text for x in result.content if getattr(x,"type","")=="text"
            ])
            if result.structured_content is not None:
                return result.structured_content
            return json.loads(next(
                x.text for x in result.content if getattr(x,"type","")=="text"
            ))

        async def exercise():
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    tools=await session.list_tools()
                    self.assertEqual({x.name for x in tools.tools},{
                        "postmaster_core_status",
                        "postmaster_compact_find",
                        "postmaster_compact_describe",
                        "postmaster_compact_invoke",
                    })
                    found=decode(await session.call_tool(
                        "postmaster_compact_find",
                        arguments={"query":"files","limit":8},
                    ))
                    self.assertIn("postmaster_files_list",[
                        x["name"] for x in found["results"]
                    ])
                    schema=decode(await session.call_tool(
                        "postmaster_compact_describe",
                        arguments={"name":"postmaster_files_list"},
                    ))
                    self.assertEqual(schema["name"],"postmaster_files_list")
                    got=decode(await session.call_tool(
                        "postmaster_compact_invoke",
                        arguments={
                            "name":"postmaster_files_list",
                            "arguments":{"limit":5,"offset":0},
                            "expected_schema_digest":schema["schema_digest"],
                        },
                    ))
                    self.assertIsInstance(got,dict)
                    self.assertFalse(got.get("smtp_send_possible",False))
                    # Original Core service is still callable by its old
                    # exact ID, even though no longer in tools/list.
                    direct=decode(await session.call_tool(
                        "postmaster_files_list",
                        arguments={"limit":5,"offset":0},
                    ))
                    self.assertEqual(got,direct)
                    # Disabled mail mutation cannot be inferred merely
                    # because a compact gateway is exposed.
                    denied=await session.call_tool(
                        "postmaster_compact_describe",
                        arguments={"name":"postmaster_mail_draft_create"},
                    )
                    self.assertTrue(denied.is_error)
                    status=decode(await session.call_tool(
                        "postmaster_core_status",arguments={},
                    ))
                    self.assertEqual(status["mcp_tool_exposure"],"compact")
                    self.assertFalse(status["mail_send_enabled"])
                    self.assertFalse(status["live_cutover_authorized"])
        asyncio.run(exercise())

    def test_actual_mcp_sdk_stdio_initializes_lists_and_calls_safe_core_tools(self):
        from mcp import ClientSession,StdioServerParameters
        from mcp.client.stdio import stdio_client
        settings=self.fresh_settings()
        root=str(ROOT/"src")
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),
             "PYTHONPATH":root,
             "PYTHONDONTWRITEBYTECODE":"1"}
        args=[
            "-m","postmaster.v10_core_standalone","--fresh",
            "--stage",str(settings.staged),
            "--candidate-env",str(settings.candidate_environment),
            "--broker-db",str(settings.broker_db),
            "--runtime-uid",str(settings.runtime_uid),
            "--tenant",settings.tenant_id,
            "--principal",settings.principal_id,"--stdio",
        ]
        async def run():
            params=StdioServerParameters(
                command=sys.executable,args=args,env=env,
            )
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    tools=await session.list_tools()
                    names={t.name for t in tools.tools}
                    self.assertEqual(names,{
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
                    })
                    result=await session.call_tool(
                        "postmaster_core_status",arguments={}
                    )
                    self.assertFalse(result.is_error)
                    raw=[x.text for x in result.content
                         if getattr(x,"type","")=="text"]
                    self.assertTrue(raw)
                    info=json.loads(raw[0])
                    self.assertEqual(info["installation_origin"],"fresh")
                    self.assertFalse(info["mail_send_enabled"])
                    search=await session.call_tool(
                        "postmaster_tool_search",arguments={}
                    )
                    self.assertFalse(search.is_error)
                    filtered=json.loads(next(
                        x.text for x in search.content
                        if getattr(x,"type","")=="text"
                    ))
                    self.assertEqual(filtered["results"],[])
                    denied=await session.call_tool(
                        "postmaster_tool_invoke",
                        arguments={"tool_id":"inst_nonexistent123:read",
                                   "arguments":{},
                                   "expected_schema_digest":"a"*64}
                    )
                    self.assertTrue(denied.is_error)
        asyncio.run(run())
        self.assertTrue(self.db.exists())

    def test_no_v9_server_mail_or_runtime_modules_imported(self):
        core=NativeV10Core(settings=self.fresh_settings())
        self.assertFalse(core.status()["mail_send_enabled"])
        self.assertNotIn("postmaster.server",sys.modules)
        self.assertNotIn("postmaster.runtime",sys.modules)


if __name__=="__main__":
    unittest.main()
