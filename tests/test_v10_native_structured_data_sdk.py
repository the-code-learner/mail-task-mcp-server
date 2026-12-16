"""Actual signed SDK/ASGI integration of the original 21 native operations.

Disposable original StructuredDataService, private file and real RS256
Access fixture. No live deployment, no legacy runtime singleton.
"""
from pathlib import Path
import sqlite3
import tempfile
import unittest

from postmaster.core_mcp_file_dispatch_v10 import CORE_FILE_TOOL_NAME
from postmaster.core_mcp_progressive_v10 import GATEWAY
from postmaster.core_mcp_structured_data_v10 import (
    NATIVE_NAMES,PrivateStructuredData,attach_native_structured_data_catalog,
    OrganizationSharedTableResolver,
)
from postmaster.structured_data_v980 import StructuredDataService
from test_v10_core_mcp_asgi_real_sdk import RealSDKCoreFileASGIAssemblyTests


class RealNativeStructuredDataSDKTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealSDKCoreFileASGIAssemblyTests.setUpClass()

    def setUp(self):
        f=RealSDKCoreFileASGIAssemblyTests("test_isolated_sdk_host_registers_one_schema_without_secret_fields")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path=Path(root.name)/"structured.db"
        original=StructuredDataService(self.path)
        original.create_table("old-b","old-p2","private_records",[{"name":"secret","type":"text"}])
        original.insert("old-b","old-p2","private_records",{"secret":"FOREIGN-PRIVATE-VALUE"})
        self.foreign=original._physical_name("old-b","old-p2","private_records")
        self.path.chmod(0o600)
        self.allowed=True
        self.effects=True
        self.lease=True
        self.calls=[]
        self.shared_resolver=None
        self.service=PrivateStructuredData(self.path,lease_by_host=lambda:self.lease,
                    explicit_private_development=True)
        def visible(identity,op):
            return self.allowed and identity.caller.principal_id==f.fixture.admin_principal
        def scope(identity,project,op,request):
            self.calls.append((project,op))
            if self.shared_resolver is not None:
                return self.shared_resolver(identity,project,op,request)
            if not self.allowed or project!="prj-approved" or identity.caller.principal_id!=f.fixture.admin_principal:
                return None
            if op in ("db_delete","db_rollback_migration") and request["kwargs"].get("confirm") and not self.effects:
                return None
            if request["kwargs"].get("memory_id") not in (None,"approved-memory"):
                return None
            if op=="db_link_memory" and request["args"][1]!="approved-memory":return None
            return ("old-a","old-p1")
        attach_native_structured_data_catalog(f.app,service=self.service,resolve_scope_by_host=scope,
                    visible_by_host=visible,explicit_development_opt_in=True)

    def test_all_21_native_operations_through_signed_progressive_sdk(self):
        f=self.f
        async def run(client):
            counter=1
            async def rpc(method,params=None,headers=None):
                nonlocal counter
                counter+=1
                r=await f.rpc(client,method,params,headers=f.headers if headers is None else headers,ident=counter)
                self.assertEqual(r.status_code,200,r.text[:400])
                return r.json()
            async def tool(name,args):
                row=(await rpc("tools/call",{"name":name,"arguments":args}))["result"]
                self.assertFalse(row.get("isError"),str(row)[:400])
                import json
                return row.get("structuredContent") or json.loads(next(c["text"] for c in row["content"] if c["type"]=="text"))
            names={t["name"] for t in (await rpc("tools/list"))["result"]["tools"]}
            self.assertEqual(names,GATEWAY|{CORE_FILE_TOOL_NAME})
            cat=await tool("postmaster_catalog",{})
            self.assertEqual(cat["total"],21)
            self.assertTrue(cat["complete"])
            by={o["operation_id"]:o for o in cat["operations"]}
            self.assertEqual(set(by),{"database."+n for n in NATIVE_NAMES})
            for item in by.values():
                self.assertNotIn("owner_id",item["input_schema"]["properties"])
                self.assertNotIn("actor",item["input_schema"]["properties"])
            found=await tool("postmaster_search",{"query":"dati strutturati","limit":30})
            self.assertEqual(found["total"],21)
            desc=await tool("postmaster_describe",{"operation_id":"database.db_query"})
            self.assertEqual(desc["schema_digest"],by["database.db_query"]["schema_digest"])
            executed=set()
            async def call(n,**kwargs):
                executed.add(n)
                row=await tool("postmaster_execute",{"operation_id":"database."+n,
                    "expected_schema_digest":by["database."+n]["schema_digest"],
                    "arguments":{"project_id":"prj-approved",**kwargs}})
                return row
            await call("db_status")
            await call("db_create_table",table="inventory",columns=[{"name":"name","type":"text","unique":True},{"name":"amount","type":"integer"}])
            await call("db_alter_table",table="inventory",action="add_column",column={"name":"note","type":"text"})
            await call("db_describe_project")
            await call("db_describe_table",table="inventory")
            row=await call("db_insert",table="inventory",values={"name":"first","amount":7})
            rid=row["row_id"]
            await call("db_import",table="inventory",content='[{"name":"second","amount":8}]')
            await call("db_upsert",table="inventory",rows=[{"name":"second","amount":9}],conflict_columns=["name"])
            await call("db_update",table="inventory",filters={"name":"second"},values={"amount":10})
            out=await call("db_query",table="inventory")
            self.assertEqual(out["count"],2)
            await call("db_query_sql_readonly",sql="SELECT count(*) AS n FROM inventory")
            await call("db_create_index",table="inventory",index_name="idx_note",columns=["note"])
            await call("db_create_view",name="inventory_view",query={"table":"inventory"})
            m=await call("db_create_migration",title="index",operations=[{"action":"create_index","table":"inventory","index_name":"idx_amount","columns":["amount"]}])
            await call("db_list_migrations")
            preview=await call("db_rollback_migration",migration_id=m["migration_id"])
            self.assertTrue(preview["approval_required"])
            await call("db_rollback_migration",migration_id=m["migration_id"],confirm=True)
            await call("db_set_override",table="inventory",row_key=rid,field_name="amount",value=17)
            await call("db_link_memory",table="inventory",memory_id="approved-memory",row_key=rid)
            await call("db_audit_log")
            audit=await call("db_audit_log",operation="row.insert",table="inventory")
            self.assertTrue(audit["events"])
            self.assertTrue(all(e["operation"]=="row.insert" for e in audit["events"]))
            await call("db_export",table="inventory")
            await call("db_delete",table="inventory",filters={"name":"second"},confirm=True)
            self.assertEqual(executed,set(NATIVE_NAMES))
            self.assertEqual((await call("db_query",table="inventory"))["count"],1)

            async def refused(n,args,headers=None):
                result=await rpc("tools/call",{"name":"postmaster_execute","arguments":{
                    "operation_id":"database."+n,"expected_schema_digest":by["database."+n]["schema_digest"],
                    "arguments":args}},headers=headers)
                self.assertNotIn("FOREIGN-PRIVATE-VALUE",str(result))
                self.assertTrue(result.get("error") or result.get("result",{}).get("isError"),str(result)[:350])
            await refused("db_query",{"project_id":"foreign","table":"private_records"})
            await refused("db_query",{"project_id":"prj-approved","table":"inventory","owner_id":"old-b"})
            await refused("db_query_sql_readonly",{"project_id":"prj-approved",
                "sql":'SELECT * FROM inventory, "'+self.foreign+'"'})
            await refused("db_insert",{"project_id":"prj-approved","table":"inventory","values":{"name":"bad"},"actor":"forged"})
            self.effects=False
            await refused("db_delete",{"project_id":"prj-approved","table":"inventory","filters":{"name":"first"},"confirm":True})
            hidden=await rpc("tools/call",{"name":"db_query","arguments":{"project_id":"prj-approved","table":"inventory"}})
            self.assertTrue(hidden.get("error") or hidden.get("result",{}).get("isError"))
            other={**f.headers,"Cf-Access-Jwt-Assertion":f.fixture.sign(subject="person-2")}
            await refused("db_query",{"project_id":"prj-approved","table":"inventory"},headers=other)
            self.allowed=False
            await refused("db_query",{"project_id":"prj-approved","table":"inventory"})
        f.run_http(run)
        with sqlite3.connect(self.path) as db:
            actors={r[0] for r in db.execute("SELECT actor FROM sd_audit WHERE owner_id='old-a'")}
            self.assertEqual(actors,{f.fixture.admin_principal})
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sd_tables WHERE owner_id='old-a'").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT secret FROM "+self.foreign).fetchone()[0],"FOREIGN-PRIVATE-VALUE")

    def test_exact_native_table_shared_between_projects_without_namespace_grant(self):
        from postmaster.core_v10_project_organization import ProjectOrganization,preview_legacy_organization
        from contextlib import closing
        # The real original native service supplies table IDs and data.
        original=StructuredDataService(self.path)
        original.create_table("old-a","old-p1","shared",[{"name":"amount","type":"integer"}])
        row=original.insert("old-a","old-p1","shared",{"amount":7})
        original.create_table("old-a","old-p1","sibling",[{"name":"secret","type":"text"}])
        original.insert("old-a","old-p1","sibling",{"secret":"SIBLING-PRIVATE"})
        with closing(sqlite3.connect(self.path)) as db:
            table_id=db.execute("SELECT id FROM sd_tables WHERE logical_name='shared'").fetchone()[0]
            sibling_id=db.execute("SELECT id FROM sd_tables WHERE logical_name='sibling'").fetchone()[0]
        s,k,f,target=[sqlite3.connect(":memory:",check_same_thread=False) for _ in range(4)]
        for db in (s,k,f,target):self.addCleanup(db.close)
        s.executescript("""
            CREATE TABLE owners(id TEXT PRIMARY KEY,display_name TEXT);
            INSERT INTO owners VALUES('old-a','A'),('old-b','B');
            CREATE TABLE projects(id TEXT PRIMARY KEY,owner_id TEXT,name TEXT,description TEXT,active INTEGER);
            INSERT INTO projects VALUES('old-p1','old-a','First','',1),('old-p2','old-b','Second','',1);
            CREATE TABLE jobs(id TEXT PRIMARY KEY,owner_id TEXT,project_id TEXT);
        """)
        k.executescript("""
            CREATE TABLE knowledge_items(id TEXT PRIMARY KEY,kind TEXT,owner_id TEXT,project_id TEXT);
            CREATE TABLE knowledge_item_scopes(item_id TEXT,owner_id TEXT,project_id TEXT,is_primary INTEGER);
        """)
        f.execute("CREATE TABLE stored_files(id TEXT PRIMARY KEY,owner_id TEXT,project_id TEXT)")
        s.backup(target)
        target.execute("PRAGMA foreign_keys=ON")
        target.execute("PRAGMA synchronous=FULL")
        for db in (s,k,f):db.execute("PRAGMA query_only=ON")
        with closing(sqlite3.connect(self.path)) as source:
            source.execute("PRAGMA query_only=ON")
            plan=preview_legacy_organization(scheduler=s,knowledge=k,files=f,structured_data=source)
        org=ProjectOrganization(target,authorize_by_host=lambda *a:True,explicit_private_development=True)
        org.stage(plan,expected_plan_sha256=plan["plan_sha256"])
        state=org.snapshot()
        ids={p["name"]:p["id"] for p in state["projects"]}
        first,second=ids["First"],ids["Second"]
        org.set_resource_projects(kind="database",resource_id=table_id,
            project_ids=[first,second],expected_revision=state["revision"])
        # Deliberately associate a sibling too, but do not grant it.
        org.set_resource_projects(kind="database",resource_id=sibling_id,
            project_ids=[first,second],expected_revision=org.snapshot()["revision"])
        self.shared_resolver=OrganizationSharedTableResolver(organization=org,service=self.service,
            authorize_resource_by_host=lambda identity,p,t,op,request:
                self.allowed and identity.caller.principal_id==self.f.fixture.admin_principal
                and t==table_id and op in ("db_query","db_update","db_export","db_describe_table"))
        fixture=self.f
        async def run(client):
            import json
            async def tool(name,arguments):
                r=await fixture.rpc(client,"tools/call",{"name":name,"arguments":arguments},headers=fixture.headers)
                self.assertEqual(r.status_code,200)
                return r.json()["result"]
            def decode(r):
                self.assertFalse(r.get("isError"),str(r)[:300])
                return r.get("structuredContent") or json.loads(next(c["text"] for c in r["content"] if c["type"]=="text"))
            by={x["operation_id"]:x for x in decode(await tool("postmaster_catalog",{}))["operations"]}
            async def call(n,p,**arguments):
                return await tool("postmaster_execute",{"operation_id":"database."+n,
                    "expected_schema_digest":by["database."+n]["schema_digest"],
                    "arguments":{"project_id":p,**arguments}})
            a=decode(await call("db_query",first,table=table_id))
            self.assertEqual(a["table_id"],table_id)
            self.assertEqual(a["rows"][0]["amount"],7)
            decode(await call("db_update",second,table=table_id,filters={"_row_id":row["row_id"]},values={"amount":19}))
            b=decode(await call("db_query",first,table=table_id))
            self.assertEqual(b["rows"][0]["amount"],19)
            self.assertEqual(b["rows"][0]["_row_id"],row["row_id"])
            self.assertIn("19",decode(await call("db_export",second,table=table_id))["content"])
            for n,p,args in (
                ("db_query",second,{"table":sibling_id}),
                ("db_query",first,{"table":"sibling"}),
                ("db_query_sql_readonly",second,{"sql":"SELECT * FROM shared"}),
                ("db_query",second,{"table":table_id,"joins":[{"table":"sibling"}],"columns":["shared.amount"]}),
                ("db_describe_project",second,{}),
            ):
                denied=await call(n,p,**args)
                self.assertTrue(denied.get("isError"),str(denied)[:300])
                self.assertNotIn("SIBLING-PRIVATE",str(denied))
            org.set_resource_projects(kind="database",resource_id=table_id,
                project_ids=[first],expected_revision=org.snapshot()["revision"])
            self.assertTrue((await call("db_query",second,table=table_id)).get("isError"))
            self.assertEqual(decode(await call("db_query",first,table=table_id))["rows"][0]["amount"],19)
        fixture.run_http(run)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sd_tables WHERE id=?",(table_id,)).fetchone()[0],1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM "+original._physical_name("old-a","old-p1","shared")).fetchone()[0],1)


class VerifiedBackupNativeSDKTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        RealSDKCoreFileASGIAssemblyTests.setUpClass()

    def test_verified_original_v9_backup_to_signed_sdk_private_write_and_lease_revocation(self):
        import json
        import os
        from contextlib import closing
        import test_v10_original_db_secret_inventory_gate as original_fixture
        from v10_external_config_audit import read_private_env_values
        from v10_original_structured_data_private_runtime import open_verified_original_structured_data_private
        from postmaster.core_mcp_structured_data_v10 import NativeStructuredDataDenied
        if os.geteuid()==0:self.fail("real original backup test requires nonroot")
        source=original_fixture.CompleteOriginalDBAndKeySentinelTests(
            "test_native_structured_data_real_backup_stage_and_restore")
        source.setUp()
        self.addCleanup(source.doCleanups)
        old_db=source.data/"structured-data-v980.db"
        original=StructuredDataService(old_db)
        original.create_table("user-a","project-a","inventory",[{"name":"amount","type":"integer"}])
        row=original.insert("user-a","project-a","inventory",{"amount":7})
        old_db.chmod(0o600)
        source.repin()
        before=source.structured_audit()
        root=source.root/"private-structured-data-runtime"
        root.mkdir(mode=0o700)
        f=RealSDKCoreFileASGIAssemblyTests("test_isolated_sdk_host_registers_one_schema_without_secret_fields")
        f.setUp()
        self.addCleanup(f.doCleanups)
        lease=True
        parameters=dict(backup=source.backup,stage=source.stage,expected_manifest_sha256=source.pin,
            old_environment=read_private_env_values(source.original_env),
            candidate_environment=read_private_env_values(source.candidate_env),
            private_root=root,lease_by_host=lambda:lease,explicit_development_opt_in=True)
        with open_verified_original_structured_data_private(**parameters) as (service,receipt):
            self.assertEqual(receipt["initial_physical_sha256"],before["physical_sha256"])
            self.assertTrue(receipt["private_copy_initial_parity_verified"])
            self.assertTrue(receipt["same_verified_stage_fd_used_for_private_copy"])
            self.assertTrue(receipt["source_mount_rechecked_during_private_lease"])
            self.assertFalse(receipt["signed_generation_integrated"])
            self.assertNotEqual(service.path.stat().st_ino,(source.stage/"data"/old_db.name).stat().st_ino)
            attach_native_structured_data_catalog(f.app,service=service,
                resolve_scope_by_host=lambda identity,p,op,request:("user-a","project-a")
                    if p=="prj-approved" and identity.caller.principal_id==f.fixture.admin_principal
                    and op in ("db_query","db_update") else None,
                visible_by_host=lambda identity,op:identity.caller.principal_id==f.fixture.admin_principal
                    and op in ("db_query","db_update"),
                explicit_development_opt_in=True)
            async def run(client):
                async def tool(name,args):
                    response=await f.rpc(client,"tools/call",{"name":name,"arguments":args},headers=f.headers)
                    self.assertEqual(response.status_code,200)
                    return response.json()["result"]
                def decode(result):
                    self.assertFalse(result.get("isError"),str(result)[:300])
                    return result.get("structuredContent") or json.loads(next(
                        c["text"] for c in result["content"] if c["type"]=="text"))
                cat=decode(await tool("postmaster_catalog",{}))
                self.assertEqual(cat["total"],2)
                ops={x["operation_id"]:x for x in cat["operations"]}
                async def call(op,**args):
                    name="database."+op
                    return await tool("postmaster_execute",{"operation_id":name,
                        "expected_schema_digest":ops[name]["schema_digest"],
                        "arguments":{"project_id":"prj-approved","table":"inventory",**args}})
                self.assertEqual(decode(await call("db_query"))["rows"][0]["amount"],7)
                decode(await call("db_update",filters={"_row_id":row["row_id"]},values={"amount":29}))
                after=decode(await call("db_query"))["rows"][0]
                self.assertEqual((after["_row_id"],after["amount"]),(row["row_id"],29))
                nonlocal lease
                lease=False
                self.assertTrue((await call("db_query")).get("isError"))
            f.run_http(run)
        lease=True
        with self.assertRaises(NativeStructuredDataDenied):service._pin()
        self.assertEqual(source.structured_audit(),before)
        self.assertEqual(original.query("user-a","project-a","inventory")["rows"][0]["amount"],7)
        with closing(sqlite3.connect(root/"structured-data.db")) as db:
            physical=db.execute("SELECT physical_name FROM sd_tables WHERE logical_name='inventory'").fetchone()[0]
            self.assertEqual(db.execute("SELECT amount FROM "+physical).fetchone()[0],29)
            self.assertIn(f.fixture.admin_principal,{r[0] for r in db.execute("SELECT actor FROM sd_audit")})
        # A previous copy is not an implicit authorization to restart.
        with self.assertRaises(Exception):
            with open_verified_original_structured_data_private(**parameters):
                self.fail("unexpected reuse of private root")


if __name__=="__main__":
    unittest.main()
