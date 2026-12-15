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
        self.service=PrivateStructuredData(self.path,lease_by_host=lambda:self.lease,
                    explicit_private_development=True)
        def visible(identity,op):
            return self.allowed and identity.caller.principal_id==f.fixture.admin_principal
        def scope(identity,project,op,request):
            self.calls.append((project,op))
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


if __name__=="__main__":
    unittest.main()
