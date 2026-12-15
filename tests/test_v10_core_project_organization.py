"""SQLite organization transactions with original v9 column shapes.

No live runtime, source data, network, or authorization claim.
"""
import sqlite3
import unittest

from postmaster.core_v10_project_organization import (
    OrganizationDenied,ProjectOrganization,preview_legacy_organization,
)


class ProjectOrganizationTests(unittest.TestCase):
    def setUp(self):
        self.s=sqlite3.connect(":memory:")
        self.k=sqlite3.connect(":memory:")
        self.f=sqlite3.connect(":memory:")
        for db in (self.s,self.k,self.f):
            self.addCleanup(db.close)
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
        # Composite PK here deliberately exercises imported old-project ID
        # collisions across owners even though original v9 normally uses
        # a globally unique projects.id column.
        self.s.executescript("""
            CREATE TABLE owners(id TEXT PRIMARY KEY,display_name TEXT);
            CREATE TABLE projects(id TEXT,owner_id TEXT,name TEXT,description TEXT,active INTEGER,PRIMARY KEY(owner_id,id));
            CREATE TABLE jobs(id TEXT PRIMARY KEY,owner_id TEXT,project_id TEXT,status TEXT);
            INSERT INTO owners VALUES('old-a','A'),('old-b','B');
            INSERT INTO projects VALUES('same','old-a','First','',1),('same','old-b','Second','',1);
            INSERT INTO jobs VALUES('task1','old-a','same','held');
        """)
        self.k.executescript("""
            CREATE TABLE knowledge_items(id TEXT PRIMARY KEY,kind TEXT,owner_id TEXT,project_id TEXT,content TEXT);
            CREATE TABLE knowledge_item_scopes(item_id TEXT,owner_id TEXT,project_id TEXT,is_primary INTEGER);
            INSERT INTO knowledge_items VALUES('mem1','memory','old-a','same','original'),('skill1','skill','old-b',NULL,'skill');
            INSERT INTO knowledge_item_scopes VALUES('mem1','old-a','same',1),('mem1','old-b','same',0),('skill1','old-b','',1);
        """)
        self.f.executescript("""
            CREATE TABLE stored_files(id TEXT PRIMARY KEY,owner_id TEXT,project_id TEXT,sha256 TEXT);
            INSERT INTO stored_files VALUES('file1','old-a','same','original-hash'),('file2','old-b',NULL,'second-hash');
        """)
        self.target=sqlite3.connect(":memory:")
        self.addCleanup(self.target.close)
        self.s.backup(self.target)
        self.target.execute("PRAGMA foreign_keys=ON")
        self.target.execute("PRAGMA synchronous=FULL")
        for db in (self.s,self.k,self.f):db.execute("PRAGMA query_only=ON")
        self.allowed=True
        self.events=[]
        self.org=ProjectOrganization(self.target,authorize_by_host=self.authorize,explicit_private_development=True)

    def authorize(self,op,scope):
        self.events.append((op,scope))
        return self.allowed

    def preview(self):
        return preview_legacy_organization(scheduler=self.s,knowledge=self.k,files=self.f)

    def stage(self):
        plan=self.preview()
        return self.org.stage(plan,expected_plan_sha256=plan["plan_sha256"])

    def ids(self):
        return {p["name"]:p["id"] for p in self.org.snapshot()["projects"]}

    def rev(self):
        return self.org.snapshot()["revision"]

    def test_lossless_preview_collisions_shared_scopes_unassigned(self):
        a=self.preview();b=self.preview()
        self.assertEqual(a,b)
        self.assertEqual(len(a["projects"]),2)
        self.assertEqual(len({p["id"] for p in a["projects"]}),2)
        self.assertEqual(len(a["resources"]),5)
        self.assertEqual(len([r for r in a["associations"] if r["resource_id"]=="mem1"]),2)
        self.assertEqual(len([r for r in a["legacy_scopes"] if r["resource_id"]=="mem1"]),3)
        self.assertEqual(a["unresolved"],[])
        self.assertFalse(a["full_migration_verified"])
        self.assertEqual(self.k.execute("SELECT content FROM knowledge_items WHERE id='mem1'").fetchone()[0],"original")

    def test_shared_resource_filters_tag_and_unlink_without_duplicate_jobs(self):
        state=self.stage();self.assertEqual(state["revision"],0)
        ids=self.ids();a,b=ids["First"],ids["Second"]
        for p in (a,b):
            self.assertEqual(self.org.list_resources(kind="memory",project_id=p)["resource_ids"],["mem1"])
        tag=self.org.create_tag(name="Development",expected_revision=self.rev())
        for p in (a,b):
            self.org.set_project_tags(project_id=p,tag_ids=[tag],expected_revision=self.rev())
        self.assertEqual(self.org.list_resources(kind="memory",tag_id=tag)["resource_ids"],["mem1"])
        self.org.set_resource_projects(kind="task",resource_id="task1",project_ids=[a,b],expected_revision=self.rev())
        self.assertEqual(self.org.list_resources(kind="task",tag_id=tag)["resource_ids"],["task1"])
        self.assertEqual(self.target.execute("SELECT id,status FROM jobs").fetchall(),[("task1","held")])
        self.org.set_resource_projects(kind="memory",resource_id="mem1",project_ids=[b],expected_revision=self.rev())
        self.assertEqual(self.org.list_resources(kind="memory",project_id=a)["resource_ids"],[])
        self.assertEqual(self.org.list_resources(kind="memory",project_id=b)["resource_ids"],["mem1"])
        self.assertEqual(self.org.list_resources(kind="file",unassigned=True)["resource_ids"],["file2"])
        self.org.delete_project(project_id=b,expected_revision=self.rev())
        self.assertEqual(self.org.list_resources(kind="memory",unassigned=True)["resource_ids"],["mem1"])
        self.assertEqual(self.org.list_resources(kind="task",project_id=a)["resource_ids"],["task1"])
        self.assertEqual(self.target.execute("SELECT COUNT(*) FROM v10_org_legacy_projects").fetchone()[0],2)
        self.assertEqual(self.target.execute("SELECT COUNT(*) FROM jobs").fetchone()[0],1)

    def test_fenced_revision_unknown_refs_and_rollback(self):
        self.stage();ids=self.ids();a=ids["First"]
        rev=self.rev()
        for bad in (["missing"],[a,a]):
            with self.assertRaises(OrganizationDenied):
                self.org.set_resource_projects(kind="memory",resource_id="mem1",project_ids=bad,expected_revision=rev)
        with self.assertRaises(OrganizationDenied):
            self.org.set_resource_projects(kind="memory",resource_id="forged",project_ids=[a],expected_revision=rev)
        self.assertEqual(self.rev(),rev)
        self.org.create_project(name="Third",expected_revision=rev)
        with self.assertRaises(OrganizationDenied):
            self.org.delete_project(project_id=a,expected_revision=rev)
        self.allowed=False
        with self.assertRaises(OrganizationDenied):self.org.snapshot()
        self.allowed=True
        self.assertIn("First",self.ids())
        self.assertEqual(self.rev(),rev+1)
        self.assertFalse(self.target.in_transaction)

    def test_revocation_before_commit_rolls_back(self):
        self.stage();rev=self.rev()
        calls=[]
        def fence(op,scope):
            calls.append(op)
            return len(calls)<3
        denied=ProjectOrganization(self.target,authorize_by_host=fence,explicit_private_development=True)
        with self.assertRaises(OrganizationDenied):
            denied.create_project(name="Must roll back",expected_revision=rev)
        self.assertEqual(calls,["create_project"]*3)
        self.assertEqual(self.rev(),rev)
        self.assertNotIn("Must roll back",self.ids())

    def test_orphan_and_plan_tampering_block_before_stage(self):
        self.k.execute("PRAGMA query_only=OFF")
        self.k.execute("INSERT INTO knowledge_item_scopes VALUES('mem1','old-b','missing',0)")
        self.k.commit();self.k.execute("PRAGMA query_only=ON")
        plan=self.preview()
        self.assertEqual(len(plan["unresolved"]),1)
        with self.assertRaises(OrganizationDenied):self.org.stage(plan,expected_plan_sha256=plan["plan_sha256"])
        self.assertEqual(self.target.execute("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'v10_org_%'").fetchone()[0],0)
        self.k.execute("PRAGMA query_only=OFF")
        self.k.execute("DELETE FROM knowledge_item_scopes WHERE project_id='missing'")
        self.k.commit();self.k.execute("PRAGMA query_only=ON")
        plan=self.preview();pin=plan["plan_sha256"]
        plan["projects"][0]["name"]="tampered"
        with self.assertRaises(OrganizationDenied):self.org.stage(plan,expected_plan_sha256=pin)
        self.stage()
        with self.assertRaises(OrganizationDenied):self.stage()

    def test_requires_readonly_sources_and_explicit_private_host(self):
        with self.assertRaises(OrganizationDenied):
            ProjectOrganization(self.target,authorize_by_host=lambda *a:True)
        self.f.execute("PRAGMA query_only=OFF")
        with self.assertRaises(OrganizationDenied):self.preview()


if __name__=="__main__":
    unittest.main()
