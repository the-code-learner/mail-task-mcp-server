"""Single-tenant project/tag organization, independent of content ownership.

Native content remains in its existing authoritative domain store. This
module stages association metadata in the private Scheduler SQLite DB,
not a new content store. No live activation, cross-store write, worker,
mail account ownership, or automatic security principal adoption.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import sqlite3
import unicodedata
import uuid


KINDS=frozenset({"memory","skill","file","task","calendar_event","database",
                 "contact","email","tracked_url","tracked_file"})
_SCHEMA="postmaster.v10.preproduction.project-organization-plan.v1"
_MAX_ROWS=500000
_TABLES=(
    """CREATE TABLE v10_org_meta(
           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
           schema_version INTEGER NOT NULL CHECK(schema_version=1),
           source_digest TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0))""",
    """CREATE TABLE v10_org_projects(
           id TEXT PRIMARY KEY,name TEXT NOT NULL,description TEXT NOT NULL,
           active INTEGER NOT NULL CHECK(active IN (0,1)))""",
    """CREATE TABLE v10_org_legacy_projects(
           old_owner_id TEXT NOT NULL,old_project_id TEXT NOT NULL,
           project_id TEXT NOT NULL UNIQUE,
           PRIMARY KEY(old_owner_id,old_project_id))""",
    """CREATE TABLE v10_org_resources(
           kind TEXT NOT NULL,resource_id TEXT NOT NULL,
           PRIMARY KEY(kind,resource_id))""",
    """CREATE TABLE v10_org_project_resources(
           project_id TEXT NOT NULL,kind TEXT NOT NULL,resource_id TEXT NOT NULL,
           PRIMARY KEY(project_id,kind,resource_id),
           FOREIGN KEY(project_id) REFERENCES v10_org_projects(id) ON DELETE CASCADE,
           FOREIGN KEY(kind,resource_id) REFERENCES v10_org_resources(kind,resource_id) ON DELETE RESTRICT)""",
    """CREATE INDEX v10_org_resource_projects ON v10_org_project_resources(kind,resource_id,project_id)""",
    """CREATE TABLE v10_org_tags(
           id TEXT PRIMARY KEY,name TEXT NOT NULL,normalized_name TEXT NOT NULL UNIQUE)""",
    """CREATE TABLE v10_org_project_tags(
           project_id TEXT NOT NULL REFERENCES v10_org_projects(id) ON DELETE CASCADE,
           tag_id TEXT NOT NULL REFERENCES v10_org_tags(id) ON DELETE CASCADE,
           PRIMARY KEY(project_id,tag_id))""",
    """CREATE TABLE v10_org_legacy_scopes(
           kind TEXT NOT NULL,resource_id TEXT NOT NULL,old_owner_id TEXT NOT NULL,
           old_project_id TEXT,origin TEXT NOT NULL,
           primary_scope INTEGER CHECK(primary_scope IN (0,1) OR primary_scope IS NULL))""",
    """CREATE TABLE v10_org_legacy_owners(
           old_owner_id TEXT PRIMARY KEY,display_name TEXT NOT NULL)""",
)


class OrganizationDenied(ValueError):
    """Invalid or stale private organization operation."""


def _deny():
    raise OrganizationDenied("single-tenant project organization refused")


def _json(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def _digest(value):
    return hashlib.sha256(_json(value)).hexdigest()


def _text(value,*,maximum=512,empty=False):
    if (type(value) is not str or len(value)>maximum or
        (not empty and (not value or not value.strip())) or
        any(ord(c)<32 or ord(c)==127 for c in value)):
        _deny()
    return value


def _label(value,maximum=160):
    return _text(value,maximum=maximum).strip()


def _project_id(owner,project):
    # Stable across import order and repeated migration; includes the
    # historical owner only in the one-way identity derivation.
    return "prj_"+_digest(["legacy-project-v1",owner,project])


def _rows(db,sql):
    cursor=db.execute(sql)
    rows=cursor.fetchmany(_MAX_ROWS+1)
    if len(rows)>_MAX_ROWS:_deny()
    return rows


def _readonly(db):
    if (not isinstance(db,sqlite3.Connection) or
        db.execute("PRAGMA query_only").fetchone()[0]!=1):
        _deny()


def _legacy_table(db,name):
    # Only constant host-owned table names are passed. Absence and a
    # present-but-empty table are distinct in the source coverage report.
    row=db.execute("SELECT type FROM sqlite_master WHERE name=?",(name,)).fetchone()
    if row is None:return False
    if row[0]!="table":_deny()
    return True


def _legacy_description(value):
    # Preserve legitimate multiline original project descriptions exactly.
    if type(value) is not str or len(value)>16384 or "\x00" in value:_deny()
    return value


def preview_legacy_organization(*,scheduler,knowledge,files,contacts=None,
                                analytics=None,structured_data=None):
    """Read three verified, quiescent original sources; never write them.

    Preserve exact original project, resource and secondary Knowledge
    scope references, including null/empty unassigned scopes. Any orphan
    pair is explicit and blocks staging; never silently merge by project
    name or by old project ID alone.
    """
    for db in (scheduler,knowledge,files,contacts,analytics,structured_data):
        if db is not None:_readonly(db)
    covered=["memory","skill","file","task"]
    coverage={"contacts":"not_supplied","tracked_links":"not_supplied","structured_data":"not_supplied",
              "email":"not_mapped","calendar_event":"not_mapped"}
    owners={}
    projects={}
    resources=set()
    provenance=[]
    links=set()
    unresolved=set()
    for owner,name in _rows(scheduler,"SELECT id,display_name FROM owners ORDER BY id"):
        owner=_text(owner);name=_text(name,maximum=1024,empty=True)
        if owner in owners:_deny()
        owners[owner]=name
    for old,owner,name,description,active in _rows(scheduler,
            "SELECT id,owner_id,name,description,active FROM projects ORDER BY owner_id,id"):
        key=(_text(owner),_text(old))
        if key in projects or owner not in owners or type(active) is not int or active not in (0,1):_deny()
        projects[key]={"id":_project_id(*key),"name":_text(name,maximum=1024),
                       "description":_legacy_description(description),"active":active,
                       "legacy_owner_id":owner,"legacy_project_id":old}
    if len({p["id"] for p in projects.values()})!=len(projects):_deny()

    def scope(kind,rid,owner,project,origin,primary=None):
        ref=(kind,_text(rid))
        owner=_text(owner,empty=(kind=="contact"))
        if ref not in resources:_deny()
        if project is not None:_text(project,empty=True)
        if primary is not None and (type(primary) is not int or primary not in (0,1)):_deny()
        provenance.append({"kind":kind,"resource_id":rid,"legacy_owner_id":owner,
                           "legacy_project_id":project,"origin":origin,"primary_scope":primary})
        if project not in (None,""):
            pair=(owner,project)
            if pair not in projects:
                unresolved.add((kind,rid,owner,project))
            else:
                links.add((projects[pair]["id"],kind,rid))

    def native(kind,rid,owner,project):
        if kind not in KINDS:_deny()
        ref=(kind,_text(rid))
        if ref in resources:_deny()
        resources.add(ref)
        scope(kind,rid,owner,project,"native")

    knowledge_ids={}
    for rid,kind,owner,project in _rows(knowledge,
            "SELECT id,kind,owner_id,project_id FROM knowledge_items ORDER BY id"):
        if kind not in ("memory","skill") or rid in knowledge_ids:_deny()
        knowledge_ids[rid]=kind
        native(kind,rid,owner,project)
    for rid,owner,project,primary in _rows(knowledge,
            "SELECT item_id,owner_id,project_id,is_primary FROM knowledge_item_scopes ORDER BY item_id,owner_id,project_id"):
        if rid not in knowledge_ids:_deny()
        scope(knowledge_ids[rid],rid,owner,project,"knowledge_scope",primary)
    for rid,owner,project in _rows(files,
            "SELECT id,owner_id,project_id FROM stored_files ORDER BY id"):
        native("file",rid,owner,project)
    for rid,owner,project in _rows(scheduler,
            "SELECT id,owner_id,project_id FROM jobs ORDER BY id"):
        native("task",rid,owner,project)
    if contacts is not None:
        coverage["contacts"]="table_absent"
        if _legacy_table(contacts,"contacts_v984"):
            for rid,owner,project in _rows(contacts,
                    "SELECT email,owner_id,project_id FROM contacts_v984 ORDER BY email"):
                # source_account_id deliberately never becomes ownership.
                # A global contact with an empty old owner is valid.
                native("contact",rid,owner,project)
            covered.append("contact")
            coverage["contacts"]="mapped"

    if analytics is not None:
        coverage["tracked_links"]="table_absent"
        if _legacy_table(analytics,"generic_tracking_links"):
            columns={r[1] for r in analytics.execute("PRAGMA table_info(generic_tracking_links)")}
            if "target_type" not in columns:
                # The earlier URL-only schema is not the v9.8.11 file-link
                # schema. Preserve known URL IDs; don't claim file coverage.
                for rid,owner,project in _rows(analytics,
                        "SELECT id,owner_id,project_id FROM generic_tracking_links ORDER BY id"):
                    native("tracked_url",rid,owner,project)
                covered.append("tracked_url")
                coverage["tracked_links"]="url_only_schema"
            else:
                for rid,owner,project,target in _rows(analytics,
                        "SELECT id,owner_id,project_id,target_type FROM generic_tracking_links ORDER BY id"):
                    if target not in ("url","stored_file"):_deny()
                    native("tracked_url" if target=="url" else "tracked_file",rid,owner,project)
                covered.extend(("tracked_url","tracked_file"))
                coverage["tracked_links"]="mapped"

    if structured_data is not None:
        coverage["structured_data"]="table_absent"
        if _legacy_table(structured_data,"sd_tables"):
            for rid,owner,project in _rows(structured_data,
                    "SELECT id,owner_id,project_id FROM sd_tables ORDER BY id"):
                # The native ID identifies the table in the original shared
                # structured-data database; never duplicate its physical rows.
                native("database",rid,owner,project)
            covered.append("database")
            coverage["structured_data"]="mapped"

    if len(provenance)>_MAX_ROWS or len(resources)>_MAX_ROWS:_deny()
    result={"schema":_SCHEMA,"projects":sorted(projects.values(),key=lambda p:p["id"]),
            "legacy_owners":[{"id":k,"display_name":v} for k,v in sorted(owners.items())],
            "resources":[{"kind":k,"resource_id":r} for k,r in sorted(resources)],
            "associations":[{"project_id":p,"kind":k,"resource_id":r} for p,k,r in sorted(links)],
            "legacy_scopes":sorted(provenance,key=lambda r:_json(r)),
            "unresolved":[{"kind":k,"resource_id":r,"legacy_owner_id":o,"legacy_project_id":p}
                          for k,r,o,p in sorted(unresolved)],
            "covered_kinds":covered,"source_coverage":coverage,
            "full_migration_verified":False,"live_cutover_authorized":False}
    result["plan_sha256"]=_digest(result)
    return result


class ProjectOrganization:
    """Core-internal metadata service on one private scheduler connection.

    Each method requires the host's current authorization/lease callback.
    The callback receives a fixed operation and resource/project identifiers
    from the already authenticated adapter, never a caller-selected actor.
    This service is not an authentication implementation. The actual
    Core adapter must enforce independent resource ACLs before exposing it.
    """
    def __init__(self,db,*,authorize_by_host,explicit_private_development=False):
        if (explicit_private_development is not True or not isinstance(db,sqlite3.Connection)
            or not callable(authorize_by_host) or db.in_transaction
            or db.execute("PRAGMA query_only").fetchone()[0]!=0
            or db.execute("PRAGMA foreign_keys").fetchone()[0]!=1
            or db.execute("PRAGMA synchronous").fetchone()[0]!=2):
            _deny()
        self._db=db
        self._authorize=authorize_by_host

    def _allow(self,op,**scope):
        if self._authorize(op,scope) is not True:_deny()

    @contextmanager
    def _tx(self,op,*,write=False,revision=None,**scope):
        self._allow(op,**scope)
        db=self._db
        if db.in_transaction:_deny()
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            self._allow(op,**scope)
            if write and op!="stage":
                if type(revision) is not int or revision!=self._revision():_deny()
            yield db
            self._allow(op,**scope)
            if write and op!="stage":
                db.execute("UPDATE v10_org_meta SET revision=revision+1 WHERE singleton=1")
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _revision(self):
        row=self._db.execute("SELECT revision FROM v10_org_meta WHERE singleton=1").fetchone()
        if row is None:_deny()
        return row[0]

    def stage(self,plan,*,expected_plan_sha256):
        """One-time, all-or-nothing staging; the source plan is host-derived.

        No original table is changed. The host must pin the verified plan
        digest independently and ensure the private derivative is quiescent.
        Unresolved references are a migration blocker, not implicit projects.
        """
        if type(plan) is not dict or plan.get("schema")!=_SCHEMA:_deny()
        payload={k:v for k,v in plan.items() if k!="plan_sha256"}
        if (type(expected_plan_sha256) is not str or plan.get("plan_sha256")!=expected_plan_sha256
            or _digest(payload)!=expected_plan_sha256 or plan.get("unresolved")!=[]
            or plan.get("full_migration_verified") is not False or plan.get("live_cutover_authorized") is not False):_deny()
        with self._tx("stage",write=True,plan_sha256=expected_plan_sha256) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name LIKE 'v10\\_org\\_%' ESCAPE '\\'").fetchone():_deny()
            # Verify the same exact legacy project IDs and scheduler job IDs
            # are present in this derivative; do not stage against a different
            # scheduler database or overwrite a previous organization.
            target_projects={tuple(row) for row in db.execute("SELECT owner_id,id FROM projects")}
            if target_projects!={(p["legacy_owner_id"],p["legacy_project_id"]) for p in plan["projects"]}:_deny()
            target_jobs={row[0] for row in db.execute("SELECT id FROM jobs")}
            if target_jobs!={r["resource_id"] for r in plan["resources"] if r["kind"]=="task"}:_deny()
            for statement in _TABLES:db.execute(statement)
            db.execute("INSERT INTO v10_org_meta VALUES(1,1,?,0)",(expected_plan_sha256,))
            db.executemany("INSERT INTO v10_org_projects VALUES(?,?,?,?)",
                [(p["id"],p["name"],p["description"],p["active"]) for p in plan["projects"]])
            db.executemany("INSERT INTO v10_org_legacy_projects VALUES(?,?,?)",
                [(p["legacy_owner_id"],p["legacy_project_id"],p["id"]) for p in plan["projects"]])
            db.executemany("INSERT INTO v10_org_legacy_owners VALUES(?,?)",
                [(o["id"],o["display_name"]) for o in plan["legacy_owners"]])
            db.executemany("INSERT INTO v10_org_resources VALUES(?,?)",
                [(r["kind"],r["resource_id"]) for r in plan["resources"]])
            db.executemany("INSERT INTO v10_org_project_resources VALUES(?,?,?)",
                [(a["project_id"],a["kind"],a["resource_id"]) for a in plan["associations"]])
            db.executemany("INSERT INTO v10_org_legacy_scopes VALUES(?,?,?,?,?,?)",
                [(r["kind"],r["resource_id"],r["legacy_owner_id"],r["legacy_project_id"],
                  r["origin"],r["primary_scope"]) for r in plan["legacy_scopes"]])
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:_deny()
        return self.snapshot()

    def snapshot(self):
        with self._tx("list_projects") as db:
            rows=db.execute("SELECT id,name,description,active FROM v10_org_projects ORDER BY name,id")
            projects=[dict(zip(("id","name","description","active"),r)) for r in rows]
            for p in projects:
                p["tags"]=[{"id":r[0],"name":r[1]} for r in db.execute(
                    "SELECT t.id,t.name FROM v10_org_tags t JOIN v10_org_project_tags pt ON pt.tag_id=t.id WHERE pt.project_id=? ORDER BY t.normalized_name,t.id",(p["id"],))]
            return {"revision":self._revision(),"projects":projects,
                    "production_ready":False}

    def create_project(self,*,name,description="",expected_revision):
        name=_label(name);description=_text(description,maximum=4096,empty=True)
        pid="prj_"+uuid.uuid4().hex
        with self._tx("create_project",write=True,revision=expected_revision,project_id=pid) as db:
            db.execute("INSERT INTO v10_org_projects VALUES(?,?,?,1)",(pid,name,description))
        return pid

    def delete_project(self,*,project_id,expected_revision):
        pid=_text(project_id)
        with self._tx("delete_project",write=True,revision=expected_revision,project_id=pid) as db:
            if db.execute("DELETE FROM v10_org_projects WHERE id=?",(pid,)).rowcount!=1:_deny()
            # Legacy mapping/provenance remains immutable. No content row,
            # scheduler job or file blob is deleted by organization changes.

    def create_tag(self,*,name,expected_revision):
        name=_label(name,80)
        normalized=unicodedata.normalize("NFKC",name).casefold()
        _text(normalized,maximum=320)
        tid="tag_"+_digest(["project-tag-v1",normalized])
        with self._tx("create_tag",write=True,revision=expected_revision,tag_id=tid) as db:
            if db.execute("SELECT 1 FROM v10_org_tags WHERE normalized_name=?",(normalized,)).fetchone():_deny()
            db.execute("INSERT INTO v10_org_tags VALUES(?,?,?)",(tid,name,normalized))
        return tid

    @staticmethod
    def _ids(values):
        if type(values) not in (list,tuple) or len(values)>256:_deny()
        ids=tuple(_text(v) for v in values)
        if len(set(ids))!=len(ids):_deny()
        return tuple(sorted(ids))

    def set_project_tags(self,*,project_id,tag_ids,expected_revision):
        pid=_text(project_id);ids=self._ids(tag_ids)
        with self._tx("set_project_tags",write=True,revision=expected_revision,project_id=pid,tag_ids=ids) as db:
            if not db.execute("SELECT 1 FROM v10_org_projects WHERE id=?",(pid,)).fetchone():_deny()
            if any(not db.execute("SELECT 1 FROM v10_org_tags WHERE id=?",(tid,)).fetchone() for tid in ids):_deny()
            db.execute("DELETE FROM v10_org_project_tags WHERE project_id=?",(pid,))
            db.executemany("INSERT INTO v10_org_project_tags VALUES(?,?)",[(pid,t) for t in ids])

    def set_resource_projects(self,*,kind,resource_id,project_ids,expected_revision):
        if kind not in KINDS:_deny()
        rid=_text(resource_id);ids=self._ids(project_ids)
        with self._tx("set_resource_projects",write=True,revision=expected_revision,kind=kind,resource_id=rid,project_ids=ids) as db:
            if not db.execute("SELECT 1 FROM v10_org_resources WHERE kind=? AND resource_id=?",(kind,rid)).fetchone():_deny()
            if any(not db.execute("SELECT 1 FROM v10_org_projects WHERE id=?",(pid,)).fetchone() for pid in ids):_deny()
            db.execute("DELETE FROM v10_org_project_resources WHERE kind=? AND resource_id=?",(kind,rid))
            db.executemany("INSERT INTO v10_org_project_resources VALUES(?,?,?)",[(p,kind,rid) for p in ids])

    def list_resources(self,*,kind,project_id=None,tag_id=None,unassigned=False):
        """Distinct resource IDs only, never domain content or execution."""
        if kind not in KINDS or type(unassigned) is not bool or unassigned and (project_id is not None or tag_id is not None):_deny()
        if project_id is not None:_text(project_id)
        if tag_id is not None:_text(tag_id)
        with self._tx("list_resources",kind=kind,project_id=project_id,tag_id=tag_id,unassigned=unassigned) as db:
            sql="SELECT r.resource_id FROM v10_org_resources r WHERE r.kind=?"
            args=[kind]
            if unassigned:
                sql+=" AND NOT EXISTS(SELECT 1 FROM v10_org_project_resources a WHERE a.kind=r.kind AND a.resource_id=r.resource_id)"
            elif project_id is not None or tag_id is not None:
                sql+=" AND EXISTS(SELECT 1 FROM v10_org_project_resources a"
                if tag_id is not None:sql+=" JOIN v10_org_project_tags t ON t.project_id=a.project_id"
                sql+=" WHERE a.kind=r.kind AND a.resource_id=r.resource_id"
                if project_id is not None:sql+=" AND a.project_id=?";args.append(project_id)
                if tag_id is not None:sql+=" AND t.tag_id=?";args.append(tag_id)
                sql+=")"
            sql+=" ORDER BY r.resource_id"
            return {"revision":self._revision(),"resource_ids":[r[0] for r in db.execute(sql,args)]}
