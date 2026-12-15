"""Action-specific views of existing native MCP SDK handlers.

A projection is NOT a second implementation, an authorization grant,
or a plugin invocation. The host-selected action/domain is fixed and
never accepted from the model. The real original handler and request
Context still enforce all original per-resource and effect checks.
"""
from __future__ import annotations

from dataclasses import dataclass
import copy
import json

from jsonschema import Draft202012Validator
from .core_mcp_progressive_v10 import OperationBinding,ProgressiveCatalogDenied


@dataclass(frozen=True)
class NativeProjection:
    operation_id:str
    original_name:str
    fixed:tuple[tuple[str,str],...]
    required:tuple[str,...]
    optional:tuple[str,...]
    description:str
    aliases:tuple[str,...]
    risk:str="read"
    approval_required:bool=False

    @property
    def binding(self):
        domain=self.operation_id.split(".")[0]
        return OperationBinding(self.operation_id,"projected_"+self.operation_id.replace(".","_"),
            domain,self.aliases,self.risk,self.approval_required)


def _p(op,source,action,required,optional,description,aliases,risk="read",approval=False):
    return NativeProjection(op,source,(("action",action),),required,optional,
                            description,aliases,risk,approval)


# Fixed host-reviewed mappings. Do not synthesize operations from arbitrary
# tool names or descriptions. File attachment import stays protocol-native.
_PROJECTIONS=(
    _p("knowledge.list","v10_core_knowledge","list",(),("kind","limit","offset"),"List scoped memories and skills.",("memorie","skills")),
    _p("knowledge.search","v10_core_knowledge","search",("query",),(),"Search scoped Knowledge text.",("cerca","memorie")),
    _p("knowledge.inspect","v10_core_knowledge","inspect",("item_id",),(),"Read one scoped memory or skill.",("leggi","memoria")),
    _p("knowledge.create","v10_core_knowledge","create",("kind","title","content"),(),"Create a memory or skill.",("crea","memoria"),"write"),
    _p("knowledge.update","v10_core_knowledge","update",("item_id","expected_revision"),("title","content"),"Update a memory or skill at its exact revision.",("modifica","memoria"),"write"),
    _p("knowledge.delete","v10_core_knowledge","delete",("item_id","expected_revision"),(),"Delete a scoped memory or skill at its exact revision. Transitional original revision guard.",("elimina","memoria"),"destructive"),
    _p("knowledge.status","v10_core_knowledge","status",(),(),"Count memories and skills in the current signed project.",("stato","memorie")),
    _p("knowledge.history","v10_core_knowledge","history",("item_id",),("limit",),"Read scoped original revision snapshots.",("storico","revisioni")),
    _p("knowledge.audit","v10_core_knowledge","audit",("item_id",),("limit",),"Read original audit events for one scoped item.",("audit","storico")),
    _p("knowledge.restore","v10_core_knowledge","restore",("item_id","revision","expected_revision"),(),"Restore an authorized historical revision as a new revision without moving scope.",("ripristina","revisioni"),"write"),
    _p("knowledge.export","v10_core_knowledge","export",(),("limit","offset"),"Export a bounded live page of scoped memories and skills.",("esporta","memorie")),
    _p("projects.list","v10_core_projects_tasks","projects",(),(),"List current signed project scope.",("progetti",)),
    _p("projects.create","v10_core_projects_tasks","create_project",("name",),(),"Create the current signed project scope.",("crea","progetto"),"write"),
    _p("tasks.list","v10_core_projects_tasks","jobs",(),("status","limit"),"List scoped original scheduler jobs.",("task","agenda","calendario")),
    _p("tasks.status","v10_core_projects_tasks","status",(),(),"Count scoped scheduler jobs by status.",("task","stato")),
    _p("tasks.inspect","v10_core_projects_tasks","inspect_job",("job_id",),(),"Inspect scoped job metadata without provider payload.",("task","dettagli")),
    _p("tasks.due","v10_core_projects_tasks","due_jobs",(),("limit",),"List due registry entries without executing them.",("scadenze","agenda")),
    _p("tasks.history","v10_core_projects_tasks","job_history",("job_id",),("limit",),"Read scoped original job history metadata.",("storico","task")),
    _p("tasks.calendar","v10_core_projects_tasks","calendar",("start_utc","end_utc"),("limit","offset"),"List native occurrences within a bounded date range.",("calendario","agenda")),
    _p("tasks.preview_schedule","v10_core_projects_tasks","preview_schedule",("schedule_type","schedule_value"),("timezone","count"),"Preview bounded schedule dates without creating a job.",("anteprima","ricorrenze")),
    _p("tasks.create_reminder","v10_core_projects_tasks","create_reminder",("title","when_utc"),(),"Create a manual-only reminder; no mail or autonomous worker.",("promemoria","agenda"),"write"),
    _p("mail_accounts.list","v10_core_mail_accounts","list",(),(),"List own disabled encrypted mail configurations.",("account","posta")),
    _p("mail_accounts.inspect","v10_core_mail_accounts","inspect",("account_id",),(),"Inspect one own disabled mail configuration, without secrets.",("account","posta")),
    _p("files.list","v10_core_files","list",(),("limit","offset","tag"),"List scoped native files.",("file","allegati")),
    _p("files.inspect","v10_core_files","inspect",("file_id",),(),"Inspect one scoped native file.",("file","allegati")),
    _p("files.delete","v10_core_files","delete",("file_id","expected_sha256","confirm"),(),"Delete one scoped file only with its digest and independent trusted host approval.",("elimina","file"),"destructive",True),
    NativeProjection("events.knowledge","v10_core_events",(("domain","knowledge"),),(),("cursor","limit"),"Read signed Knowledge events.",("eventi","memorie")),
    NativeProjection("events.scheduler","v10_core_events",(("domain","scheduler"),),(),("cursor","limit"),"Read signed Scheduler events.",("eventi","task")),
    _p("mail.accounts","v10_core_mailbox","accounts",(),(),"List host-approved original cached mailbox account IDs.",("account","posta")),
    _p("mail.aggregate","v10_core_mailbox","aggregate",("folder_role",),("account_id","subject","text","page","unread_only"),"Read a globally ordered cached mail page for one logical folder role across all approved accounts, or filter to one.",("inbox","posta","tutti account","ricevuta","cartelle")),
    _p("mail.folders","v10_core_mailbox","folders",(),("account_id",),"List folders for one approved account; explicit ID required if several.",("cartelle","posta")),
    _p("mail.messages","v10_core_mailbox","messages",("mailbox",),("account_id","subject","text","page","unread_only"),"List cached email metadata for one approved account.",("email","posta")),
    _p("mail.message","v10_core_mailbox","message",("mailbox","uid"),("account_id",),"Read one cached email in the selected approved account.",("leggi","email")),
    NativeProjection("plugins.search_metadata","v10_core_plugins_search",(),(),("query","category","plugin_id","limit","cursor"),"Find approved plugin metadata, not execution.",("plugin",)),
    NativeProjection("plugins.describe_metadata","v10_core_plugins_describe",(),("tool_id",),(),"Describe approved plugin metadata, not execution.",("plugin",)),
)


def _deny():
    raise ProgressiveCatalogDenied("native operation projection refused")


def _schema(original,projection):
    schema=copy.deepcopy(original.input_schema)
    if type(schema) is not dict or schema.get("type")!="object":_deny()
    props=schema.get("properties")
    if type(props) is not dict:_deny()
    names=set(projection.required)|set(projection.optional)
    fixed=dict(projection.fixed)
    if names&set(fixed) or not names|set(fixed)<=set(props):_deny()
    if not set(schema.get("required",()))<=names|set(fixed):_deny()
    for key,value in fixed.items():
        # Verify the original SDK still accepts the host-fixed action.
        rule=props[key]
        if "enum" in rule and value not in rule["enum"]:_deny()
        if "const" in rule and value!=rule["const"]:_deny()
    schema["properties"]={name:props[name] for name in sorted(names)}
    schema["required"]=list(projection.required)
    schema["additionalProperties"]=False
    if "title" in schema:schema["title"]=projection.binding.sdk_name+"Arguments"
    return schema


class NativeOperationProjection:
    """Live SDK schema views and dispatch to the same original Context."""
    def __init__(self,*,list_original,call_original,registered_names,
                 file_delete_available=False):
        if (not callable(list_original) or not callable(call_original)
            or type(registered_names) is not frozenset
            or type(file_delete_available) is not bool):_deny()
        self._list=list_original
        self._call=call_original
        self._registered=registered_names
        self._projections={p.binding.sdk_name:p for p in _PROJECTIONS
            if p.original_name in registered_names
            and (p.operation_id!="files.delete" or file_delete_available)}
        if not self._projections:_deny()
        if len(self._projections)!=len({p.operation_id for p in self._projections.values()}):_deny()

    @property
    def bindings(self):
        return tuple(p.binding for p in self._projections.values())

    def has(self,name):
        return name in self._projections

    async def list_tools(self):
        originals=await self._list()
        by={t.name:t for t in originals}
        if len(by)!=len(originals) or not self._registered<=set(by):_deny()
        return [by[p.original_name].model_copy(update={
                "name":key,"description":p.description,"input_schema":_schema(by[p.original_name],p),
            }) for key,p in self._projections.items()]

    async def call_tool(self,name,arguments,ctx):
        p=self._projections.get(name)
        if p is None or type(arguments) is not dict:_deny()
        # Validate even when called from another internal adapter; the
        # exact fixed fields cannot be overridden through nested args.
        tools={t.name:t for t in await self.list_tools()}
        try:
            if len(json.dumps(arguments,allow_nan=False).encode("utf-8"))>1024*1024:_deny()
            if not Draft202012Validator(tools[name].input_schema).is_valid(arguments):_deny()
            if any(arguments.get(k) is None for k in p.required):_deny()
            if p.operation_id=="knowledge.update" and not any(
                arguments.get(k) is not None for k in ("title","content")):_deny()
        except (ValueError,TypeError):
            _deny()
        return await self._call(p.original_name,{**arguments,**dict(p.fixed)},ctx)
