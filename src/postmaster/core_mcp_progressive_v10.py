"""Host-bound compact progressive MCP presentation for native/plugin adapters.

Four entrypoints, one live registry, no new authority. The host supplies
an authenticated context checker, visibility policy and strict original
wire-argument validator. The same original SDK call receives the same
request Context. Do not attach this in an unreviewed runtime: the real
signed Core ingress must admit only these four names plus explicitly
allowed protocol-native direct tools, and validate nested original args.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Any,Callable

from mcp.server.mcpserver import Context,MCPServer

GATEWAY=frozenset({"postmaster_search","postmaster_describe","postmaster_execute","postmaster_catalog"})
_ID=re.compile(r"[a-z][a-z0-9_]*(?:[.][a-z][a-z0-9_-]*){1,7}\Z")
_SDK_NAME=re.compile(r"[a-z][a-z0-9_]{1,127}\Z")
_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_CURSOR=re.compile(r"([a-f0-9]{64}):([1-9][0-9]{0,6})\Z")
_MAX_BYTES=16*1024*1024
_MAX_OPERATIONS=4096


class ProgressiveCatalogDenied(PermissionError):
    """Fixed diagnostic, no user args, protected schema or resource details."""


def _deny():
    raise ProgressiveCatalogDenied("progressive MCP catalog refused")


def _bytes(value):
    try:
        raw=json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
        if len(raw)>_MAX_BYTES:_deny()
        return raw
    except (TypeError,ValueError,RecursionError):
        _deny()


def _hash(value):
    return hashlib.sha256(_bytes(value)).hexdigest()


@dataclass(frozen=True)
class OperationBinding:
    operation_id:str
    sdk_name:str
    domain:str
    aliases:tuple[str,...]=()
    risk:str="read"
    approval_required:bool=False

    def __post_init__(self):
        if (type(self.operation_id) is not str or len(self.operation_id)>200 or not _ID.fullmatch(self.operation_id)
            or type(self.sdk_name) is not str or not _SDK_NAME.fullmatch(self.sdk_name) or self.sdk_name in GATEWAY
            or type(self.domain) is not str or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}",self.domain)
            or type(self.aliases) is not tuple or len(self.aliases)>24
            or any(type(a) is not str or not 1<=len(a)<=100 for a in self.aliases)
            or self.risk not in ("read","write","external_effect","destructive","admin")
            or type(self.approval_required) is not bool):
            _deny()


class ProgressiveCatalog:
    """Live per-request catalog; visibility is never execution authority."""

    def __init__(self,*,list_original:Callable,call_original:Callable,
                 bindings_by_host:Callable,authenticate_by_host:Callable,
                 visible_by_host:Callable,validate_arguments_by_host:Callable):
        if not all(callable(f) for f in (list_original,call_original,bindings_by_host,
                   authenticate_by_host,visible_by_host,validate_arguments_by_host)):_deny()
        self._list=list_original
        self._call=call_original
        self._bindings=bindings_by_host
        self._authenticate=authenticate_by_host
        self._visible=visible_by_host
        self._validate=validate_arguments_by_host

    def _identity(self,ctx):
        if not isinstance(ctx,Context) or self._authenticate(ctx) is not True:_deny()

    async def _inventory(self,ctx):
        self._identity(ctx)
        bindings=self._bindings()
        if type(bindings) not in (tuple,list) or len(bindings)>_MAX_OPERATIONS:_deny()
        if any(type(b) is not OperationBinding for b in bindings):_deny()
        if len({b.operation_id for b in bindings})!=len(bindings) or len({b.sdk_name for b in bindings})!=len(bindings):_deny()
        original=await self._list()
        self._identity(ctx)
        tools={}
        for tool in original:
            if tool.name in tools:_deny()
            tools[tool.name]=tool
        result={}
        for b in sorted(bindings,key=lambda b:b.operation_id):
            if self._visible(ctx,b) is not True:continue
            t=tools.get(b.sdk_name)
            if t is None:_deny()
            schema=getattr(t,"input_schema",None)
            if type(schema) is not dict or schema.get("type")!="object":_deny()
            description=getattr(t,"description",None) or ""
            if type(description) is not str:_deny()
            # Copy the JSON schema; a mutable original must not alter a
            # returned digest after the inventory snapshot is built.
            schema=json.loads(_bytes(schema))
            public={"operation_id":b.operation_id,"domain":b.domain,
                    "description":description[:4096],"risk":b.risk,
                    "approval_required":b.approval_required,"input_schema":schema}
            public["schema_digest"]=_hash({"contract":"postmaster.progressive.v1",
                                         "binding":b.__dict__,"schema":schema})
            result[b.operation_id]=(b,public)
        self._identity(ctx)
        return result

    @staticmethod
    def _summary(row):
        return {k:v for k,v in row.items() if k!="input_schema"}

    async def search(self,*,ctx,query="",domain=None,limit=8,cursor=None):
        if (type(query) is not str or len(query)>240 or
            domain is not None and (type(domain) is not str or len(domain)>64) or
            type(limit) is not int or not 1<=limit<=30):_deny()
        entries=await self._inventory(ctx)
        words=query.casefold().split()
        matches=[]
        for b,row in entries.values():
            hay=" ".join((b.operation_id,b.sdk_name,b.domain,*b.aliases,row["description"])).casefold()
            if (domain is None or domain==b.domain) and all(w in hay for w in words):
                matches.append(row)
        matches.sort(key=lambda r:(-sum(3 if w in r["operation_id"] else 1 for w in words),r["operation_id"]))
        rev=_hash({"query":query,"domain":domain,"limit":limit,"entries":matches})
        start=0
        if cursor is not None:
            m=_CURSOR.fullmatch(cursor) if type(cursor) is str else None
            if m is None or not hmac.compare_digest(m[1],rev):_deny()
            start=int(m[2])
            if not 0<start<len(matches):_deny()
        end=start+limit
        return {"operations":[self._summary(r) for r in matches[start:end]],
                "total":len(matches),"next_cursor":f"{rev}:{end}" if end<len(matches) else None,
                "discovery_authorizes_execution":False}

    async def describe(self,*,ctx,operation_id):
        if type(operation_id) is not str:_deny()
        row=(await self._inventory(ctx)).get(operation_id)
        if row is None:_deny()
        return {**row[1],"discovery_authorizes_execution":False}

    async def catalog(self,*,ctx,include_schemas=True):
        if type(include_schemas) is not bool:_deny()
        entries=await self._inventory(ctx)
        rows=[r if include_schemas else self._summary(r) for b,r in entries.values()]
        result={"operations":rows,"total":len(rows),"complete":True,
                "includes_schemas":include_schemas,"discovery_authorizes_execution":False}
        # Never silently truncate the requested complete catalog. A host
        # needing a larger response must add explicit protocol pagination.
        _bytes(result)
        return result

    async def execute(self,*,ctx,operation_id,arguments,expected_schema_digest):
        if (type(operation_id) is not str or type(arguments) is not dict or
            type(expected_schema_digest) is not str or not _DIGEST.fullmatch(expected_schema_digest)):_deny()
        _bytes(arguments)
        current=(await self._inventory(ctx)).get(operation_id)
        if current is None:_deny()
        b,row=current
        if not hmac.compare_digest(row["schema_digest"],expected_schema_digest):_deny()
        self._identity(ctx)
        if self._visible(ctx,b) is not True or self._validate(ctx,b,arguments) is not True:_deny()
        # The original SDK validates its input and executes the original
        # handler's authoritative current consent and effect policy. The
        # host's nested-argument validator is mandatory because the SDK may
        # otherwise discard unexpected fields. Do not repack results.
        return await self._call(b.sdk_name,arguments,ctx)


def install_progressive_mcp(mcp,*,bindings_by_host,authenticate_by_host,
        visible_by_host,validate_arguments_by_host,direct_protocol_tools=(),
        explicit_host_opt_in=False):
    """Host only, before serving. Presentation, NOT an ingress ACL.

    Existing SDK direct calls are retained for internal/compatibility use.
    The actual signed Core integration must enforce the direct-call wire
    allowlist. Protocol-native attachments keep original SDK metadata.
    """
    if (explicit_host_opt_in is not True or not isinstance(mcp,MCPServer) or
        getattr(mcp,"_postmaster_progressive_v10",False) or
        type(direct_protocol_tools) is not tuple or
        any(type(n) is not str or n in GATEWAY for n in direct_protocol_tools)):_deny()
    names={t.name for t in mcp._tool_manager.list_tools()}
    if names&GATEWAY or not set(direct_protocol_tools)<=names:_deny()
    original_list=mcp.list_tools
    facade=ProgressiveCatalog(list_original=original_list,call_original=mcp.call_tool,
        bindings_by_host=bindings_by_host,authenticate_by_host=authenticate_by_host,
        visible_by_host=visible_by_host,validate_arguments_by_host=validate_arguments_by_host)

    async def postmaster_search(ctx:Context,query:str="",domain:str|None=None,
                                limit:int=8,cursor:str|None=None)->dict:
        """Find operations by intent, name or domain. Describe for exact schema."""
        return await facade.search(ctx=ctx,query=query,domain=domain,limit=limit,cursor=cursor)

    async def postmaster_describe(ctx:Context,operation_id:str)->dict:
        """Get the current exact input schema, risk and digest for an operation."""
        return await facade.describe(ctx=ctx,operation_id=operation_id)

    async def postmaster_execute(ctx:Context,operation_id:str,arguments:dict[str,Any],
                                 expected_schema_digest:str)->Any:
        """Execute one operation using its exact current schema and original policy."""
        return await facade.execute(ctx=ctx,operation_id=operation_id,arguments=arguments,
                                    expected_schema_digest=expected_schema_digest)

    async def postmaster_catalog(ctx:Context,include_schemas:bool=True)->dict:
        """Get the complete authorized native and plugin operation catalog on demand."""
        return await facade.catalog(ctx=ctx,include_schemas=include_schemas)

    for fn in (postmaster_search,postmaster_describe,postmaster_execute,postmaster_catalog):
        mcp.add_tool(fn,name=fn.__name__)

    async def compact_list():
        return [t for t in await original_list() if t.name in GATEWAY|set(direct_protocol_tools)]

    mcp.list_tools=compact_list
    mcp._postmaster_progressive_v10=True
    return facade
