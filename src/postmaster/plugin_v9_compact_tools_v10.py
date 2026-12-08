"""Opt-in compact MCP tool presentation for the existing v9 handler registry.

The installed v9 server defaults to its full original registered tool set.
When the host explicitly requests compact mode before serving clients,
ONLY a small stable discovery/describe/run facade is advertised via
tools/list, while original v9 call_tool handlers (including authentication,
authorization, CSRF/owner checks, and user confirmations) remain intact.

This is NOT a second permission broker, a runtime API authorization
shortcut, a remote tool proxy, or a mechanism to enable extra actions.
No v9 tool is renamed, deleted, wrapped with weaker authentication or
called without preserving the original MCP request Context. No ambient
privileges or arbitrary module imports from user arguments are allowed.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any,Callable

from mcp.server.mcpserver import Context

_MODE_FULL="full"
_MODE_COMPACT="compact"
_GATEWAY=frozenset({
    "postmaster_compact_find","postmaster_compact_describe","postmaster_compact_invoke",
})
_DIRECT=frozenset({"runtime_status","postmaster_core_status"})
_MAX_QUERY=160
_MAX_RESULTS=12
_MAX_JSON=16*1024*1024
_NAME=re.compile(r"[a-z][a-z0-9_]{1,99}\Z")
_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_CURSOR=re.compile(r"([a-f0-9]{16}):([0-9]{1,7})\Z")
_CATEGORIES=(
    ("mail",("mail","email","imap","smtp","mailbox","draft","reply","follow_up","recipient","amp","calendar_invite")),
    ("contacts",("contact","incoming_contact")),
    ("files",("file","attachment","stored","upload")),
    ("knowledge",("knowledge","memory","memories","skill","context")),
    ("projects",("project","owner","execution_profile")),
    ("scheduler",("scheduler","schedule","job","task")),
    ("tracking",("tracking","tracked","open_event","link_event")),
    ("database",("db_","structured","migration")),
    ("security",("security","authorization","authorized","privacy_proxy","domain")),
    ("system",("runtime","build","status","version")),
)
_ALIASES={
    "mail":("posta","messaggi","inbox","bozze","invio","messaggio"),
    "contacts":("rubrica","contatti","persone"),
    "files":("file","documenti","allegati"),
    "knowledge":("memoria","memorie","skill","conoscenza"),
    "projects":("progetti","progetto","utente","gruppi"),
    "scheduler":("automazioni","promemoria","attivita","agenda","calendario"),
    "tracking":("statistiche","aperture","clic","click","campagne"),
    "database":("dati","tabelle","database","sql"),
    "security":("permessi","sicurezza","privacy","autorizzazioni"),
    "system":("sistema","aggiornamenti","versione"),
}
_HIGH_RISK=(
    "send_email","reply_email","follow_up_email","send_job_calendar_invite",
    "runtime_version_change_execute","privacy_proxy_provisioning_execute",
    "delete_memory","delete_skill","delete_job","delete_stored_file",
    "db_delete","db_rollback_migration","revoke_recipient","revoke_domain",
)
_SIDE_EFFECT_PREFIXES=(
    "create_","save_","update_","delete_","import_","restore_",
    "set_","authorize_","revoke_","move_","mark_","complete_",
    "pause_","resume_","approve_","db_insert","db_upsert",
    "db_create_","db_alter_","db_update","db_set_","db_link_",
)
_FIND_DESCRIPTION=(
    "Find existing Postmaster tools by purpose or category; returns brief names only. "
    "Call describe for the exact existing input schema."
)


class CompactMCPDenied(PermissionError):
    """Malformed tool request or changed original tool schema."""


def _json_bytes(obj:object)->bytes:
    try:
        raw=json.dumps(
            obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError,ValueError,RecursionError) as exc:
        raise CompactMCPDenied("invalid JSON tool schema or arguments") from exc
    if len(raw)>_MAX_JSON:
        raise CompactMCPDenied("original MCP tool content exceeds bounded budget")
    return raw


def _category(name:str)->str:
    # V9 tool names are stable; category is only a navigation label.
    # No category labels confer grants or change caller identity.
    if name.startswith(("recipient_","list_authorized_","authorize_","revoke_")):
        return "security"
    if name.startswith(("list_tracking_","get_tracking_","tracking_","create_tracked_",
                       "list_tracked_","get_tracked_","revoke_tracked_","list_open_")):
        return "tracking"
    if name.startswith(("db_","database_")):
        return "database"
    if "contact" in name:
        return "contacts"
    if name.startswith(("runtime_","build_","privacy_proxy_","email_security_")):
        return "system"
    if "file" in name or "attachment" in name:
        return "files"
    if "skill" in name or "memory" in name or "memories" in name or "knowledge" in name or "context" in name:
        return "knowledge"
    if "project" in name or "owner" in name or "execution_profile" in name:
        return "projects"
    if "job" in name or "schedul" in name:
        return "scheduler"
    if any(token in name for token in ("mail","draft","reply","follow_up","amp","recipient","calendar_invite")):
        return "mail"
    for category,words in _CATEGORIES:
        if any(word in name for word in words):
            return category
    return "system"


def _risk(name:str)->str:
    if name in _HIGH_RISK:
        return "high"
    if name.startswith(_SIDE_EFFECT_PREFIXES):
        return "write"
    return "read"


def _schema_digest(name:str,schema:dict)->str:
    return hashlib.sha256(_json_bytes({
        "name":name,"input_schema":schema,"contract":"original-v9-mcp-v1",
    })).hexdigest()


class CompactMCPToolFacade:
    """Stable bounded tool directory over SAME original v9 MCPServer handlers.

    Re-resolves every original SDK tool schema on find/describe AND run.
    The original SDK validates the actual args and re-enters the ORIGINAL
    handler with the same Context. Presentation mode is not authorization.
    """

    def __init__(
        self,*,list_original:Callable,
        call_original:Callable,
    )->None:
        if not callable(list_original) or not callable(call_original):
            raise CompactMCPDenied("original MCP server listing and call required")
        self._list_original=list_original
        self._call_original=call_original

    async def _inventory(self)->dict[str,dict]:
        source=await self._list_original()
        if not isinstance(source,(list,tuple)):
            raise CompactMCPDenied("original MCP catalog unavailable")
        result={}
        for tool in source:
            name=getattr(tool,"name",None)
            if not isinstance(name,str) or not _NAME.fullmatch(name):
                raise CompactMCPDenied("invalid original MCP tool identity")
            if name in _GATEWAY:
                continue
            if name in result:
                raise CompactMCPDenied("duplicate original MCP tool identity")
            schema=getattr(tool,"input_schema",None)
            if not isinstance(schema,dict) or schema.get("type")!="object":
                raise CompactMCPDenied("invalid original MCP tool input schema")
            digest=_schema_digest(name,schema)
            description=getattr(tool,"description","") or ""
            title=getattr(tool,"title",None) or name
            if not isinstance(description,str) or not isinstance(title,str):
                raise CompactMCPDenied("invalid original MCP tool description")
            result[name]={
                "name":name,"title":title[:100],
                "summary":" ".join(description.split())[:220],
                "category":_category(name),"risk":_risk(name),
                "schema_digest":digest,"schema":schema,
            }
        return result

    async def find(
        self,query:str="",category:str|None=None,
        limit:int=8,cursor:str|None=None,
    )->dict:
        if (
            type(query) is not str or len(query)>_MAX_QUERY
            or type(limit) is not int or not 1<=limit<=_MAX_RESULTS
            or category is not None and category not in (
                "mail","contacts","files","knowledge","projects",
                "scheduler","tracking","database","security","system",
            )
        ):
            raise CompactMCPDenied("invalid compact tool search")
        all_tools=await self._inventory()
        terms=query.casefold().split()
        def searchable(tool:dict)->str:
            category=tool["category"]
            return " ".join((tool["name"],tool["title"],tool["summary"],
                             category,*_ALIASES.get(category,()))).casefold()
        matches=[
            item for item in all_tools.values()
            if (category is None or item["category"]==category)
            and all(term in searchable(item) for term in terms)
        ]
        def rank(item:dict)->tuple[int,str]:
            text=item["name"].casefold()
            return (-sum(7 if word in text else 2 for word in terms),text)
        matches.sort(key=rank)
        signature=hashlib.sha256(_json_bytes({
            "query":query,"category":category,"limit":limit,
            "items":[(x["name"],x["schema_digest"]) for x in matches],
        })).hexdigest()[:16]
        offset=0
        if cursor is not None:
            match=_CURSOR.fullmatch(cursor) if type(cursor) is str else None
            if match is None or not hmac.compare_digest(match.group(1),signature):
                raise CompactMCPDenied("stale or foreign catalog search cursor")
            offset=int(match.group(2))
            if offset<=0 or offset>=len(matches):
                raise CompactMCPDenied("invalid catalog page cursor")
        page=matches[offset:offset+limit]
        return {
            "ok":True,"mode":"compact","category":category,
            "results":[{
                "name":x["name"],"title":x["title"],"summary":x["summary"],
                "category":x["category"],"risk":x["risk"],
            } for x in page],
            "next_cursor":(
                f"{signature}:{offset+limit}"
                if offset+limit<len(matches) else None
            ),
            "discovery_does_not_authorize_execution":True,
        }

    async def describe(self,name:str)->dict:
        if type(name) is not str or not _NAME.fullmatch(name) or name in _GATEWAY:
            raise CompactMCPDenied("unknown original MCP tool")
        item=(await self._inventory()).get(name)
        if item is None:
            raise CompactMCPDenied("original MCP tool no longer available")
        return {
            "ok":True,**{k:item[k] for k in (
                "name","title","summary","category","risk","schema_digest"
            )},
            "input_schema":item["schema"],
            "existing_original_approval_and_auth_required":True,
            "note":"Describe is not a permission grant or user confirmation.",
        }

    async def run(
        self,name:str,arguments:dict[str,Any],
        expected_schema_digest:str,context:Context,
    )->Any:
        if (
            type(name) is not str or not _NAME.fullmatch(name)
            or name in _GATEWAY
            or type(arguments) is not dict
            or not isinstance(expected_schema_digest,str)
            or not _DIGEST.fullmatch(expected_schema_digest)
            or not isinstance(context,Context)
        ):
            raise CompactMCPDenied("invalid trusted MCP tool invocation envelope")
        current=(await self._inventory()).get(name)
        if current is None:
            raise CompactMCPDenied("original MCP tool unavailable")
        if not hmac.compare_digest(current["schema_digest"],expected_schema_digest):
            raise CompactMCPDenied("original MCP tool schema changed; describe it again")
        # No copying caller JSON into the logs; prevent unbounded memory use.
        _json_bytes(arguments)
        # Critical: original SDK handler receives the SAME authenticated
        # transport/session Context and executes all the old v9 guards.
        return await self._call_original(name,arguments,context)


def install_v9_compact_tool_mode(mcp:Any,*,mode:str="full")->CompactMCPToolFacade|None:
    """Opt-in once *after* full original v9 runtime tool registration.

    full: a strict no-op (no extra tools, no mutation).
    compact: 3 stable gateway tools plus unchanged direct runtime status.
    Original tools are still callable by existing clients by their exact
    original names; tools/list alone becomes compact for newer clients.
    """
    if mode==_MODE_FULL:
        return None
    if mode!=_MODE_COMPACT:
        raise CompactMCPDenied("tool exposure must be explicitly full or compact")
    if getattr(mcp,"_postmaster_v9_compact_installed",False):
        raise CompactMCPDenied("original compact MCP gateway already installed")
    original_list=mcp.list_tools
    original_call=mcp.call_tool
    facade=CompactMCPToolFacade(
        list_original=original_list,call_original=original_call,
    )

    async def postmaster_compact_find(
        query:str="",category:str|None=None,
        limit:int=8,cursor:str|None=None,
    )->dict:
        """Find original tools by name, Italian/English intent and category."""
        return await facade.find(query=query,category=category,
                                 limit=limit,cursor=cursor)

    async def postmaster_compact_describe(name:str)->dict:
        """Get full exact original JSON input schema for a discovered tool."""
        return await facade.describe(name)

    async def postmaster_compact_invoke(
        name:str,arguments:dict[str,Any],expected_schema_digest:str,
        ctx:Context,
    )->Any:
        """Call an original tool with the SAME original authorization context."""
        return await facade.run(name,arguments,expected_schema_digest,ctx)

    # Only add three facade tools if the same names are not already used
    # by the original full service; avoid silent name hijacking.
    names={tool.name for tool in mcp._tool_manager.list_tools()}
    if names & _GATEWAY:
        raise CompactMCPDenied("compact entrypoint collision in original MCP")
    for func in (
        postmaster_compact_find,postmaster_compact_describe,postmaster_compact_invoke,
    ):
        mcp.add_tool(func,name=func.__name__)
    async def compact_list_tools():
        full=await original_list()
        return [tool for tool in full if tool.name in _GATEWAY|_DIRECT]
    # Only tools/list is narrowed. Original ToolManager authorization and
    # exact call_tool routing, including old clients, are untouched.
    mcp.list_tools=compact_list_tools
    mcp._postmaster_v9_compact_installed=True
    return facade


__all__=[
    "CompactMCPDenied","CompactMCPToolFacade","install_v9_compact_tool_mode",
]
