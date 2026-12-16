"""Default native v10 workspace shell, behind the existing signed Access gateway.

This is the first actual server-rendered frontend based on the approved
horizontal workspace wireframe. No fabricated application records. The
existing independently protected admin/file/consent routes are linked;
unbound domain panels and filters are explicitly unavailable. No JS,
database reads, plugin HTML, session credentials, or direct Core effects.
"""
from __future__ import annotations

import base64
import hashlib
import re
from datetime import date,datetime,time,timedelta,timezone
from zoneinfo import ZoneInfo
from html import escape
from typing import Mapping
from urllib.parse import parse_qsl,urlencode

WORKSPACE_PATH="/workspace/v10"
_SECTIONS=(
    ("overview","Overview","layout",(("overview","Overview"),)),
    ("mail","Mail","mail",(("inbox","Inbox"),("sent","Sent"),("drafts","Drafts"),("spam","Spam"),("archive","Archive"),("trash","Trash"),("compose","Compose"),("contacts","Contacts"),("accounts","Accounts"))),
    ("projects","Projects","folder",(("projects","All projects"),("tags","Tags"))),
    ("tasks","Tasks","calendar",(("agenda","Agenda"),("calendar","Calendar"))),
    ("knowledge","Knowledge","book",(("memories","Memories"),("skills","Skills"),("files","Files"),("database","Database"))),
    ("analytics","Analytics","chart",(("overview","Overview"),("events","All events"),("email","Email"),("links","URL links"),("files","File links"))),
    ("plugins","Plugin Manager","puzzle",(("installed","Installed"),("marketplace","Marketplace"),("upload","Upload ZIP"),("updates","Updates"),("permissions","Permissions"),("logs","Logs"))),
    ("system","System","settings",(("settings","Settings"),("security","Security"),("versions","Versions"),("backup","Backup"),("catalog","MCP Catalog"))),
)
# All icon data is source-owned. No guest-provided SVG or HTML is accepted.
_ICONS={
    "brand":'<path d="M3 9 12 3l9 6v3H3zM3 16h18M3 20h18"/>',
    "layout":'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    "mail":'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
    "folder":'<path d="M3 6h7l2 3h9v10H3z"/>',
    "calendar":'<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M7 3v4M17 3v4M3 10h18m5 5h4"/>',
    "book":'<path d="M12 5c-3-2-6-2-9-1v15c3-1 6-1 9 1 3-2 6-2 9-1V4c-3-1-6-1-9 1zm0 0v15"/>',
    "chart":'<path d="M3 20V4m0 16h18M7 15l4-5 4 2 6-7"/>',
    "puzzle":'<path d="M3 8h6V6a3 3 0 0 1 6 0v2h6v5h-2a3 3 0 0 0 0 6h2v2H3v-6h2a3 3 0 0 0 0-6H3z"/>',
    "settings":'<circle cx="12" cy="12" r="3"/><path d="m10 3-1 3-3 1-3 3 3 2-1 4 3 3 3-1 3 3 3-3-1-3 3-3-3-2 1-4-3-2-3 1z"/>',
    "shield":'<path d="M12 3 4 6v5c0 5 3 8 8 10 5-2 8-5 8-10V6zM9 12l2 2 4-5"/>',
}
_STYLE="""*{box-sizing:border-box}html{color-scheme:dark;--canvas:#101112;--panel:#1b1c1e;--text:#f0f0f2;--muted:#b7b9bf;--line:#494b50;--fill:#303236;--accent:#69acff;--safe:#64cc90}
@media(prefers-color-scheme:light){html{color-scheme:light;--canvas:#f3f4f6;--panel:#fff;--text:#202124;--muted:#565b65;--line:#c8cbd1;--fill:#e9edf3;--accent:#075dbb;--safe:#176f3b}}
body{margin:0;background:var(--canvas);color:var(--text);font:15px/1.5 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}main{max-width:1320px;margin:18px auto;padding:24px;border:1px solid var(--line);border-radius:24px;background:var(--panel)}a{color:inherit;text-decoration:none}a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:3px}a:hover{background:var(--fill)}.head{display:flex;align-items:center;gap:14px}.brand{display:grid;place-items:center;width:48px;height:48px;background:var(--fill);border-radius:10px}.brand svg{width:24px;height:24px}.title{font-size:23px;font-weight:650;line-height:1.2}.sub,.muted,small{color:var(--muted)}.access{margin-left:auto;display:flex;align-items:center;gap:7px;color:var(--safe)}svg{width:19px;height:19px;flex-shrink:0;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}.search{display:flex;gap:8px;margin:22px 0 14px}.search input[type=search]{flex:1;min-width:0;border:1px solid var(--line);border-radius:28px;background:transparent;color:var(--text);font:inherit;padding:12px 18px}.search button{background:var(--fill);color:var(--text);border:1px solid var(--line);border-radius:24px;padding:8px 18px;font:inherit}.nav,.tabs,.modes{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.nav a{display:flex;align-items:center;gap:7px;padding:11px 12px;border:2px solid transparent;border-radius:12px;min-height:44px}.nav a[aria-current=page]{border-color:var(--accent);font-weight:650}.tabs a,.modes a{padding:9px 16px;border-radius:24px;font-weight:550;min-height:42px}.tabs a[aria-current=page],.modes a[aria-current=page]{background:var(--fill)}hr{border:0;border-top:1px solid var(--line);margin:24px 0}.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:14px 0}.filters label{display:block;color:var(--muted)}.filters select{width:100%;margin-top:5px;border:1px solid var(--line);border-radius:22px;background:transparent;color:var(--muted);padding:10px 12px;font:inherit;opacity:1}.heading{display:flex;align-items:center;gap:10px;justify-content:space-between;margin:16px 0}h1{font-size:25px;margin:0}h2{font-size:17px;margin:0 0 8px}.panel{padding:18px;border:1px solid var(--line);border-radius:13px;margin:12px 0}.panel p{margin:5px 0 12px}.links{display:grid;gap:8px}.links a{padding:12px;border:1px solid var(--line);border-radius:10px}.links small{display:block}.task-calendar{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px}.task-day{min-height:90px;padding:12px;border:1px solid var(--line);border-radius:10px;overflow-wrap:anywhere}.task-day h2{font-size:14px}.task-day a{color:var(--accent)}.data-scroll{overflow:auto}.data-table{width:100%;border-collapse:collapse}.data-table th,.data-table td{padding:9px;border-bottom:1px solid var(--line);text-align:left;overflow-wrap:anywhere;min-width:110px;max-width:320px}.mail-body{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55;font:inherit}.notice{color:var(--muted);font-size:13px}.skip{position:absolute;left:8px;top:-100px;background:var(--panel);padding:10px}.skip:focus{top:8px}footer{margin-top:24px;padding-top:14px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}@media(max-width:600px){main{margin:0;border-radius:0;padding:16px;border-width:0}.nav{gap:4px}.nav a{padding:9px 7px}.tabs{gap:4px}.tabs a{padding:8px 10px}.title{font-size:20px}.filters{grid-template-columns:1fr}}"""
_CSP="default-src 'none'; style-src 'sha256-"+base64.b64encode(hashlib.sha256(_STYLE.encode("utf-8")).digest()).decode("ascii")+"'; img-src 'none'; script-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"


def _e(value):
    return escape(str(value),quote=True)


def _icon(name):
    return '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">'+_ICONS[name]+"</svg>"


def _url(section,tab=None,mode=None):
    params={"section":section}
    if tab is not None:params["tab"]=tab
    if mode is not None:params["mode"]=mode
    return WORKSPACE_PATH+"?"+urlencode(params)


def _link(section,tab,label,active=False,icon=None,mode=None):
    return '<a href="'+_e(_url(section,tab,mode))+'"'+(' aria-current="page"' if active else '')+'>'+(_icon(icon) if icon else '')+_e(label)+'</a>'


def _filter(label,value):
    # No dummy data/interaction before an authoritative domain adapter.
    return '<label>'+_e(label)+'<select disabled aria-describedby="filter-status"><option>'+_e(value)+'</option></select></label>'


def _links_for(section,tab,available):
    # These are actual existing signed Core endpoints, not new authority.
    # The target page still performs its own role/consent checks.
    all_links={
        "plugins":("Plugin review and permissions","/admin/v10/wit","Open the protected existing plugin review console."),
        "settings":("System settings","/admin/v10/settings","Open the protected existing settings editor."),
        "files":("File Store","/admin/v10/files","Open the protected existing File Store management."),
        "consent":("Resource consent","/owner/v10/wit","Open the protected existing resource-consent page."),
        "mail":("Scheduled mail consent","/owner/v10/mail","Open the protected existing scheduled mail review."),
    }
    keys=()
    if section=="overview":keys=("plugins","settings","files","consent","mail")
    elif section=="plugins" and tab in ("installed","permissions"):keys=("plugins","consent")
    elif section=="system" and tab=="settings":keys=("settings",)
    elif section=="system" and tab=="security":keys=("plugins","consent")
    elif section=="knowledge" and tab=="files":keys=("files",)
    elif section=="tasks":keys=("mail",)
    return [all_links[k] for k in keys if k in available]


def _mail_panel(read,tab,account,q,page,detail=None):
    # The bound Core adapter, not form values, decides authorized accounts.
    accounts=read(action="accounts")["accounts"]
    ids=[row["account_id"] for row in accounts]
    if account and account not in ids:raise ValueError("unapproved account")
    if tab=="accounts":
        return "",'<div class="panel"><h2>Authorized accounts</h2>'+(
            "".join("<p>"+_e(a)+"</p>" for a in ids) or "<p>No approved accounts.</p>")+"</div>"
    role={"inbox":"received","sent":"sent","drafts":"drafts","spam":"spam","archive":"archive","trash":"trash"}[tab]
    options='<option value="">All accounts</option>'+''.join(
        '<option value="'+_e(a)+'"'+(' selected' if a==account else '')+'>'+_e(a)+'</option>' for a in ids)
    filters=('<form class="filters" method="get" action="'+WORKSPACE_PATH+'">'
        '<input type="hidden" name="section" value="mail"><input type="hidden" name="tab" value="'+_e(tab)+'">'
        '<label>Email account<select name="account">'+options+'</select></label>'
        '<label>Search cached mail<input name="q" maxlength="160" value="'+_e(q)+'"></label>'
        '<button type="submit">Apply filters</button></form>')
    def mail_url(**extra):
        params={"section":"mail","tab":tab,"account":account,"q":q,"page":page}
        params.update(extra)
        return WORKSPACE_PATH+"?"+urlencode(params)
    if detail is not None:
        selected,mailbox,uid=detail
        # The detail URL identifies a single message; it never grants an
        # account or changes the host-authorized scope.
        if selected not in ids or account and selected!=account:raise ValueError("unapproved account")
        result=read(action="message",account_id=selected,mailbox=mailbox,uid=uid)
        if result["account_id"]!=selected:raise ValueError("unexpected account")
        row=result["message"]
        back='<a href="'+_e(mail_url())+'">Back to messages</a>'
        if row is None:return filters,back+'<div class="panel">Cached message unavailable.</div>'
        if row.get("mailbox")!=mailbox or row.get("uid")!=uid:raise ValueError("unexpected message")
        content=back+'<article class="panel"><h2>'+_e(str(row.get("subject") or "(No subject)")[:1000])+'</h2>'
        for label,key in (("From","from"),("To","to"),("Cc","cc"),("Date","date")):
            content+='<p><strong>'+label+':</strong> '+_e(str(row.get(key) or "")[:2048])+'</p>'
        content+='<p class="notice">'+_e(selected)+' · '+_e(mailbox)+' · UID '+_e(uid)+'</p>'
        if row.get("content_truncated") or row.get("body_response_truncated"):
            content+='<p class="notice">Cached body is truncated.</p>'
        elif not row.get("body_cached"):
            content+='<p class="notice">Message body not cached; no live fetch performed.</p>'
        # Plain text only. Never render HTML, links, tracking pixels or
        # remote resources supplied by the email itself.
        content+='<pre class="mail-body">'+_e(row.get("body",""))+'</pre></article>'
        return filters,content
    data=read(action="aggregate",folder_role=role,account_id=account or None,text=q,page=page)
    rows=[]
    for row in data["messages"]:
        subject=_e(str(row.get("subject") or "(No subject)")[:300])
        # Respect the same selector limits as the shared Core reader.
        if (row["account_id"] in ids and len(row["mailbox"])<=200
            and re.fullmatch(r"[0-9]{1,20}",row["uid"])):
            href=mail_url(message_account=row["account_id"],mailbox=row["mailbox"],uid=row["uid"])
            if len(href.split("?",1)[1])<=1024:
                subject='<a href="'+_e(href)+'">'+subject+'</a>'
        rows.append('<div class="panel"><h2>'+subject+
            '</h2><p>'+_e(str(row.get("from") or "")[:300])+'</p><small>'+
            _e(str(row.get("date") or "")[:100])+' · '+_e(row["account_id"])+' · '+
            _e(row["mailbox"])+' · UID '+_e(row["uid"])+'</small></div>')
    def page_link(n,label):
        return '<a href="'+_e(WORKSPACE_PATH+"?"+urlencode(
            {"section":"mail","tab":tab,"account":account,"q":q,"page":n}))+'">'+label+'</a>'
    pages=(page_link(page-1,"Previous") if page>1 else "")+(
        page_link(page+1,"Next") if page<50 and page*data["page_size"]<data["total"] else "")
    content='<p class="notice">Cached mail only · '+_e(data["total"])+' messages · Page '+_e(page)+'</p>'
    content+="".join(rows) or '<div class="panel">No matching cached mail.</div>'
    content+='<nav class="tabs" aria-label="Mail pagination">'+pages+'</nav>'
    return filters,content


def _task_panel(read,section,tab,mode,day,tz_name,offset,job_id,completed):
    if section=="projects":
        rows=read(action="projects")["projects"]
        # Never show historical owner IDs or claim all tenant projects
        # are available before the shared association migration is live.
        return '<p class="notice">Current authorized project scope only.</p>'+(
            "".join('<div class="panel"><h2>'+_e(r.get("name",""))+'</h2><p>'+
                _e(r["id"])+' · '+("Active" if r.get("active")==1 else "Inactive")+'</p></div>' for r in rows)
            or '<div class="panel">No project in this scope.</div>')
    tz=ZoneInfo(tz_name)
    def url(**overrides):
        params={"section":"tasks","tab":tab,"tz":tz_name,"completed":"1" if completed else "0"}
        if tab=="calendar":params.update(mode=mode,day=day.isoformat(),offset=offset)
        params.update(overrides)
        return WORKSPACE_PATH+"?"+urlencode(params)
    def link(label,**kw):
        return '<a href="'+_e(url(**kw))+'">'+_e(label)+'</a>'
    def stamp(row):
        return row.get("completed_at_utc") if row.get("status")=="completed" else row.get("next_run_utc")
    def local(value):
        if not value:return None
        dt=datetime.fromisoformat(value)
        if dt.tzinfo is None:raise ValueError("unqualified time")
        return dt.astimezone(tz)
    def task(row):
        dt=local(stamp(row))
        return ('<div class="panel"><h2>'+link(row.get("title","(Untitled)"),job_id=row["id"])+'</h2><p>'+
            _e(row.get("status",""))+' · '+_e(row.get("action_type",""))+' · '+_e(
            dt.strftime("%Y-%m-%d %H:%M %Z") if dt else "Unscheduled")+'</p></div>')
    notice='<p class="notice">Read-only registry · '+_e(tz_name)+' · No automatic execution.</p>'
    if job_id is not None:
        row=read(action="inspect_job",job_id=job_id)["job"]
        if row["id"]!=job_id:raise ValueError("unexpected job")
        history=read(action="job_history",job_id=job_id,limit=30)
        content=link("Back to tasks")+notice+task(row)+'<div class="panel"><h2>History</h2>'
        for event in history["events"]:
            dt=local(event.get("occurred_at_utc"))
            content+='<p>'+_e(event.get("event_type",""))+' · '+_e(dt.isoformat() if dt else "")+'</p>'
        if not history["events"]:content+='<p>No history events.</p>'
        if history["truncated"]:content+='<p>History limited to 30 events.</p>'
        return content+'</div>'
    form=('<form class="filters" method="get" action="'+WORKSPACE_PATH+'">'
          '<input type="hidden" name="section" value="tasks"><input type="hidden" name="tab" value="'+_e(tab)+'">'+
          ('<input type="hidden" name="mode" value="'+_e(mode)+'"><input type="hidden" name="day" value="'+_e(day.isoformat())+'">' if tab=="calendar" else "")+
          '<label>Time zone<input name="tz" value="'+_e(tz_name)+'" maxlength="64"></label>'+
          '<label>Completed<select name="completed"><option value="1"'+(" selected" if completed else "")+'>Show</option>'+
          '<option value="0"'+(" selected" if not completed else "")+'>Hide</option></select></label>'+
          '<button type="submit">Apply</button></form>')
    if tab=="agenda":
        data=read(action="jobs",limit=100)
        counts=read(action="status")
        rows=[r for r in data["jobs"] if completed or r.get("status")!="completed"]
        rows.sort(key=lambda r:(local(stamp(r)) is None,local(stamp(r)) or datetime.max.replace(tzinfo=timezone.utc),r["id"]))
        return form+notice+'<p>'+_e(counts["total"])+' tasks in this scope</p>'+(
            "".join(task(r) for r in rows) or '<div class="panel">No tasks in this view.</div>')+(
            '<p class="notice">Only the first 100 registry rows are shown. Filters apply to this bounded page.</p>' if data["truncated"] else "")
    if mode=="week":
        start=day-timedelta(days=day.weekday())
        end=start+timedelta(days=7)
        previous=start-timedelta(days=7)
        following=end
    else:
        start=day.replace(day=1)
        end=(start.replace(day=28)+timedelta(days=4)).replace(day=1)
        previous=(start-timedelta(days=1)).replace(day=1)
        following=end
    utc=lambda d:datetime.combine(d,time.min,tzinfo=tz).astimezone(timezone.utc).isoformat()
    data=read(action="calendar",start_utc=utc(start),end_utc=utc(end),limit=50,offset=offset)
    by_day={}
    for row in data["jobs"]:
        dt=local(stamp(row))
        if dt is None or not start<=dt.date()<end:raise ValueError("out of period")
        if completed or row.get("status")!="completed":by_day.setdefault(dt.date(),[]).append(row)
    range_links=('<nav class="tabs" aria-label="Calendar period">'+link("Previous period",day=previous.isoformat(),offset=0)+link(
        "Today",day=datetime.now(tz).date().isoformat(),offset=0)+link("Next period",day=following.isoformat(),offset=0)+
        link("Week",mode="week",offset=0)+link("Month",mode="month",offset=0)+'</nav>')
    content=form+notice+range_links+'<h2>'+_e(start.isoformat())+' – '+_e((end-timedelta(days=1)).isoformat())+'</h2>'
    content+='<div class="task-calendar">'
    current=start
    while current<end:
        content+='<section class="task-day"><h2>'+_e(current.strftime("%a %d %b"))+'</h2>'
        for row in by_day.get(current,[]):
            content+=('<p>'+link(row.get("title","(Untitled)"),job_id=row["id"])+'<br><small>'+
                _e(local(stamp(row)).strftime("%H:%M"))+' · '+_e(row.get("status",""))+'</small></p>')
        content+='</section>'
        current+=timedelta(days=1)
    content+='</div><p class="notice">Native scheduled/completed occurrences; recurring future instances are not expanded. Pages are not a frozen snapshot.</p>'
    if offset:content+=link("Previous results",offset=max(0,offset-50))
    if data["next_offset"] is not None and data["next_offset"]<=100000:
        content+=link("Next results",offset=data["next_offset"])
    return content


def _resource_panel(read,tab,q,offset,record_id,view,tag):
    files=tab=="files"
    kind="memory" if tab=="memories" else "skill"
    def url(**extra):
        params={"section":"knowledge","tab":tab}
        if q:params["q"]=q
        if tag:params["tag"]=tag
        if offset:params["resource_offset"]=offset
        params.update(extra)
        return WORKSPACE_PATH+"?"+urlencode(params)
    def link(label,**extra):
        return '<a href="'+_e(url(**extra))+'">'+_e(label)+'</a>'
    def bounded(value,n=300):
        return _e(str(value or "")[:n])
    def plain(value):
        raw=str(value or "")
        return '<pre class="mail-body">'+_e(raw[:16000])+'</pre>'+(
            '<p class="notice">Preview limited to 16,000 characters.</p>' if len(raw)>16000 else "")
    notice='<p class="notice">Read-only · Current authorized project scope only.</p>'
    if record_id is not None:
        row=read(action="inspect",**({"file_id":record_id} if files else {"item_id":record_id}))["file" if files else "item"]
        if row.get("id")!=record_id or not files and row.get("kind")!=kind:
            raise ValueError("unavailable resource")
        content=notice+link("Back to list")+'<div class="panel"><h2>'+bounded(row.get("filename" if files else "title"))+'</h2>'
        if files:
            for label,key in (("File ID","id"),("Media type","media_type"),("Bytes","size_bytes"),
                              ("SHA-256","sha256"),("Updated","updated_at")):
                content+='<p><strong>'+label+':</strong> '+bounded(row.get(key))+'</p>'
            content+=plain(row.get("description"))
            content+='<p>Tags: '+bounded(", ".join(row.get("tags",[])),1000)+'</p>'
            content+='<p class="notice">Metadata only. Existing protected File Store routes retain their independent upload and download permissions.</p>'
        else:
            content+='<p>Revision '+bounded(row.get("revision"))+'</p>'+plain(row.get("content"))
            content+='<nav class="tabs">'+link("Content",record_id=record_id,view="detail")+link(
                "Revisions",record_id=record_id,view="history")+link("Audit",record_id=record_id,view="audit")+'</nav>'
            if view=="history":
                entries=read(action="history",item_id=record_id,limit=10)["revisions"]
                for entry in entries:
                    snap=entry["snapshot"]
                    content+='<div class="panel"><h2>Revision '+bounded(entry.get("revision"))+'</h2>'+bounded(snap.get("title"))+plain(snap.get("content"))+'</div>'
                content+='<p class="notice">Up to 10 authorized revisions.</p>'
            elif view=="audit":
                entries=read(action="audit",item_id=record_id,limit=30)["events"]
                for entry in entries:
                    content+='<p>'+bounded(entry.get("action") or entry.get("event_type"))+' · '+bounded(entry.get("created_at") or entry.get("occurred_at_utc"))+'</p>'
                content+='<p class="notice">Up to 30 authorized audit events; internal payloads omitted.</p>'
        return content+'</div>'
    if files:
        result=read(action="list",limit=21,offset=offset,**({"tag":tag} if tag else {}))
        rows=result["files"]
        form=('<form class="filters" method="get" action="'+WORKSPACE_PATH+'">'
              '<input type="hidden" name="section" value="knowledge"><input type="hidden" name="tab" value="files">'
              '<label>File tag<input name="tag" maxlength="64" value="'+_e(tag)+'"></label>'
              '<button type="submit">Filter files</button></form>')
        if q:
            form+='<p class="notice">Filename search applies to this page only.</p>'
    elif q:
        result=read(action="search",query=q)
        # FTS5 returns ranked chunks, not record snapshots. Preserve
        # first-hit order and show one canonical resource per item.
        seen=set()
        rows=[]
        for hit in result["items"]:
            if hit.get("kind")!=kind:continue
            item_id=hit["item_id"]
            if item_id in seen:continue
            seen.add(item_id)
            row=read(action="inspect",item_id=item_id)["item"]
            if row["id"]!=item_id or row["kind"]!=kind:raise ValueError("unexpected resource")
            rows.append(row)
        form='<p class="notice">Native lexical search · Up to 30 ranked chunks across both kinds, deduplicated and filtered to this tab.</p>'
    else:
        rows=read(action="list",kind=kind,limit=21,offset=offset)["items"]
        form=""
    more=len(rows)>20 and (files or not q)
    visible=rows[:20] if files or not q else rows
    if files and q:visible=[r for r in visible if q.casefold() in str(r.get("filename","")).casefold()]
    content=notice+form
    for row in visible:
        if not files and row.get("kind")!=kind:raise ValueError("unexpected resource kind")
        title=bounded(row.get("filename" if files else "title"))
        content+='<div class="panel"><h2>'+link(str(row.get("filename" if files else "title") or "(Untitled)")[:300],record_id=row["id"])+'</h2>'
        content+=('<p>'+bounded(row.get("size_bytes"))+' bytes · '+bounded(row.get("media_type"))+'</p>' if files
                  else '<p>Revision '+bounded(row.get("revision"))+'</p>')
        content+='</div>'
    if not visible:content+='<div class="panel">No matching resources on this page.</div>'
    if files or not q:
        content+='<nav class="tabs">'+(link("Previous",resource_offset=max(0,offset-20)) if offset else "")+(
            link("Next",resource_offset=offset+20) if more and offset<100000 else "")+'</nav>'
        content+='<p class="notice">Live paginated records; not a frozen snapshot.</p>'
    return content


def _database_panel(read,table,offset,q):
    def link(label,**extra):
        params={"section":"knowledge","tab":"database",**extra}
        return '<a href="'+_e(WORKSPACE_PATH+"?"+urlencode(params))+'">'+_e(label)+'</a>'
    def bounded(value,n=240):
        if value is None:return "NULL"
        raw=str(value)
        return _e(raw[:n])+("…" if len(raw)>n else "")
    notice='<p class="notice">Read-only native database · Current authorized project scope only.</p>'
    if table is None:
        data=read(action="tables")
        rows=data["tables"]
        matches=[r for r in rows if not q or q.casefold() in r["name"].casefold()]
        content=notice+'<p>'+_e(len(matches))+' matching tables · '+_e(data["migration_count"])+' migrations</p>'
        for row in matches[:100]:
            name=row["name"]
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,62}",name) is None:raise ValueError("unexpected table")
            content+='<div class="panel"><h2>'+link(name,table=name)+'</h2><p>'+bounded(row.get("description"),400)+'</p><small>'+bounded(row["row_count"])+' rows · '+bounded(row["column_count"])+' columns</small></div>'
        if not matches:content+='<div class="panel">No matching tables.</div>'
        if len(matches)>100:content+='<p class="notice">First 100 matching tables. Narrow by table name.</p>'
        return content
    schema=read(action="describe",table=table)
    if schema["table"]!=table:raise ValueError("unexpected table")
    columns=schema["columns"]
    names=[c["name"] for c in columns[:12]]
    content=notice+link("Back to tables")+'<div class="panel"><h2>'+_e(table)+'</h2><p>'+bounded(schema.get("description"),1000)+'</p>'
    content+='<h2>Schema</h2>'
    for column in columns[:100]:
        content+='<p>'+bounded(column["name"])+' · '+bounded(column["data_type"])+(" · Required" if column.get("required") else "")+'</p>'
    if len(columns)>100:content+='<p>First 100 columns.</p>'
    content+='</div>'
    if not names:return content+'<p>No declared columns.</p>'
    data=read(action="rows",table=table,columns=names,offset=offset)
    if data["table"]!=table or len(data["rows"])>21:raise ValueError("unexpected rows")
    content+='<div class="panel"><h2>Rows</h2><div class="data-scroll"><table class="data-table"><thead><tr>'
    content+=''.join('<th scope="col">'+_e(n)+'</th>' for n in names)+'</tr></thead><tbody>'
    for row in data["rows"][:20]:
        if any(n not in row for n in names):raise ValueError("unexpected row")
        content+='<tr>'+''.join('<td>'+bounded(row[n])+'</td>' for n in names)+'</tr>'
    content+='</tbody></table></div>'
    if not data["rows"]:content+='<p>No rows on this page.</p>'
    content+='<p class="notice">First 12 columns, 20 rows per page, cell previews limited to 240 characters. Live pages, not a frozen snapshot.</p>'
    if offset:content+=link("Previous rows",table=table,db_offset=max(0,offset-20))
    if len(data["rows"])>20 and offset<100000:content+=link("Next rows",table=table,db_offset=offset+20)
    return content+'</div>'


_EVENT_DOMAINS=(("knowledge","Knowledge"),("scheduler","Scheduler"))
_EVENT_CURSOR=re.compile(r"v1\.[1-9][0-9]{0,5}\.[a-f0-9]{64}")


def _events_panel(read,tab,domain,cursor,q):
    def link(label,selected,**extra):
        params={"section":"analytics","tab":"events","event_domain":selected,**extra}
        if q:params["q"]=q
        return '<a href="'+_e(WORKSPACE_PATH+"?"+urlencode(params))+'"'+(
            ' aria-current="page"' if tab=="events" and selected==domain and not extra else '')+'>'+_e(label)+'</a>'
    def bounded(value):
        if type(value) is not str:raise ValueError("unexpected event header")
        return _e(value[:160])+("…" if len(value)>160 else "")
    content='<p class="notice">Read-only source-HMAC audited events in the current signed scope · No payloads or dispatch.</p>'
    if tab=="events":
        content+='<nav class="tabs" aria-label="Event source">'+''.join(link(label,key) for key,label in _EVENT_DOMAINS)+'</nav>'
    for key,label in _EVENT_DOMAINS:
        if tab=="events" and key!=domain:continue
        limit=5 if tab=="overview" else 20
        result=read(domain=key,cursor=cursor if tab=="events" else None,limit=limit)
        if (result["domain"]!=key or result["source_first_party_HMAC_audited"] is not True
            or result["guest_dispatch_or_replay_authorized"] is not False
            or result["plaintext_source_payload_returned"] is not False
            or type(result["events"]) is not list or len(result["events"])>limit
            or type(result["has_more"]) is not bool):raise ValueError("unexpected event inventory")
        rows=result["events"]
        visible=[r for r in rows if not q or q.casefold() in r["event_name"].casefold()]
        content+='<div class="panel"><h2>'+_e(label)+'</h2>'
        content+='<p>'+_e(len(visible))+' events on this page'+(' matching the filter' if q else '')+'</p>'
        if visible:
            content+='<div class="data-scroll"><table class="data-table"><thead><tr><th scope="col">Event</th><th scope="col">Occurred (UTC)</th><th scope="col">Resource ID</th><th scope="col">Event ID</th></tr></thead><tbody>'
            for row in visible:
                content+='<tr>'+''.join('<td>'+bounded(row[field])+'</td>' for field in ("event_name","occurred_utc","resource_id","event_id"))+'</tr>'
            content+='</tbody></table></div>'
        else:content+='<p>No matching events on this page.</p>'
        if tab=="overview":
            content+=link("Browse "+label+" events",key)
        else:
            if cursor:content+=link("First page",key)
            if result["has_more"]:
                follow=result["next_cursor"]
                if type(follow) is not str or _EVENT_CURSOR.fullmatch(follow) is None or follow==cursor:
                    raise ValueError("unexpected event cursor")
                content+=link("Next events",key,event_cursor=follow)
        content+='</div>'
    return content+'<p class="notice">Source order, not a global event count. Search filters event names on the displayed pages only. Email, URL and file analytics are not connected here.</p>'


def render_workspace(environ:Mapping,*,available:frozenset[str],start_response,mail_read=None,tasks_read=None,
                     knowledge_read=None,files_read=None,database_read=None,events_read=None):
    """Call only inside the original authenticated gateway and response fence."""
    method=environ.get("REQUEST_METHOD")
    if method not in ("GET","HEAD"):
        return _response(start_response,"405 Method Not Allowed","Method not allowed.",method,allow=True)
    try:
        raw=environ.get("QUERY_STRING","")
        if type(raw) is not str or len(raw)>1024 or not raw.isascii():raise ValueError()
        pairs=parse_qsl(raw,keep_blank_values=True,strict_parsing=True,max_num_fields=9,encoding="utf-8",errors="strict")
        values=dict(pairs)
        if len(values)!=len(pairs) or set(values)-{"section","tab","mode","q","account","page","message_account","mailbox","uid","day","tz","offset","job_id","completed","record_id","view","resource_offset","tag","table","db_offset","event_domain","event_cursor"}:raise ValueError()
        section=values.get("section","overview")
        selected=next((s for s in _SECTIONS if s[0]==section),None)
        if selected is None:raise ValueError()
        tab=values.get("tab",selected[3][0][0])
        label=next((name for key,name in selected[3] if key==tab),None)
        if label is None:raise ValueError()
        mode=values.get("mode","week")
        if mode not in ("week","month") or ("mode" in values and (section,tab)!=("tasks","calendar")):raise ValueError()
        mail_bound=mail_read is not None and section=="mail" and tab in (
            "inbox","sent","drafts","spam","archive","trash","accounts")
        if ("account" in values or "page" in values) and (not mail_bound or tab=="accounts"):raise ValueError()
        account=values.get("account","")
        if len(account)>128 or any(ord(c)<32 or ord(c)==127 for c in account):raise ValueError()
        raw_page=values.get("page","1")
        if not raw_page.isascii() or not raw_page.isdigit() or len(raw_page)>2:raise ValueError()
        page=int(raw_page)
        if not 1<=page<=50:raise ValueError()
        detail=None
        detail_keys={"message_account","mailbox","uid"}
        if detail_keys&set(values):
            if (not mail_bound or tab=="accounts" or not detail_keys<=set(values)):raise ValueError()
            # Keep the selected section tuple intact for tab navigation.
            message_account,mailbox,uid=(values[k] for k in ("message_account","mailbox","uid"))
            if (not 1<=len(message_account)<=128 or not 1<=len(mailbox)<=200
                or any(ord(c)<32 or ord(c)==127 for c in message_account+mailbox)
                or re.fullmatch(r"[0-9]{1,20}",uid) is None):raise ValueError()
            detail=(message_account,mailbox,uid)
        tasks_bound=tasks_read is not None and (section,tab) in (
            ("tasks","agenda"),("tasks","calendar"),("projects","projects"))
        task_keys={"day","tz","offset","job_id","completed"}
        if task_keys&set(values) and (not tasks_bound or section!="tasks"):raise ValueError()
        if {"day","offset"}&set(values) and tab!="calendar":raise ValueError()
        tz_name=values.get("tz","UTC")
        if not re.fullmatch(r"[A-Za-z0-9_+/-]{1,64}",tz_name) or any(
            x in ("",".","..") for x in tz_name.split("/")):raise ValueError()
        try:
            tz=ZoneInfo(tz_name)
        except Exception:raise ValueError()
        raw_day=values.get("day",datetime.now(tz).date().isoformat())
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",raw_day) is None:raise ValueError()
        day=date.fromisoformat(raw_day)
        if not 1901<=day.year<=9997:raise ValueError()
        raw_offset=values.get("offset","0")
        if re.fullmatch(r"[0-9]{1,6}",raw_offset) is None:raise ValueError()
        offset=int(raw_offset)
        if offset>100000 or offset%50:raise ValueError()
        job_id=values.get("job_id")
        if job_id is not None and re.fullmatch(r"[A-Za-z0-9._:@/+%-]{1,128}",job_id) is None:raise ValueError()
        completed=values.get("completed","1")
        if completed not in ("0","1"):raise ValueError()
        q=values.get("q","").strip()
        if len(q)>160 or any(ord(c)<32 or ord(c)==127 for c in q):raise ValueError()
        resource_bound=section=="knowledge" and (
            tab in ("memories","skills") and knowledge_read is not None or
            tab=="files" and files_read is not None)
        if {"record_id","view","resource_offset","tag"}&set(values) and not resource_bound:raise ValueError()
        record_id=values.get("record_id")
        if record_id is not None and re.fullmatch(r"[A-Za-z0-9._:@/+%-]{1,128}",record_id) is None:raise ValueError()
        view=values.get("view","detail")
        if view not in ("detail","history","audit") or "view" in values and (record_id is None or tab=="files"):raise ValueError()
        resource_raw=values.get("resource_offset","0")
        if re.fullmatch(r"[0-9]{1,6}",resource_raw) is None:raise ValueError()
        resource_offset=int(resource_raw)
        if resource_offset>100000 or resource_offset%20 or (q and tab!="files" and resource_offset):raise ValueError()
        tag=values.get("tag","")
        if "tag" in values and tab!="files" or len(tag)>64 or any(ord(c)<32 or ord(c)==127 for c in tag):raise ValueError()
        database_bound=database_read is not None and (section,tab)==("knowledge","database")
        if {"table","db_offset"}&set(values) and not database_bound:raise ValueError()
        db_table=values.get("table")
        if db_table is not None and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,62}",db_table) is None:raise ValueError()
        db_raw=values.get("db_offset","0")
        if re.fullmatch(r"[0-9]{1,6}",db_raw) is None:raise ValueError()
        db_offset=int(db_raw)
        if db_offset>100000 or db_offset%20 or (db_table is None and "db_offset" in values):raise ValueError()
        if database_bound and db_table is not None and q:raise ValueError()
        events_bound=events_read is not None and section=="analytics" and tab in ("overview","events")
        if {"event_domain","event_cursor"}&set(values) and (not events_bound or tab!="events"):raise ValueError()
        event_domain=values.get("event_domain","knowledge")
        if event_domain not in dict(_EVENT_DOMAINS):raise ValueError()
        event_cursor=values.get("event_cursor")
        if event_cursor is not None and ("event_domain" not in values or _EVENT_CURSOR.fullmatch(event_cursor) is None):raise ValueError()
    except (ValueError,TypeError):
        return _response(start_response,"400 Bad Request","Invalid workspace navigation.",method)
    nav="".join(_link(key,None,name,key==section,icon) for key,name,icon,_ in _SECTIONS)
    def tab_link(key,name):
        if mail_bound and key in ("inbox","sent","drafts","spam","archive","trash"):
            href=WORKSPACE_PATH+"?"+urlencode({"section":"mail","tab":key,"account":account})
            return '<a href="'+_e(href)+'"'+(' aria-current="page"' if key==tab else '')+'>'+_e(name)+'</a>'
        return _link(section,key,name,key==tab)
    tabs="".join(tab_link(key,name) for key,name in selected[3])
    filters=""
    if section in ("mail","projects","tasks","knowledge","analytics") and (section,tab) not in (("mail","accounts"),("projects","tags")):
        filters='<div class="filters">'+_filter("Project","All projects")+_filter("Project tag","All tags")
        if section=="mail" or (section,tab)==("analytics","email"):filters+=_filter("Email account","All accounts")
        filters+='</div><p class="notice" id="filter-status">Resource filters will be enabled when the authoritative domain adapter is connected.</p>'
    modes=""
    if (section,tab)==("tasks","calendar"):
        modes='<nav class="modes" aria-label="Calendar range">'+_link(section,tab,"Week",mode=="week",mode="week")+_link(section,tab,"Month",mode=="month",mode="month")+'</nav>'
    links=_links_for(section,tab,available)
    if q:
        # Only search real navigation destinations; never pretend to query
        # mail or persistent resources that are not integrated yet.
        query=q.casefold()
        links=[entry for entry in links if query in (entry[0]+" "+entry[2]).casefold()]
        matches=[(key,name) for key,name in selected[3] if query in name.casefold()]
        results='<div class="panel"><h2>Section navigation results</h2>'+("".join(_link(section,k,n) for k,n in matches) or "<p>No matching tabs.</p>")+'</div>'
    else:results=""
    content='<div class="panel"><h2>Application panel not yet connected</h2><p class="muted">This section follows the approved v10 navigation. Its full application service is not available in this workspace build. No example records or invented counts are shown.</p></div>'
    if mail_bound:
        try:
            filters,content=_mail_panel(mail_read,tab,account,q,page,detail)
        except Exception:
            return _response(start_response,"403 Forbidden","Cached mail unavailable.",method)
        results=""
    if tasks_bound:
        try:
            content=_task_panel(tasks_read,section,tab,mode,day,tz_name,offset,job_id,completed=="1")
        except Exception:
            return _response(start_response,"403 Forbidden","Tasks or project unavailable.",method)
        filters='<p class="notice">Current authorized project scope. Shared project/tag filters are not yet connected.</p>'
        modes=""
    if resource_bound:
        try:
            content=_resource_panel(files_read if tab=="files" else knowledge_read,tab,q,resource_offset,record_id,view,tag)
        except Exception:
            return _response(start_response,"403 Forbidden","Resource unavailable.",method)
        filters='<p class="notice">Shared project/tag associations are not yet connected.</p>'
        results=""
    if database_bound:
        try:
            content=_database_panel(database_read,db_table,db_offset,q)
        except Exception:
            return _response(start_response,"403 Forbidden","Database unavailable.",method)
        filters='<p class="notice">Shared project/tag associations are not yet connected.</p>'
        results=""
    if events_bound:
        try:
            content=_events_panel(events_read,tab,event_domain,event_cursor,q)
        except Exception:
            return _response(start_response,"403 Forbidden","Events unavailable.",method)
        filters='<p class="notice">Current authorized scope. Shared project/tag associations are not yet connected.</p>'
        results=""
    if links:
        content+='<div class="panel"><h2>Existing protected Core pages</h2><p class="notice">Access to each page depends on its existing role and consent policy.</p><div class="links">'+''.join('<a href="'+_e(path)+'">'+_e(name)+'<small>'+_e(description)+'</small></a>' for name,path,description in links)+'</div></div>'
    mail_search=mail_bound and tab!="accounts"
    account_search_field=('<input type="hidden" name="account" value="'+_e(account)+'">') if mail_search else ""
    if events_bound and tab=="events":
        account_search_field='<input type="hidden" name="event_domain" value="'+_e(event_domain)+'">'
    search_label=("Search cached mail" if mail_search else "Filter filenames on this page" if resource_bound and tab=="files"
                  else "Search native knowledge" if resource_bound else "Search table names" if database_bound else "Filter event names on page" if events_bound else "Search section navigation")
    body=('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Postmaster v10 Workspace</title><style>'+_STYLE+'</style></head><body><a class="skip" href="#content">Skip to content</a><main><header><div class="head"><div class="brand">'+_icon("brand")+'</div><div><div class="title">Postmaster</div><div class="sub">v10 · Workspace</div></div><div class="access">'+_icon("shield")+'<span>Access verified</span></div></div><form class="search" method="get" action="'+WORKSPACE_PATH+'"><input type="hidden" name="section" value="'+_e(section)+'"><input type="hidden" name="tab" value="'+_e(tab)+'">'+('<input type="hidden" name="mode" value="'+_e(mode)+'">' if (section,tab)==("tasks","calendar") else '')+account_search_field+'<input type="search" name="q" aria-label="'+search_label+'" placeholder="'+search_label+'..." maxlength="160" value="'+_e(q)+'"><button type="submit">Search</button></form><nav class="nav" aria-label="Main navigation">'+nav+'</nav></header><hr><nav class="tabs" aria-label="Section navigation">'+tabs+'</nav>'+filters+'<section id="content"><div class="heading"><h1>'+_e("Tasks" if section=="tasks" else "Analytics" if section=="analytics" and tab=="overview" else label)+'</h1><span class="muted">Integration candidate</span></div>'+modes+results+content+'</section><footer>Native workspace · Preproduction only · Cloudflare Access · Existing protected recovery routes remain independent</footer></main></body></html>')
    return _response(start_response,"200 OK",body,method)


def _response(start,status,text,method,allow=False):
    data=text.encode("utf-8")
    headers=[("Content-Type","text/html; charset=utf-8"),("Content-Length",str(len(data))),
             ("Cache-Control","no-store, private, max-age=0"),("X-Frame-Options","DENY"),
             ("X-Content-Type-Options","nosniff"),("Referrer-Policy","no-referrer"),
             ("Content-Security-Policy",_CSP)]
    if allow:headers.append(("Allow","GET, HEAD"))
    start(status,headers)
    # The verified ASGI adapter requires zero HEAD response bytes while
    # preserving the corresponding representation Content-Length.
    return [] if method=="HEAD" else [data]
