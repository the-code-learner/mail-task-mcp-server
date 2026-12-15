"""First-party, opt-in Core ORIGINAL v9 scheduled-mail owner browser.

Served ONLY by the already authenticated CoreSignedWitAccessGateway WSGI /
CoreV10SignedBrowserASGI path. The source-pinned grant inventory comes from
the trusted Core, not a URL, form field, MCP request or plugin. POST requires
a same-session HMAC CSRF and per-grant HMAC claim reference, verified HTTPS
origin and a genuine checked confirmation; the existing RS256 Access bridge
and original-owner mapping reauthorize the actual journal write/revoke.
Never calls SMTP or starts an autonomous worker.
"""
from __future__ import annotations

import hashlib
import hmac
from html import escape
import json
import re
import secrets
from typing import Callable,Mapping
from urllib.parse import parse_qs

from .plugin_access_jwt_v10 import (
    CoreRequestIdentity,AccessAuthenticationDenied,
)
from .core_v10_authenticated_mail_consent import (
    AuthenticatedOriginalMailOwnerConsentV10,V10OwnerMailConsentDenied,
)
from .core_v10_scheduled_smtp_guard import (
    OriginalScheduledSMTPSourceGrantV10,
)
from .core_v10_scheduled_mail_source_inventory import (
    SourcePinnedOriginalScheduledMailInventoryV10,
    V10OriginalMailSourceInventoryDenied,
)

_MAIL="/owner/v10/mail"
_MAX=4096
_SHA=re.compile(r"[0-9a-f]{64}\Z")
_EVENT=re.compile(r"[0-9a-f]{64}\Z")
_SLOTS=64


class V10ScheduledMailPageDenied(PermissionError):
    """The host cannot establish an exact original scheduled mail consent."""


class CoreOriginalScheduledMailOwnerWSGI:
    """A REAL Core-verified owner browser page, never a public mail API."""

    def __init__(
        self,*,authority:AuthenticatedOriginalMailOwnerConsentV10,
        trusted_identity:Callable[[Mapping],CoreRequestIdentity],
        trusted_source_grants:Callable[
            [CoreRequestIdentity],tuple[OriginalScheduledSMTPSourceGrantV10,...],
        ],
        allowed_origin:str,csrf_host_key:bytes,
        trusted_source_inventory:SourcePinnedOriginalScheduledMailInventoryV10|None=None,
        review_only_mode:bool=False,
        trusted_signed_cross_wal_recovery:Callable[
            [Mapping[str,str]],Mapping[str,object],
        ]|None=None,
        explicit_development_opt_in:bool=False,
    ):
        if (
            not isinstance(authority,AuthenticatedOriginalMailOwnerConsentV10)
            or not callable(trusted_identity)
            or not callable(trusted_source_grants)
            or type(allowed_origin) is not str
            or re.fullmatch(
                r"https://[a-zA-Z0-9.-]+(?::[1-9][0-9]{0,4})?",
                allowed_origin,
            ) is None
            or type(csrf_host_key) is not bytes
            or len(csrf_host_key)!=32
            or explicit_development_opt_in is not True
            or type(review_only_mode) is not bool
            or (trusted_signed_cross_wal_recovery is not None
                and (review_only_mode is not True
                     or not callable(trusted_signed_cross_wal_recovery)))
            or (trusted_source_inventory is not None
                and (not isinstance(
                    trusted_source_inventory,SourcePinnedOriginalScheduledMailInventoryV10
                )
                or trusted_source_grants is not trusted_source_inventory
                or trusted_source_inventory.authority is not authority))
        ):
            raise TypeError("independent trusted signed Core mail owner page required")
        self._authority=authority
        self._identity=trusted_identity
        self._grants=trusted_source_grants
        self._origin=allowed_origin
        self._csrf_key=csrf_host_key
        self._source=trusted_source_inventory
        self._review_only_mode=review_only_mode
        self._trusted_recovery=trusted_signed_cross_wal_recovery

    def _seal(self,domain:str,ctx:CoreRequestIdentity,*values:str)->str:
        data=json.dumps(
            ["postmaster.v10.owner.mail.browser.v1",domain,self._origin,
             ctx.caller.tenant_id,ctx.caller.principal_id,
             ctx.host_session_id,*values],
            ensure_ascii=True,separators=(",",":"),
        ).encode("ascii")
        return hmac.new(self._csrf_key,data,hashlib.sha256).hexdigest()

    def _authenticated(self,environ:Mapping)->CoreRequestIdentity:
        if (
            environ.get("wsgi.url_scheme")!="https"
            or environ.get("HTTP_HOST")!=self._origin.removeprefix("https://")
            or environ.get("SCRIPT_NAME") not in (None,"")
            or environ.get("QUERY_STRING") not in (None,"")
        ):
            raise V10ScheduledMailPageDenied("trusted original HTTPS route unavailable")
        ctx=self._identity(environ)
        if not isinstance(ctx,CoreRequestIdentity):
            raise V10ScheduledMailPageDenied("missing signed Core HTTP identity")
        # A direct non-gateway call cannot insert the original object-keyed
        # Core request identity, and even a genuine session is reverified.
        raw=environ.get("HTTP_CF_ACCESS_JWT_ASSERTION")
        if type(raw) is not str:
            raise V10ScheduledMailPageDenied("actual signed owner token unavailable")
        verified=self._authority._bridge.authenticate_headers({
            "Cf-Access-Jwt-Assertion":raw,
        })
        if ctx!=verified:
            raise V10ScheduledMailPageDenied("signed owner session changed")
        return ctx

    def _inventory(
        self,ctx:CoreRequestIdentity,
    )->tuple[OriginalScheduledSMTPSourceGrantV10,...]:
        try:
            grants=self._grants(ctx)
            owner=self._authority._owner(ctx)
        except Exception as exc:
            raise V10ScheduledMailPageDenied(
                "trusted owner source inventory unavailable"
            ) from exc
        if (
            type(grants) is not tuple
            or len(grants)>_SLOTS
            or type(owner) is not str
            or not owner
            or any(
                not isinstance(g,OriginalScheduledSMTPSourceGrantV10)
                or g.original_owner_id!=owner
                or not _SHA.fullmatch(g.original_manifest_sha256)
                or not _SHA.fullmatch(g.original_message_sha256)
                for g in grants
            )
            or len({g.original_job_id for g in grants})!=len(grants)
        ):
            raise V10ScheduledMailPageDenied(
                "original source-pinned mail inventory does not belong to owner"
            )
        return grants

    def _claim(self,ctx:CoreRequestIdentity,g:OriginalScheduledSMTPSourceGrantV10)->str:
        # Never put original job IDs, recipients or sender into wire forms.
        return self._seal(
            "original-scheduled-job",ctx,
            g.original_job_id,g.original_owner_id,
            g.original_manifest_sha256,g.original_message_sha256,
            g.original_generation_sha256,g.original_approved_payload_sha256,
            g.original_replay_sha256,
        )

    def _fields(self,environ:Mapping,ctx:CoreRequestIdentity)->dict[str,str]:
        if (
            environ.get("HTTP_ORIGIN")!=self._origin
            or environ.get("CONTENT_TYPE")!="application/x-www-form-urlencoded"
            or environ.get("HTTP_SEC_FETCH_SITE") not in (None,"same-origin")
        ):
            raise V10ScheduledMailPageDenied("original owner HTTPS browser origin denied")
        size=environ.get("CONTENT_LENGTH")
        if type(size) is not str or not size.isdecimal() or not 1<=int(size)<=_MAX:
            raise V10ScheduledMailPageDenied("unbounded original mail owner form")
        stream=environ.get("wsgi.input")
        if stream is None or not callable(getattr(stream,"read",None)):
            raise V10ScheduledMailPageDenied("original browser form body unavailable")
        raw=stream.read(int(size))
        if type(raw) is not bytes or len(raw)!=int(size) or b"\x00" in raw:
            raise V10ScheduledMailPageDenied("untrusted original mail owner form bytes")
        try:
            parsed=parse_qs(
                raw.decode("utf-8","strict"),
                strict_parsing=True,keep_blank_values=False,
                max_num_fields=4,encoding="utf-8",errors="strict",
            )
        except (UnicodeError,ValueError) as exc:
            raise V10ScheduledMailPageDenied(
                "invalid original mail owner form encoding"
            ) from exc
        if (
            set(parsed)!={"csrf","claim","event","confirm"}
            or any(len(v)!=1 or len(v[0])>128 for v in parsed.values())
        ):
            raise V10ScheduledMailPageDenied(
                "unexpected or repeated original mail owner input"
            )
        form={k:v[0] for k,v in parsed.items()}
        if (
            not _SHA.fullmatch(form["csrf"])
            or not hmac.compare_digest(form["csrf"],self._seal("csrf",ctx))
            or not _SHA.fullmatch(form["claim"])
            or not _EVENT.fullmatch(form["event"])
            or form["confirm"]!="yes"
        ):
            raise V10ScheduledMailPageDenied(
                "signed owner session CSRF or explicit checkbox denied"
            )
        return form

    @staticmethod
    def _html(content:str,*,title:str)->bytes:
        # No client-side JS, third-party URLs or links. No mail body in HTML.
        return (
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            "<title>"+escape(title)+"</title><main>"
            "<h1>"+escape(title)+"</h1>"+content+"</main></html>"
        ).encode("utf-8")

    def __call__(self,environ:dict,start_response:Callable)->list[bytes]:
        nonce=secrets.token_urlsafe(18)
        headers=[
            ("Content-Type","text/html; charset=utf-8"),
            ("Cache-Control","no-store, private, max-age=0"),
            ("Pragma","no-cache"),
            ("X-Frame-Options","DENY"),
            ("X-Content-Type-Options","nosniff"),
            ("Referrer-Policy","no-referrer"),
            ("Content-Security-Policy",
             "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
             "form-action 'self'; style-src 'nonce-"+nonce+"'"),
        ]
        status="200 OK"
        try:
            ctx=self._authenticated(environ)
            grants=self._inventory(ctx)
            path=environ.get("PATH_INFO")
            method=environ.get("REQUEST_METHOD")
            if method=="GET" and path==_MAIL:
                fields=[]
                csrf=self._seal("csrf",ctx)
                recovery_by_job={}
                if self._trusted_recovery is not None:
                    # Only the existing HTTPS/RS256 JWT protected owner
                    # page receives these exact aggregate states. The host
                    # callback independently re-verifies the same signed
                    # header, full original v9 V3 source and native WAL.
                    summary=self._trusted_recovery(headers={
                        "Cf-Access-Jwt-Assertion":
                            environ["HTTP_CF_ACCESS_JWT_ASSERTION"],
                    })
                    if (
                        type(summary) is not dict
                        or set(summary)!={
                            "held_without_transport",
                            "uncertain_manual_review_only",
                            "accepted_observation_only",
                            "source_owned_job_count",
                            "source_owned_recovery_rows",
                            "automatic_replay_allowed",
                            "smtp_or_mail_worker_started",
                            "production_ready",
                            "live_cutover_authorized",
                        }
                        or any(
                            type(summary[k]) is not int or
                            not 0<=summary[k]<=len(grants)
                            for k in (
                                "held_without_transport",
                                "uncertain_manual_review_only",
                                "accepted_observation_only",
                                "source_owned_job_count",
                            )
                        )
                        or summary["source_owned_job_count"]!=len(grants)
                        or (
                            summary["held_without_transport"]+
                            summary["uncertain_manual_review_only"]+
                            summary["accepted_observation_only"]
                            !=len(grants)
                        )
                        or any(summary[k] is not False for k in (
                            "automatic_replay_allowed",
                            "smtp_or_mail_worker_started",
                            "production_ready",
                            "live_cutover_authorized",
                        ))
                    ):
                        raise V10ScheduledMailPageDenied(
                            "original signed recovery source status unavailable"
                        )
                    # Bind every classification to the exact full source
                    # grant already independently authenticated for this
                    # browser, not display index or message SHA alone.
                    ordered=tuple(sorted(grants,key=lambda grant:grant.original_job_id))
                    rows=summary["source_owned_recovery_rows"]
                    if (
                        type(rows) is not tuple or len(rows)!=len(ordered)
                        or any(type(row) is not tuple or len(row)!=2
                               or type(row[0]) is not str
                               or not hmac.compare_digest(row[0],self._authority._digest_grant(grant))
                               or row[1] not in ("held","quarantined","acknowledged_read_only")
                               for row,grant in zip(rows,ordered))
                    ):
                        raise V10ScheduledMailPageDenied("original signed recovery job binding unavailable")
                    states=tuple(row[1] for row in rows)
                    if (
                        states.count("held")!=summary["held_without_transport"]
                        or states.count("quarantined")!=summary["uncertain_manual_review_only"]
                        or states.count("acknowledged_read_only")!=summary["accepted_observation_only"]
                    ):
                        raise V10ScheduledMailPageDenied("original signed recovery job counts differ")
                    recovery_by_job={grant.original_job_id:state for grant,state in zip(ordered,states)}
                    fields.append(
                        '<section><h2>Original crash recovery, read-only</h2>'
                        '<p>Held original jobs: '
                        +str(summary["held_without_transport"])+'</p>'
                        '<p>Uncertain jobs for manual review: '
                        +str(summary["uncertain_manual_review_only"])+'</p>'
                        '<p>Recorded SMTP acknowledgements, observation only: '
                        +str(summary["accepted_observation_only"])+'</p>'
                        '<p>Automatic delivery and replay are disabled. '
                        'A prior attempt may have reached the provider. '
                        'Never resend an original uncertain operation.</p>'
                        '</section>'
                    )
                for i,g in enumerate(grants,1):
                    claim=self._claim(ctx,g)
                    state=self._authority.status_for_grant(grant=g)
                    action=(
                        "/approve" if state=="not-approved" else
                        "/revoke" if state=="approved" else None
                    )
                    fields.append(
                        '<section><h2>Scheduled mail '+str(i)+'</h2>'
                        "<p>Original approved message fingerprint: "
                        +escape(g.original_message_sha256[:16])+"</p>"
                        +"<p>"+("Historical consent (not send authority): " if self._trusted_recovery is not None
                         else "Consent: ")+escape(state)+"</p>"
                    )
                    recovery=recovery_by_job.get(g.original_job_id)
                    if self._trusted_recovery is not None:
                        if recovery is None:
                            raise V10ScheduledMailPageDenied("original signed recovery row missing")
                        notice={
                            "held":"Recovery status: held; automatic sending is disabled. A new operation needs separate signed owner authorization.",
                            "quarantined":"Recovery status: uncertain, manual review only. The original message may already have been delivered; never resend this operation.",
                            "acknowledged_read_only":"Recovery status: recorded SMTP acknowledgement only; this does not prove recipient delivery. Never resend this operation.",
                        }[recovery]
                        fields.append("<p>"+escape(notice)+"</p>")
                    if state=="already-claimed":
                        mail=self._authority.journal.read_original(
                            original_job_id=g.original_job_id,
                        )
                        notice={
                            "in_doubt":"Delivery outcome uncertain; original message may already have been delivered. Never retry automatically.",
                            "accepted":"SMTP acceptance confirmed; never resend this original email.",
                            "operator_review":"The uncertain original email is quarantined for manual review; never retry automatically.",
                        }.get(mail.state)
                        if notice is None:
                            raise V10ScheduledMailPageDenied("invalid original claimed SMTP state")
                        # Do not let a locally accepted SMTP row override
                        # the cross-WAL classification of an incomplete job.
                        if self._trusted_recovery is None or mail.state=="operator_review":
                            fields.append("<p>"+escape(notice)+"</p>")
                        if mail.state=="in_doubt" and (recovery is None or recovery=="quarantined"):
                            event=self._seal("original-uncertain-review-event",ctx,claim)
                            fields.append(
                                '<form method="post" action="'+_MAIL+'/review">'
                                '<input type="hidden" name="csrf" value="'+csrf+'">'
                                '<input type="hidden" name="claim" value="'+claim+'">'
                                '<input type="hidden" name="event" value="'+event+'">'
                                '<label><input required type="checkbox" name="confirm" value="yes">'
                                "I acknowledge possible prior delivery; hold for manual review, never retry."
                                '</label><button type="submit">Quarantine for review</button></form>'
                            )
                    if self._source is not None:
                        preview_event=self._seal(
                            "original-source-preview-event",ctx,claim,
                        )
                        fields.append(
                            '<form method="post" action="'+_MAIL+'/preview">'
                            '<input type="hidden" name="csrf" value="'+csrf+'">'
                            '<input type="hidden" name="claim" value="'+claim+'">'
                            '<input type="hidden" name="event" value="'+preview_event+'">'
                            '<input type="hidden" name="confirm" value="yes">'
                            '<button type="submit">Preview approved message safely</button>'
                            '</form>'
                        )
                    if action is not None and not self._review_only_mode:
                        # Bound to THIS one original job + signed owner session.
                        event=self._seal("explicit-owner-event",ctx,claim)
                        fields.append(
                            '<form method="post" action="'+_MAIL+action+'">'
                            '<input type="hidden" name="csrf" value="'+csrf+'">'
                            '<input type="hidden" name="claim" value="'+claim+'">'
                            '<input type="hidden" name="event" value="'+event+'">'
                            '<label><input required type="checkbox" '
                            'name="confirm" value="yes">'
                            +("I explicitly approve this previously scheduled email"
                              if action=="/approve" else
                              "I revoke the remaining permission for this email")+
                            '</label><button type="submit">'
                            +("Approve" if action=="/approve" else "Revoke")+
                            "</button></form>"
                        )
                    fields.append("</section>")
                response=self._html(
                    "".join(fields) or "<p>No source-pinned scheduled mail grants.</p>",
                    title="Scheduled mail owner permissions",
                )
            elif method=="POST" and path in (
                _MAIL+"/approve",_MAIL+"/revoke",_MAIL+"/preview",
                _MAIL+"/review",
            ):
                if (self._review_only_mode and path not in (
                    _MAIL+"/preview",_MAIL+"/review",
                )):
                    raise V10ScheduledMailPageDenied(
                        "original owner crash review cannot rearm mail"
                    )
                form=self._fields(environ,ctx)
                found=[g for g in grants if hmac.compare_digest(
                    self._claim(ctx,g),form["claim"],
                )]
                expected_event=(
                    "original-source-preview-event" if path.endswith("/preview")
                    else "original-uncertain-review-event" if path.endswith("/review")
                    else "explicit-owner-event"
                )
                if len(found)!=1 or not hmac.compare_digest(
                    form["event"],
                    self._seal(expected_event,ctx,form["claim"]),
                ):
                    raise V10ScheduledMailPageDenied(
                        "source-bound original mail selection revoked or forged"
                    )
                g=found[0]
                wire={"Cf-Access-Jwt-Assertion":
                      environ["HTTP_CF_ACCESS_JWT_ASSERTION"]}
                if path.endswith("/preview"):
                    if self._source is None:
                        raise V10ScheduledMailPageDenied(
                            "original source inventory preview not configured"
                        )
                    preview=self._source.preview_from_original_source(
                        ctx=ctx,grant=g,
                    )
                    # ALL original plaintext and HTML are escaped; HTML is
                    # shown only as inert source, never an iframe or src.
                    sections=(
                        ("From",preview.sender),
                        ("To",preview.to),
                        ("Cc",preview.cc),
                        ("Bcc",preview.bcc),
                        ("Subject",preview.subject),
                        ("Plain text",preview.body_text),
                        ("HTML source, never rendered",preview.html_source_as_text),
                    )
                    rendered="".join(
                        "<h2>"+escape(title)+"</h2><pre>"+escape(value)
                        +"</pre>" for title,value in sections
                    )
                    response=self._html(
                        "<p>Original approved message. External URLs are "
                        "hidden; no links, images, HTML or attachments are loaded.</p>"
                        +rendered,
                        title="Source-pinned original scheduled mail safe preview",
                    )
                elif path.endswith("/review"):
                    self._authority.hold_uncertain_for_signed_owner_review(
                        headers=wire,grant=g,verified_original_csrf=True,
                        owner_clicked_review=True,trusted_ui_event_id=form["event"],
                    )
                    title="Uncertain original SMTP held for manual review"
                elif path.endswith("/approve"):
                    self._authority.approve_from_signed_access(
                        headers=wire,grant=g,
                        verified_original_csrf=True,
                        owner_clicked_exact_send=True,
                        trusted_ui_event_id=form["event"],
                    )
                    title="Original scheduled mail consent recorded"
                else:
                    self._authority.revoke_from_signed_access(
                        headers=wire,grant=g,
                        verified_original_csrf=True,
                        owner_clicked_revoke=True,
                    )
                    title="Original scheduled mail consent revoked"
                if not path.endswith("/preview"):
                    response=self._html(
                        "<p>One signed source-bound owner action was recorded. "
                        "No email was sent or retried and no worker was restarted.</p>",
                        title=title,
                    )
            else:
                status="404 Not Found"
                response=self._html("<p>Not found.</p>",title="Not found")
            # Verify original signed Access identity AFTER processing too.
            if self._authenticated(environ)!=ctx:
                raise V10ScheduledMailPageDenied("original signed login revoked")
        except (V10ScheduledMailPageDenied,V10OwnerMailConsentDenied,
                V10OriginalMailSourceInventoryDenied,
                AccessAuthenticationDenied,ValueError,TypeError):
            status="403 Forbidden"
            response=self._html(
                "<p>Signed original owner authorization unavailable.</p>",
                title="Action denied",
            )
        except Exception:
            status="503 Service Unavailable"
            response=self._html(
                "<p>The private Core owner service is unavailable.</p>",
                title="Service unavailable",
            )
        headers.append(("Content-Length",str(len(response))))
        start_response(status,headers)
        return [response]


__all__=["CoreOriginalScheduledMailOwnerWSGI","V10ScheduledMailPageDenied"]
