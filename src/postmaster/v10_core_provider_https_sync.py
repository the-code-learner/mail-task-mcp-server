"""Host-only Core HTTPS suppression adapter: bounded ALL-page read and atomic DENY.

This consumes the *existing* signed-installation Core Permission Broker,
host-pinned HTTPS origin/path, DNS-public pin + checked TLS, exact optional
Bearer credential, quota and no-retry deadline. An adapter endpoint supplies
canonical *suppression pages*, not a generic or guest-selected URL. It is
a development-only Core Python integration; no native MCP tool, WIT guest,
provider-specific production API, scheduled fetch or SMTP send is enabled.

A fetched page is only data from a host-approved HTTPS adapter. TLS/Bearer
does NOT prove that a third-party provider exported EVERY complaint or
that its "complete" flag is trustworthy. The resulting local suppression
evidence remains conservatively classified as "provider-v1" owner claims
with external_provider_optouts_reconciled=False.

Never return provider events or Bearer secrets to a guest or stdout.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass,field
from pathlib import Path
from datetime import datetime
import hashlib
import hmac
import re
import secrets
import threading
import time
from typing import Any

from .plugin_authority_ledger_v10 import verify_authority_under_broker_fence
from .plugin_permissions_v10 import PermissionRequest
from .plugin_core_egress_credentials_v10 import CoreBearerCredentialVault
from .plugin_core_egress_policy_v10 import (
    CoreEgressPolicyPlanner,CoreHttpsDestination,_Pending,
    EgressDenied,
)
from .plugin_core_egress_quota_v10 import CoreEgressQuotaGate
from .plugin_core_shared_egress_quota_v10 import CoreSqliteSharedEgressQuotaGate
from .plugin_core_pinned_https_v10 import CorePinnedHttpsTransport
from .plugin_scoped_permissions_v10 import ScopedInstallation
from .plugin_tool_catalog_v10 import TrustedCaller,VerifiedArtifact
from .v10_core_mail_drafts import _bytes,_ADDRESS
from .v10_core_suppression_registry import NativeV10SuppressionRegistry
from .v10_core_https_source_journal import NativeV10HttpsSourceJournal
from .v10_core_host_provider_optout_import import (
    _ACCOUNT,_PROVIDER,_ID,_EVENT_TIME,_KINDS,
)
from .v10_core_host_signed_provider_import import _CURSOR

_DEST=re.compile(r"[a-z][a-z0-9_]{2,63}\Z")
_MAX_PAGES=8
_MAX_PAGE_EVENTS=64
_MAX_STAGES=8
_STAGE_TTL=60.0


class NativeV10ProviderHttpsSyncDenied(PermissionError):
    """No complete, authorized, original-account adapter page source."""


@dataclass(frozen=True)
class NativeV10ProviderHttpsPagePlan:
    """Static trusted-host registration, never supplied by a guest or API.

    Every page has an EXACT, already host-registered HTTPS GET destination
    with its own destination-scoped network permission. No dynamic query
    strings/paths, redirects, continuation URLs or arbitrary provider body.
    """

    original_account_id:str
    provider_id:str
    feed_id:str
    destinations:tuple[str,...]
    cursor_before:str
    expected_final_cursor:str

    def __post_init__(self):
        if (
            not isinstance(self.original_account_id,str)
            or not _ACCOUNT.fullmatch(self.original_account_id)
            or not isinstance(self.provider_id,str)
            or not _PROVIDER.fullmatch(self.provider_id)
            or not isinstance(self.feed_id,str)
            or not _ID.fullmatch(self.feed_id)
            or type(self.destinations) is not tuple
            or not 1<=len(self.destinations)<=_MAX_PAGES
            or len(set(self.destinations))!=len(self.destinations)
            or any(
                type(name) is not str or not _DEST.fullmatch(name)
                for name in self.destinations
            )
            or type(self.cursor_before) is not str
            or self.cursor_before!="" and not _CURSOR.fullmatch(self.cursor_before)
            or type(self.expected_final_cursor) is not str
            or not _CURSOR.fullmatch(self.expected_final_cursor)
            or self.cursor_before==self.expected_final_cursor
        ):
            raise NativeV10ProviderHttpsSyncDenied(
                "explicit exact original sender, immutable HTTPS page plan and external final cursor required"
            )


@dataclass(frozen=True,repr=False)
class NativeV10ProviderHttpsStaged:
    """Only trusted host code may hold this original Core-only object.

    Source recipient addresses, exact page cursors and original read grant
    tickets remain private and deliberately EXCLUDED from repr/receipts.
    """
    source_sha256:str
    page_count:int
    negative_evidence_count:int
    original_account_id:str=field(repr=False)
    _evidence:tuple[dict,...]=field(repr=False)
    _original_pages:dict=field(repr=False)
    _read_pendings:tuple[_Pending,...]=field(repr=False)
    _credential_revisions:tuple[int,...]=field(repr=False)
    _nonce:str=field(repr=False)
    _expires_monotonic:float=field(repr=False)

    def redacted_host_preview(self)->dict:
        return {
            "ok":True,"read_only_staged":True,
            "pages_checked":self.page_count,
            "negative_events_checked":self.negative_evidence_count,
            "adapter_source_sha256":self.source_sha256,
            "complete_approved_endpoint_list_read":True,
            "original_http_grants_will_be_rechecked_before_append":True,
            "live_provider_api_history_completeness_unverified":True,
            "external_provider_optouts_reconciled":False,
            "authoritative_optout_ingestion_complete":False,
            "recipient_authorization_complete":False,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
        }


class NativeV10ProviderHttpsSuppressionBridge:
    """Zero guest-write API: Core owner, original sender and all signed grants.

    The host invokes stage_by_host only after independently reviewing the
    adapter's fixed provider/page URLs and real external data protocol.
    The host invokes commit_by_host with the SAME in-memory staged object
    plus exact original registry CAS, after explicit operator confirmation.
    """

    def __init__(
        self,*,registry:NativeV10SuppressionRegistry,
        planner:CoreEgressPolicyPlanner,transport:CorePinnedHttpsTransport,
        quota_gate:CoreEgressQuotaGate|CoreSqliteSharedEgressQuotaGate,
        credential_vault:CoreBearerCredentialVault,
        caller:TrustedCaller,artifact:VerifiedArtifact,
        runner_generation:int,host_session_id:str,
    )->None:
        if (
            not isinstance(registry,NativeV10SuppressionRegistry)
            or not isinstance(planner,CoreEgressPolicyPlanner)
            or registry._broker is not planner._broker
            or registry._caller!=caller
            or not isinstance(caller,TrustedCaller)
            or not isinstance(artifact,VerifiedArtifact)
            or type(runner_generation) is not int
            or runner_generation<1
            or not isinstance(host_session_id,str)
            or not host_session_id
            or not isinstance(transport,CorePinnedHttpsTransport)
            or transport.total_deadline_seconds is None
            or not isinstance(
                quota_gate,(CoreEgressQuotaGate,CoreSqliteSharedEgressQuotaGate),
            )
            or not isinstance(credential_vault,CoreBearerCredentialVault)
            or credential_vault._authority is not planner._authority
        ):
            raise NativeV10ProviderHttpsSyncDenied(
                "exact original native Core owner, signed generation, shared broker, quota and pinned HTTPS credential required"
            )
        self._registry=registry
        self._planner=planner
        self._transport=transport
        self._quota=quota_gate
        self._vault=credential_vault
        self._source_journal=NativeV10HttpsSourceJournal(registry=registry)
        self._caller=caller
        self._artifact=artifact
        self._generation=runner_generation
        self._session=host_session_id
        self._lock=threading.RLock()
        self._staged:dict[str,NativeV10ProviderHttpsStaged]={}
        # Integrity key never leaves this trusted host bridge instance.
        self._stage_seal_key=secrets.token_bytes(32)
        self._stage_seals:dict[str,bytes]={}

    def _seal_stage(self,staged:NativeV10ProviderHttpsStaged)->bytes:
        """Detect mutation of mutable staged evidence/authority before SQL CAS.

        Seals the *exact* objects and content admitted by the original HTTPS
        read. The broker still independently checks every live grant inside
        the write transaction; this seal is not a replacement for that fence.
        """
        try:
            record={
                "source":staged.source_sha256,
                "pages":staged.page_count,
                "count":staged.negative_evidence_count,
                "account":staged.original_account_id,
                "evidence":staged._evidence,
                "original_pages":staged._original_pages,
                "pendings":tuple(id(p) for p in staged._read_pendings),
                "revisions":staged._credential_revisions,
                "nonce":staged._nonce,
                "expires":staged._expires_monotonic,
            }
            payload=_bytes(record)
        except (TypeError,ValueError,AttributeError) as exc:
            raise NativeV10ProviderHttpsSyncDenied(
                "original HTTPS staged evidence integrity invalid"
            ) from exc
        return hmac.digest(self._stage_seal_key,payload,"sha256")

    def _checked_plan(self,plan:NativeV10ProviderHttpsPagePlan)->None:
        if not isinstance(plan,NativeV10ProviderHttpsPagePlan):
            raise NativeV10ProviderHttpsSyncDenied(
                "trusted immutable external provider paging contract required"
            )
        # Source identity must exist in the exact pinned original v9
        # MailAccountStore BEFORE DNS, network, authorization or
        # potential new Core evidence writes.
        self._registry._drafts._reader.assert_mail_account_for_draft(
            plan.original_account_id,
        )
        with self._planner._lock:
            endpoints=tuple(
                self._planner._destinations.get((
                    self._caller.tenant_id,dest_id,
                ))
                for dest_id in plan.destinations
            )
        if (
            any(
                not isinstance(e,CoreHttpsDestination)
                or e.method!="GET" or e.auth_mode!="bearer"
                or e.resource_id!=key
                for e,key in zip(endpoints,plan.destinations)
            )
            or len({e.origin for e in endpoints})!=1
        ):
            raise NativeV10ProviderHttpsSyncDenied(
                "every adapter page must use preapproved fixed same-origin Bearer HTTPS GET"
            )

    def _parse_page(
        self,body:Any,*,plan:NativeV10ProviderHttpsPagePlan,
        expected_cursor:str,index:int,seen_ids:set[str],
    )->tuple[str,tuple[dict,...]]:
        if (
            type(body) is not dict
            or set(body)!={
                "format","actor_id","project_id","account_id",
                "provider_id","feed_id","page_index","cursor_before",
                "cursor_after","has_more","complete","events",
            }
            or type(body["format"]) is not int or body["format"]!=1
            or body["actor_id"]!=self._caller.principal_id
            or body["project_id"]!=self._caller.tenant_id
            or body["account_id"]!=plan.original_account_id
            or body["provider_id"]!=plan.provider_id
            or body["feed_id"]!=plan.feed_id
            or type(body["page_index"]) is not int
            or body["page_index"]!=index
            or type(body["cursor_before"]) is not str
            or body["cursor_before"]!=expected_cursor
            or type(body["cursor_after"]) is not str
            or not _CURSOR.fullmatch(body["cursor_after"])
            or body["cursor_after"]==expected_cursor
            or type(body["has_more"]) is not bool
            or body["has_more"]!=(index<len(plan.destinations)-1)
            or type(body["complete"]) is not bool
            or body["complete"]!=(index==len(plan.destinations)-1)
            or type(body["events"]) is not list
            or not 1<=len(body["events"])<=_MAX_PAGE_EVENTS
        ):
            raise NativeV10ProviderHttpsSyncDenied(
                "provider adapter page identity, cursor, progress or completeness invalid"
            )
        normalized=[]
        for entry in body["events"]:
            if (
                type(entry) is not dict
                or set(entry)!={"event_id","recipient","kind","event_at"}
                or type(entry["event_id"]) is not str
                or not _ID.fullmatch(entry["event_id"])
                or entry["event_id"] in seen_ids
                or type(entry["recipient"]) is not str
                or not _ADDRESS.fullmatch(entry["recipient"])
                or entry["recipient"]!=entry["recipient"].casefold()
                or type(entry["kind"]) is not str
                or entry["kind"] not in _KINDS
                or type(entry["event_at"]) is not str
                or not _EVENT_TIME.fullmatch(entry["event_at"])
            ):
                raise NativeV10ProviderHttpsSyncDenied(
                    "adapter suppression event invalid, duplicate, non-deny or not normalized"
                )
            try:
                instant=datetime.fromisoformat(
                    entry["event_at"].replace("Z","+00:00"),
                )
                if (
                    instant.utcoffset() is None
                    or not 1970<=instant.year<=2100
                ):
                    raise ValueError("invalid original event instant")
            except ValueError as exc:
                raise NativeV10ProviderHttpsSyncDenied(
                    "adapter source time zone or date invalid"
                ) from exc
            seen_ids.add(entry["event_id"])
            normalized.append(dict(entry))
        return body["cursor_after"],tuple(normalized)

    def stage_by_host(
        self,*,plan:NativeV10ProviderHttpsPagePlan,
        authorized_operator:str,operator_confirmed:bool,
    )->NativeV10ProviderHttpsStaged:
        self._registry._drafts._reader._require_local_instance_mail_operator()
        if (
            operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
        ):
            raise NativeV10ProviderHttpsSyncDenied(
                "original owner-confirmed all-pages HTTPS adapter read required"
            )
        self._checked_plan(plan)
        leases=[]
        pending=[]
        revisions=[]
        seen=set()
        pages=[]
        events=[]
        cursor=plan.cursor_before
        # Issue ALL fixed destination-grant leases before the FIRST DNS.
        # Missing any separate network grant cannot cause a partial
        # external read, and NEVER creates a Core suppression write.
        try:
            for dest_id in plan.destinations:
                lease=self._planner.prepare_by_host(
                    caller=self._caller,artifact=self._artifact,
                    runner_generation=self._generation,
                    host_session_id=self._session,
                    destination_id=dest_id,
                )
                leases.append(lease)
            for index,lease in enumerate(leases):
                snapshot=self._planner._snapshot_for_host_service_by_host(
                    lease,
                )
                revision=self._vault._preflight_by_host(snapshot)
                response=self._transport.execute_by_host(
                    planner=self._planner,lease=lease,
                    credential_vault=self._vault,quota_gate=self._quota,
                )
                if (
                    response.status!=200
                    or response.destination_id!=plan.destinations[index]
                    or response.tenant_id!=self._caller.tenant_id
                ):
                    raise NativeV10ProviderHttpsSyncDenied(
                        "source response did not match single approved HTTPS endpoint"
                    )
                cursor,entries=self._parse_page(
                    response.json_value,plan=plan,
                    expected_cursor=cursor,index=index,seen_ids=seen,
                )
                # Check revocations that happened *during* a network
                # read, not only before opening DNS/TLS.
                self._planner._verify_live_transport_by_host(snapshot)
                self._vault._assert_current_by_host(snapshot,revision)
                pending.append(snapshot)
                revisions.append(revision)
                pages.append(response.json_value)
                events.extend(entries)
            if cursor!=plan.expected_final_cursor:
                raise NativeV10ProviderHttpsSyncDenied(
                    "provider source terminated at a different upper cursor"
                )
            # No partial/truncated page set is retained. The whole
            # canonical provider adapter snapshot is committed as a
            # source SHA in each independent source proof.
            full_source={
                "actor_id":self._caller.principal_id,
                "project_id":self._caller.tenant_id,
                "account_id":plan.original_account_id,
                "provider_id":plan.provider_id,
                "feed_id":plan.feed_id,
                "start_cursor":plan.cursor_before,
                "end_cursor":plan.expected_final_cursor,
                "destinations":plan.destinations,
                "pages":pages,
            }
            digest=hashlib.sha256(_bytes(full_source)).hexdigest()
            evidence=[]
            for event in events:
                commitment={
                    "actor_id":self._caller.principal_id,
                    "project_id":self._caller.tenant_id,
                    "account_id":plan.original_account_id,
                    "provider_id":plan.provider_id,
                    "feed_id":plan.feed_id,
                    "source_sha256":digest,
                    "event":event,
                }
                evidence.append({
                    "address":event["recipient"],
                    "source_kind":_KINDS[event["kind"]],
                    "evidence_ref":"provider-v1-"+hashlib.sha256(
                        _bytes(commitment),
                    ).hexdigest(),
                })
            staged=NativeV10ProviderHttpsStaged(
                source_sha256=digest,page_count=len(pages),
                negative_evidence_count=len(evidence),
                original_account_id=plan.original_account_id,
                _evidence=tuple(evidence),
                _original_pages=full_source,
                _read_pendings=tuple(pending),
                _credential_revisions=tuple(revisions),
                _nonce=secrets.token_hex(24),
                _expires_monotonic=time.monotonic()+_STAGE_TTL,
            )
            with self._lock:
                expired=[
                    nonce for nonce,old in self._staged.items()
                    if old._expires_monotonic<=time.monotonic()
                ]
                for nonce in expired:
                    del self._staged[nonce]
                    self._stage_seals.pop(nonce,None)
                if len(self._staged)>=_MAX_STAGES:
                    raise NativeV10ProviderHttpsSyncDenied(
                        "too many concurrent private provider evidence reads"
                    )
                seal=self._seal_stage(staged)
                self._staged[staged._nonce]=staged
                self._stage_seals[staged._nonce]=seal
            return staged
        except (EgressDenied,NativeV10ProviderHttpsSyncDenied):
            raise
        except (ValueError,TypeError) as exc:
            raise NativeV10ProviderHttpsSyncDenied(
                "source could not satisfy exact approved original adapter plan"
            ) from exc
        finally:
            for lease in leases:
                self._planner.abort_by_host(lease)

    def abandon_by_host(self,staged:NativeV10ProviderHttpsStaged)->None:
        if not isinstance(staged,NativeV10ProviderHttpsStaged):
            raise NativeV10ProviderHttpsSyncDenied(
                "only original private staged provider response may be abandoned"
            )
        with self._lock:
            if self._staged.get(staged._nonce) is not staged:
                raise NativeV10ProviderHttpsSyncDenied(
                    "foreign or already consumed provider evidence"
                )
            del self._staged[staged._nonce]
            self._stage_seals.pop(staged._nonce,None)

    def commit_by_host(
        self,staged:NativeV10ProviderHttpsStaged,*,
        expected_suppression_generation:int,authorized_operator:str,
        operator_confirmed:bool,
        external_head_file:Path|None=None,
        external_head_sha256:str|None=None,
        external_head_uid:int|None=None,
    )->dict:
        self._registry._drafts._reader._require_local_instance_mail_operator()
        if (
            not isinstance(staged,NativeV10ProviderHttpsStaged)
            or operator_confirmed is not True
            or authorized_operator!=self._caller.principal_id
            or type(expected_suppression_generation) is not int
            or expected_suppression_generation<0
        ):
            raise NativeV10ProviderHttpsSyncDenied(
                "explicit original owner and exact local CAS required to append complete HTTPS provider denials"
            )
        if (
            (external_head_file is None) != (external_head_sha256 is None)
            or (external_head_file is None) != (external_head_uid is None)
        ):
            raise NativeV10ProviderHttpsSyncDenied(
                "complete independently pinned original HTTPS head tuple required"
            )
        external_witness_doc=None
        if external_head_file is not None:
            from .v10_core_https_source_witness import _read_pinned
            external_witness_doc=_read_pinned(
                self._source_journal,file=external_head_file,
                pinned_sha256=external_head_sha256,
                expected_uid=external_head_uid,
            )
        with self._lock:
            if (
                self._staged.get(staged._nonce) is not staged
                or time.monotonic()>=staged._expires_monotonic
            ):
                raise NativeV10ProviderHttpsSyncDenied(
                    "provider staged source expired or previously consumed"
                )
            # Consume the exact stage BEFORE inspecting any mutable fields.
            # Even a malformed mutation that makes canonical serialization
            # impossible must not leave a reusable staged authority object.
            seal=self._stage_seals.pop(staged._nonce,None)
            del self._staged[staged._nonce]
            if seal is None or not hmac.compare_digest(
                seal,self._seal_stage(staged),
            ):
                raise NativeV10ProviderHttpsSyncDenied(
                    "original HTTPS staged evidence was modified before commit"
                )
            # Never grant a second attempt after a failed append or
            # altered original permission. A fresh complete HTTPS
            # read with a fresh quota/authority ticket is required.
            with ExitStack() as guard:
                # The original Broker lock fences revocation / ACL
                # between final grant checks and the SQLite atomic CAS.
                # Volatile credential lock blocks token rotation during
                # final source admission. No network while locks held.
                # Existing outbound send takes vault -> planner ->
                # broker locks at its last header-write boundary.
                # Preserve that order for the final commit fence to
                # avoid a concurrent session-revocation/rotation deadlock.
                guard.enter_context(self._vault._lock)
                guard.enter_context(self._planner._lock)
                guard.enter_context(self._planner._broker._lock)
                for original,rev in zip(
                    staged._read_pendings,staged._credential_revisions,
                ):
                    self._planner._verify_live_transport_by_host(original)
                    self._vault._assert_current_by_host(original,rev)
                # The final permission check must use the SAME
                # SQLite BEGIN IMMEDIATE that writes original deny
                # proofs: in another process a grant can be revoked
                # between two independent broker DB connections.
                def original_grants_in_tx(db):
                    for original in staged._read_pendings:
                        verify_authority_under_broker_fence(
                            db,original.ticket,caller=original.caller,
                            artifact=original.artifact,
                            resource_id=original.endpoint.resource_id,
                            capability="network.http.request",
                        )
                        self._planner._scoped.verify_decision_under_broker_fence(
                            db,original.decision,PermissionRequest(
                                "network.http","request",
                                original.endpoint.resource_id,
                            ),
                        )
                output=self._registry.append_provider_export_by_host(
                    account_id=staged.original_account_id,
                    evidence=list(staged._evidence),
                    provider_export_sha256=staged.source_sha256,
                    expected_generation=expected_suppression_generation,
                    authorized_operator=self._caller.principal_id,
                    operator_confirmed=True,
                    verify_original_grants_in_tx=original_grants_in_tx,
                    persist_original_source_in_tx=lambda db:
                        self._source_journal.append_in_tx(
                            db,source=staged._original_pages,
                            expected_source_sha256=staged.source_sha256,
                            external_witness_doc=external_witness_doc,
                        ),
                )
            # Original provider-v1 proofs are explicitly an adapter
            # claim, NOT a signed complete SaaS provider log.
            return {
                "ok":True,
                "staged_approved_https_source_consumed":True,
                "all_original_network_grants_revalidated_at_append":True,
                "pages_checked":staged.page_count,
                "negative_events_checked":staged.negative_evidence_count,
                "adapter_source_sha256":staged.source_sha256,
                "suppression_generation":output["suppression_generation"],
                "added_evidence_count":output["added_evidence_count"],
                "added_block_count":output["added_block_count"],
                "all_previous_independent_proofs_retained":True,
                "encrypted_original_https_source_pages_committed_atomically":True,
                "https_source_internal_chain_verified":True,
                "external_source_head_pinned":external_witness_doc is not None,
                "adapter_tls_and_bearer_do_not_verify_saas_log_completeness":True,
                "external_provider_optouts_reconciled":False,
                "authoritative_optout_ingestion_complete":False,
                "recipient_authorization_complete":False,
                "approved_to_send":False,"smtp_send_possible":False,
                "live_cutover_authorized":False,
            }


__all__=[
    "NativeV10ProviderHttpsPagePlan",
    "NativeV10ProviderHttpsStaged",
    "NativeV10ProviderHttpsSuppressionBridge",
    "NativeV10ProviderHttpsSyncDenied",
]
