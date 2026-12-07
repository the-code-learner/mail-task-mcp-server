"""Read-only, complete ORIGINAL v9 global sender suppression COVERAGE audit.

NOT permission, consent, opt-out completeness, SMTP approval or provider
reconciliation. Strictly local host-operator-only; never MCP or guest WIT.

An original v9 ReliabilityStore was INSTANCE-global; its archived
suppression events are NOT automatically attributable to a particular
mail account/project. This audit enumerates *all* original account
records, verifies every original archived HMAC page once, all account
source mappings and exact frozen original source identity, and returns
counts only. It never silently truncates account scans or sources.
"""
from __future__ import annotations

import re
import sqlite3

from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_mail_drafts import NativeV10MailDrafts
from .v10_core_migrated_read import NativeV10MigratedReader
from .v10_core_original_suppression_pages import (
    NativeV10OriginalSuppressionPageArchive,
    NativeV10OriginalSuppressionPagesDenied,
)
from .v10_core_suppression_registry import NativeV10SuppressionRegistry
from .v10_core_legacy_suppression_import import NativeV10LegacySuppressionDenied

_MAX_ACCOUNTS=10000
_ACCOUNT_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


class NativeV10SenderCoverageAuditDenied(PermissionError):
    """No complete, authoritative original account inventory was available."""


class NativeV10SenderCoverageAudit:
    def __init__(
        self,*,reader:NativeV10MigratedReader,
        archive:NativeV10OriginalSuppressionPageArchive,
        registry:NativeV10SuppressionRegistry,
        drafts:NativeV10MailDrafts,
        broker:PermissionBroker,caller:TrustedCaller,
    )->None:
        if (
            not isinstance(reader,NativeV10MigratedReader)
            or not isinstance(archive,NativeV10OriginalSuppressionPageArchive)
            or not isinstance(registry,NativeV10SuppressionRegistry)
            or not isinstance(drafts,NativeV10MailDrafts)
            or not isinstance(broker,PermissionBroker)
            or not isinstance(caller,TrustedCaller)
            or archive._reader is not reader
            or archive._registry is not registry
            or archive._drafts is not drafts
            or archive._broker is not broker
            or archive._caller!=caller
            or registry._historical_archive is not archive
            or registry._drafts is not drafts
            or registry._broker is not broker
            or registry._caller!=caller
            or drafts._reader is not reader
            or drafts._broker is not broker
            or drafts._caller!=caller
        ):
            raise NativeV10SenderCoverageAuditDenied(
                "all-original-sender audit requires exact trusted Core identity"
            )
        self._reader=reader
        self._archive=archive
        self._registry=registry
        self._drafts=drafts
        self._broker=broker
        self._caller=caller

    def _original_accounts(self)->tuple[bool,dict[str,dict]]:
        """Entire original v9 mail account index, no LIMIT or pagination."""
        self._reader._require_local_instance_mail_operator()
        with self._reader._database("accounts") as db:
            if db is None:
                return False,{}
            schema={row["name"] for row in db.execute(
                "PRAGMA table_info(mail_accounts)"
            )}
            if not {"id","enabled","email_address"}.issubset(schema):
                raise NativeV10SenderCoverageAuditDenied(
                    "original mail account index schema unavailable"
                )
            size=db.execute(
                "SELECT COUNT(*) FROM mail_accounts"
            ).fetchone()[0]
            if (
                type(size) is not int or size<0
                or size>_MAX_ACCOUNTS
            ):
                raise NativeV10SenderCoverageAuditDenied(
                    "original account index exceeds verified complete scan limit"
                )
            rows=db.execute(
                "SELECT id,enabled,email_address FROM mail_accounts "
                "ORDER BY id COLLATE BINARY"
            )
            accounts={}
            seen_ids=set()
            for row in rows:
                account_id=row["id"]
                address=row["email_address"]
                enabled=row["enabled"]
                if (
                    not isinstance(account_id,str)
                    or not _ACCOUNT_ID.fullmatch(account_id)
                    or type(enabled) is not int or enabled not in (0,1)
                    or not isinstance(address,str)
                    or not 1<=len(address)<=320
                    or "@" not in address
                    or address!=address.strip()
                    or any(ord(char)<33 or ord(char)==127 for char in address)
                    or account_id.casefold() in seen_ids
                ):
                    raise NativeV10SenderCoverageAuditDenied(
                        "original account inventory ambiguous or malformed"
                    )
                seen_ids.add(account_id.casefold())
                accounts[account_id]={
                    "enabled":bool(enabled),"address":address.casefold(),
                }
            if len(accounts)!=size:
                raise NativeV10SenderCoverageAuditDenied(
                    "original sender account scan lost a row"
                )
            return True,accounts

    def audit_by_host(self)->dict:
        self._reader._require_local_instance_mail_operator()
        present,accounts=self._original_accounts()
        enabled={k for k,v in accounts.items() if v["enabled"]}
        disabled=set(accounts)-enabled
        duplicate_address_count=(
            len(enabled)-len({accounts[k]["address"] for k in enabled})
        )
        # The old source has a global suppression index; even a
        # perfectly mapped archive is NOT a source-complete opt-out
        # reconciliation for third-party providers or future changes.
        source_scanned=False
        staged_sha=""
        scanned_global_rows=0
        source_limited_or_unavailable=False
        if present and self._reader._evidence.installation_origin!="fresh":
            try:
                # Perform the full original row/schema validation, not
                # merely hashing the SQLite file or trusting an old
                # archive receipt. >50k rows cannot be silently ignored.
                inventory=self._archive._inventory()
                staged_sha=inventory["source_sha"]
                scanned_global_rows=len(inventory["items"])
                source_scanned=True
            except (NativeV10OriginalSuppressionPagesDenied,
                    NativeV10LegacySuppressionDenied):
                source_limited_or_unavailable=True
        else:
            source_limited_or_unavailable=True
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN")
            original=db.execute(
                "SELECT * FROM v10_core_original_suppression_manifests "
                "WHERE owner_id=? AND tenant_id=? ORDER BY generation",
                (self._caller.principal_id,self._caller.tenant_id),
            ).fetchall()
            sources={}
            archived_rows=0
            for index,record in enumerate(original,1):
                if record["generation"]!=index:
                    raise NativeV10SenderCoverageAuditDenied(
                        "global source archive contains missing revision"
                    )
                # Cryptographic check of *EVERY* original source page
                # and the page manifest, never just counting rows.
                checked=self._archive._validated_manifest(db,record)
                source_sha=record["source_sha256"]
                if source_sha in sources:
                    raise NativeV10SenderCoverageAuditDenied(
                        "duplicate archived original global source"
                    )
                sources[source_sha]=record
                archived_rows+=checked["counts"]["total"]
            bindings=db.execute(
                "SELECT * FROM v10_core_original_suppression_bindings "
                "WHERE owner_id=? AND tenant_id=? "
                "ORDER BY account_id,generation",
                (self._caller.principal_id,self._caller.tenant_id),
            ).fetchall()
            per_account={}
            generations={}
            orphan_binding_count=0
            disabled_binding_count=0
            for binding in bindings:
                self._archive._validated_binding(db,binding)
                account_id=binding["account_id"]
                prior=generations.get(account_id,0)
                generation=binding["generation"]
                if generation!=prior+1:
                    raise NativeV10SenderCoverageAuditDenied(
                        "historical sender binding audit found generation gap"
                    )
                generations[account_id]=generation
                per_account.setdefault(account_id,set()).add(
                    binding["source_sha256"]
                )
                if account_id not in accounts:
                    orphan_binding_count+=1
                elif account_id in disabled:
                    disabled_binding_count+=1
            local_rows=db.execute(
                "SELECT * FROM v10_core_local_optouts "
                "WHERE owner_id=? AND tenant_id=?",
                (self._caller.principal_id,self._caller.tenant_id),
            ).fetchall()
            local_account_ids=set()
            orphan_local_rows=0
            for item in local_rows:
                # Decrypt all independently sourced local evidence too;
                # a tampered private opt-out must fail the audit, not
                # falsely certify an account with lost data.
                self._registry._validated_row(item)
                account_id=item["account_id"]
                local_account_ids.add(account_id)
                if account_id not in accounts:
                    orphan_local_rows+=1
        exact_source_archived=bool(
            source_scanned and staged_sha in sources
        )
        # Avoid vacuous "complete" when there are ZERO original accounts
        # or ZERO independently authenticated original source tables.
        verified_source_set=set(sources)
        covered_enabled={
            account for account in enabled
            if exact_source_archived
            and verified_source_set.issubset(per_account.get(account,set()))
        }
        missing_enabled=enabled-covered_enabled
        partly_mapped={
            account for account in enabled
            if per_account.get(account) and account not in covered_enabled
        }
        all_history_mapped=bool(
            present and source_scanned and exact_source_archived
            and enabled and not missing_enabled
            and not orphan_binding_count and not orphan_local_rows
            and duplicate_address_count==0
        )
        return {
            "ok":True,"audit_only":True,"host_only":True,
            "original_v9_account_index_present":present,
            "original_accounts_total":len(accounts),
            "enabled_original_senders":len(enabled),
            "disabled_original_senders":len(disabled),
            "ambiguous_duplicate_enabled_sender_addresses":
                duplicate_address_count,
            "original_global_source_schema_and_rows_verified":source_scanned,
            "original_source_missing_over_limit_or_unavailable":
                source_limited_or_unavailable,
            "original_global_source_sha256":staged_sha,
            "original_global_source_rows_scanned":scanned_global_rows,
            "archived_original_global_sources":len(sources),
            "archived_original_global_rows":archived_rows,
            "staged_global_source_exactly_archived":exact_source_archived,
            "original_account_binding_rows":len(bindings),
            "enabled_sender_accounts_all_archives_mapped":
                len(covered_enabled),
            "enabled_sender_accounts_partially_mapped":
                len(partly_mapped),
            "enabled_sender_accounts_missing_full_mapping":
                len(missing_enabled),
            "disabled_sender_binding_rows_retained":
                disabled_binding_count,
            "orphan_historical_binding_rows":orphan_binding_count,
            "original_accounts_with_local_optout_proofs":
                len(enabled&local_account_ids),
            "orphan_local_optout_rows":orphan_local_rows,
            "all_enabled_sender_history_mapped":all_history_mapped,
            "no_missed_source_or_account_is_silently_reported_complete":True,
            "instance_global_original_history_never_implies_consent":True,
            "external_provider_optouts_reconciled":False,
            "authoritative_optout_ingestion_complete":False,
            "suppression_policy_verified":False,
            "all_sending_accounts_imported":False,
            "recipient_authorization_complete":False,
            "approved_to_send":False,"smtp_send_possible":False,
            "live_cutover_authorized":False,
            "individual_addresses_and_evidence_excluded":True,
        }


__all__=[
    "NativeV10SenderCoverageAudit","NativeV10SenderCoverageAuditDenied",
]
