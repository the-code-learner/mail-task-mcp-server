"""Read-only first-party original Contacts/TrackingApproval services on staged DATA.

The original v9 DATA+CODE V3 source is independently verified before the
Core constructs these host-only readers. A contact is not permission to
send; a historical tracking approval is never valid consent after upgrade.
No legacy constructors, schema migrations, CREATE/CONSUME, SMTP, IMAP,
guest MCP/browser routes, owner remapping, or production source cutover.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import os
import sqlite3
import threading
from typing import Any

from postmaster.contacts_v984 import ContactBook
from postmaster.tracking_policy_v984 import TrackingApprovalStore
from v10_original_migrated_mailbox_analytics_core_binding import (
    _OriginalPhysicalReadModel,V10OriginalMigratedReadModelDenied,
)
from v10_original_stage_sqlite_core_mount import OriginalV10MountedEightSQLiteSource


def _deny()->None:
    raise V10OriginalMigratedReadModelDenied(
        "original migrated Core contacts/approval read-only source denied"
    )


class OriginalV10MigratedReadOnlyContactBook(ContactBook):
    """Reuse real first-party contact list/status, without mutating schema."""

    def __init__(self,source:_OriginalPhysicalReadModel)->None:
        if (
            not isinstance(source,_OriginalPhysicalReadModel)
            or source._item.name!="contacts"
        ):
            _deny()
        self._source=source
        self.db_path=source.db_path
        source.check()

    def _conn(self,*,read_only:bool=False)->sqlite3.Connection:
        if read_only is not True:
            _deny()
        return self._source.connect_readonly()

    def save(self,*args,**kwargs):_deny()
    def set_ignored(self,*args,**kwargs):_deny()


class OriginalV10MigratedReadOnlyTrackingApprovalStore(TrackingApprovalStore):
    """Never reissue, consume, refresh or expire historical send approvals."""

    def __init__(self,source:_OriginalPhysicalReadModel)->None:
        if (
            not isinstance(source,_OriginalPhysicalReadModel)
            or source._item.name!="tracking_approvals"
        ):
            _deny()
        self._source=source
        self.db_path=source.db_path
        self.ttl_seconds=0
        self._lock=threading.RLock()
        source.check()

    def _connect(self)->sqlite3.Connection:
        # FIRST-PARTY v9 _connect() uses a writer and journal_mode=WAL.
        # This host object overrides it to ensure direct readers can never
        # own SQLite WAL or change an old preview/consumption row.
        return self._source.connect_readonly()

    def _init_db(self,*args,**kwargs):_deny()
    def create(self,*args,**kwargs):_deny()
    def consume(self,*args,**kwargs):_deny()


@dataclass(frozen=True)
class OriginalV10MigratedContactsApprovalBinding:
    contacts:OriginalV10MigratedReadOnlyContactBook
    approvals:OriginalV10MigratedReadOnlyTrackingApprovalStore
    _mount:OriginalV10MountedEightSQLiteSource
    contact_recipient_authority_granted:bool=False
    historical_approvals_reusable_for_send:bool=False
    new_approval_issue_consume_enabled:bool=False
    external_contacts_or_approvals_routes_enabled:bool=False
    production_ready:bool=False

    def verify_by_host(self)->dict[str,Any]:
        try:
            if (
                self.contacts._source._mount is not self._mount
                or self.approvals._source._mount is not self._mount
                or self.contacts._source._item is not self._mount._stores["contacts"]
                or self.approvals._source._item is not self._mount._stores["tracking_approvals"]
                or self._mount._owner_pid!=os.getpid()
            ):
                _deny()
            self.contacts._source.check()
            self.approvals._source.check()
            with closing(self.contacts._conn(read_only=True)) as db:
                contact_count,ignored=db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN status='ignored' THEN 1 ELSE 0 END),0) "
                    "FROM contacts_v984"
                ).fetchone()
            with closing(self.approvals._connect()) as db:
                total,unconsumed=db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN consumed_at IS NULL THEN 1 ELSE 0 END),0) "
                    "FROM tracking_disable_approvals"
                ).fetchone()
            firstparty=self.contacts.list(limit=1)
            if (
                firstparty.get("ok") is not True
                or type(firstparty.get("contacts")) is not list
                or any(type(n) is not int or n<0 for n in (
                    contact_count,ignored,total,unconsumed
                ))
                or ignored>contact_count or unconsumed>total
            ):
                _deny()
            self.contacts._source.check()
            self.approvals._source.check()
            return {
                "kind":"postmaster.v10.preproduction.original-migrated-contacts-tracking-approvals-readonly.v1",
                "actual_first_party_original_contact_book":True,
                "actual_first_party_original_tracking_approval_store":True,
                "original_contacts":contact_count,
                "original_ignored_contacts":ignored,
                "original_tracking_disable_approval_rows":total,
                "historical_tracking_approval_rows_unconsumed":unconsumed,
                "old_contacts_authorize_mail_recipients":False,
                "old_approvals_reusable_to_send_mail":False,
                "tracking_approval_issue_or_consume_enabled":False,
                "external_contacts_or_approvals_routes_enabled":False,
                "production_ready":False,
            }
        except BaseException:
            _deny()


def bind_original_migrated_contacts_and_approvals_to_core(
    *,mount:OriginalV10MountedEightSQLiteSource,
    explicit_development_opt_in:bool=False,
)->OriginalV10MigratedContactsApprovalBinding:
    try:
        contacts=_OriginalPhysicalReadModel(
            mount,"contacts",explicit_development_opt_in=explicit_development_opt_in,
        )
        approvals=_OriginalPhysicalReadModel(
            mount,"tracking_approvals",explicit_development_opt_in=explicit_development_opt_in,
        )
        result=OriginalV10MigratedContactsApprovalBinding(
            contacts=OriginalV10MigratedReadOnlyContactBook(contacts),
            approvals=OriginalV10MigratedReadOnlyTrackingApprovalStore(approvals),
            _mount=mount,
        )
        result.verify_by_host()
        return result
    except BaseException:
        _deny()
