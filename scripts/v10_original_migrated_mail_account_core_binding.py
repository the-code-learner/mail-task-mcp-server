"""Actual source-pinned legacy MailAccountStore metadata reader for staged v10 Core.

No v9 constructor (which creates/migrates tables and creates Fernet keys).
No Fernet material is loaded into this object; secrets, settings, SMTP/IMAP
and all account mutations are denied before effects. Original mail accounts
remain encrypted in the verified offline v9 DATA+CODE stage. Host-only,
preproduction, not an external MCP/WebGUI authorization or owner mapping.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import os
import sqlite3
from typing import Any

from postmaster.account_store import MailAccountStore
from v10_original_migrated_mailbox_analytics_core_binding import (
    _OriginalPhysicalReadModel,V10OriginalMigratedReadModelDenied,
)
from v10_original_stage_sqlite_core_mount import OriginalV10MountedEightSQLiteSource


def _deny()->None:
    raise V10OriginalMigratedReadModelDenied(
        "original migrated Core encrypted account metadata access denied"
    )


class OriginalV10MigratedReadOnlyMailAccountStore(MailAccountStore):
    """The actual first-party metadata reads; no key, SMTP or writer rights."""

    def __init__(self,source:_OriginalPhysicalReadModel)->None:
        if (
            not isinstance(source,_OriginalPhysicalReadModel)
            or source._item.name!="mail_accounts"
        ):
            _deny()
        self._source=source
        self.db_path=source.db_path
        # The original key is verified separately in the full signed
        # offline stage; this read model MUST NOT load or mint any key.
        self.key_path=None
        self._fernet=None
        self._source.check()

    def _connect(self,*,read_only:bool=False)->sqlite3.Connection:
        if read_only is not True:
            _deny()
        return self._source.connect_readonly()

    def _public_row(self,row)->dict[str,Any]:
        # The v9 helper removes exactly two known password columns and
        # otherwise copies arbitrary future schema columns. On upgrade,
        # UNKNOWN columns are never automatically public metadata.
        original=super()._public_row(row)
        public=(
            "id","label","email_address","imap_host","imap_port",
            "imap_security","imap_username","smtp_host","smtp_port",
            "smtp_security","smtp_username","sent_mailbox","draft_mailbox",
            "inbox_mailbox","junk_mailbox","enabled","is_default",
            "amp_enabled","amp_tested","amp_registered",
            "amp_review_sent_at","amp_notes","tracking_default",
            "created_at","updated_at","capabilities",
            "imap_password_saved","smtp_password_saved",
        )
        safe={key:original[key] for key in public if key in original}
        if any(
            "password" in key.lower() and key not in
            ("imap_password_saved","smtp_password_saved")
            or "token" in key.lower() or "secret" in key.lower()
            for key in safe
        ):
            _deny()
        return safe

    def get_account(self,account_id:str|None=None,*,include_secrets:bool=False)->dict[str,Any]:
        if include_secrets is not False:
            _deny()
        self._source.check()
        row=super().get_account(account_id,include_secrets=False)
        if any(key in row for key in ("imap_password","smtp_password","imap_password_enc","smtp_password_enc")):
            _deny()
        self._source.check()
        return row

    def list_accounts(self,*,include_disabled:bool=True)->list[dict[str,Any]]:
        if type(include_disabled) is not bool:
            _deny()
        self._source.check()
        rows=super().list_accounts(include_disabled=include_disabled)
        if any(
            key in row for row in rows
            for key in ("imap_password","smtp_password","imap_password_enc","smtp_password_enc")
        ):
            _deny()
        self._source.check()
        return rows

    def _load_or_create_key(self,*args,**kwargs):_deny()
    def _init_db(self,*args,**kwargs):_deny()
    def _migrate_legacy_env(self,*args,**kwargs):_deny()
    def _enc(self,*args,**kwargs):_deny()
    def _dec(self,*args,**kwargs):_deny()
    def save_account(self,*args,**kwargs):_deny()
    def set_amp_state(self,*args,**kwargs):_deny()
    def set_default(self,*args,**kwargs):_deny()
    def delete_account(self,*args,**kwargs):_deny()
    def settings(self,*args,**kwargs):_deny()


@dataclass(frozen=True)
class OriginalV10MigratedMailAccountsMetadataBinding:
    store:OriginalV10MigratedReadOnlyMailAccountStore
    _mount:OriginalV10MountedEightSQLiteSource
    historical_account_credentials_loaded:bool=False
    historical_mail_account_writes_enabled:bool=False
    external_mail_account_routes_authorized:bool=False
    smtp_or_imap_network_enabled:bool=False
    production_ready:bool=False

    def verify_by_host(self)->dict[str,Any]:
        try:
            if (
                self.store._source._mount is not self._mount
                or self.store._source._item is not self._mount._stores["mail_accounts"]
                or self._mount._owner_pid!=os.getpid()
                or self.store._fernet is not None
                or self.store.key_path is not None
            ):
                _deny()
            self.store._source.check()
            with closing(self.store._connect(read_only=True)) as db:
                counts=db.execute(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END),0) "
                    "FROM mail_accounts"
                ).fetchone()
                # Encrypted columns must remain present, but not a single
                # password/token or private source path leaves this receipt.
                cols={str(row[1]) for row in db.execute("PRAGMA table_info(mail_accounts)")}
            if not {"imap_password_enc","smtp_password_enc","id","enabled"}.issubset(cols):
                _deny()
            total,active=counts
            if (
                type(total) is not int or type(active) is not int
                or not 0<=active<=total
                or len(self.store.list_accounts())!=total
                or len(self.store.list_accounts(include_disabled=False))!=active
            ):
                _deny()
            self.store._source.check()
            return {
                "kind":"postmaster.v10.preproduction.original-migrated-account-metadata-readonly.v1",
                "actual_first_party_original_mail_account_store":True,
                "original_mail_accounts":total,
                "original_enabled_mail_accounts":active,
                "credential_decryption_or_key_load_enabled":False,
                "account_mutation_or_legacy_env_import_enabled":False,
                "smtp_or_imap_network_enabled":False,
                "external_mail_account_routes_authorized":False,
                "production_ready":False,
            }
        except BaseException:
            _deny()


def bind_original_migrated_mail_account_metadata_to_core(
    *,mount:OriginalV10MountedEightSQLiteSource,
    explicit_development_opt_in:bool=False,
)->OriginalV10MigratedMailAccountsMetadataBinding:
    try:
        source=_OriginalPhysicalReadModel(
            mount,"mail_accounts",
            explicit_development_opt_in=explicit_development_opt_in,
        )
        result=OriginalV10MigratedMailAccountsMetadataBinding(
            store=OriginalV10MigratedReadOnlyMailAccountStore(source),
            _mount=mount,
        )
        result.verify_by_host()
        return result
    except BaseException:
        _deny()
