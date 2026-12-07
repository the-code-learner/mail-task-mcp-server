"""Host-only encrypted recipient rules for native OSS v10. SMTP stays OFF.

Original old Sent history or contacts NEVER authorize a recipient.
Only a trusted local Core owner can configure allow/deny rules; MCP
callers can only check the current To/Cc/Bcc of their own encrypted draft.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import time
from typing import Any

from cryptography.fernet import InvalidToken
from .plugin_permissions_v10 import PermissionBroker
from .plugin_tool_catalog_v10 import TrustedCaller
from .v10_core_mail_drafts import NativeV10MailDrafts,_ADDRESS,_DRAFT,_bytes

_DOMAIN=re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z"
)
_MAX_RULES=100


class NativeV10RecipientPolicyDenied(PermissionError):
    """No authenticated Core-owner recipient policy is available."""


def _emails(items:Any)->list[str]:
    if not isinstance(items,list) or len(items)>_MAX_RULES:
        raise NativeV10RecipientPolicyDenied("bounded recipient email rules required")
    result=set()
    for item in items:
        if not isinstance(item,str) or not _ADDRESS.fullmatch(item):
            raise NativeV10RecipientPolicyDenied("invalid explicit recipient rule")
        result.add(item.casefold())
    return sorted(result)


def _domains(items:Any)->list[str]:
    if not isinstance(items,list) or len(items)>_MAX_RULES:
        raise NativeV10RecipientPolicyDenied("bounded domain rules required")
    result=set()
    for item in items:
        if not isinstance(item,str) or not _DOMAIN.fullmatch(item.casefold()):
            raise NativeV10RecipientPolicyDenied("exact ASCII/IDNA domain required")
        result.add(item.casefold())
    return sorted(result)


def _rules(*,allow_emails:list[str],allow_domains:list[str],
           deny_emails:list[str])->dict:
    return {
        "allow_emails":_emails(allow_emails),
        "allow_domains":_domains(allow_domains),
        "deny_emails":_emails(deny_emails),
        "format":1,
        "domain_matching":"exact_only_no_implicit_subdomains",
        "old_sent_history_implicitly_trusted":False,
        "old_contacts_implicitly_trusted":False,
    }


class NativeV10RecipientPolicy:
    """Encrypted, per-actor/project/account rules in NEW private Core Broker."""

    def __init__(
        self, *,broker:PermissionBroker,drafts:NativeV10MailDrafts,
        caller:TrustedCaller,
    )->None:
        if (
            not isinstance(broker,PermissionBroker)
            or not isinstance(drafts,NativeV10MailDrafts)
            or not isinstance(caller,TrustedCaller)
            or drafts._caller!=caller or drafts._broker is not broker
        ):
            raise NativeV10RecipientPolicyDenied("trusted Core owner required")
        self._broker=broker
        self._drafts=drafts
        self._caller=caller
        self._check()
        with broker._lock,broker._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS v10_core_recipient_policy (
                    owner_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    generation INTEGER NOT NULL CHECK(generation>=1),
                    rules_ciphertext BLOB NOT NULL,
                    rules_hmac TEXT NOT NULL,
                    updated_unix INTEGER NOT NULL,
                    PRIMARY KEY(owner_id,tenant_id,account_id)
                );
            """)
            for row in db.execute("SELECT * FROM v10_core_recipient_policy"):
                self._validated_row(row)

    def _check(self)->None:
        self._drafts._check()

    def _validated_row(self,row:sqlite3.Row)->dict:
        if (
            type(row["generation"]) is not int or row["generation"]<1
            or not all(isinstance(row[k],str) and row[k]
                       for k in ("owner_id","tenant_id","account_id"))
        ):
            raise NativeV10RecipientPolicyDenied(
                "invalid private recipient policy identity or revision"
            )
        try:
            plaintext=self._drafts._cipher.decrypt(bytes(row["rules_ciphertext"]))
            expected=self._drafts._review_hmac(
                b"explicit-recipient-policy-v1",plaintext,
            )
            if (
                not isinstance(row["rules_hmac"],str)
                or not hmac.compare_digest(expected,row["rules_hmac"])
            ):
                raise NativeV10RecipientPolicyDenied("private policy HMAC mismatch")
            value=json.loads(plaintext)
            if not isinstance(value,dict):
                raise ValueError("policy object required")
            canonical=_rules(
                allow_emails=value["allow_emails"],
                allow_domains=value["allow_domains"],
                deny_emails=value["deny_emails"],
            )
            if _bytes(canonical)!=plaintext:
                raise NativeV10RecipientPolicyDenied(
                    "noncanonical or altered policy refused"
                )
            return canonical
        except (InvalidToken,TypeError,ValueError,KeyError,UnicodeDecodeError) as exc:
            raise NativeV10RecipientPolicyDenied(
                "original private policy cannot be authenticated"
            ) from exc

    def _get_in_tx(
        self,db:sqlite3.Connection,*,account_id:str,
    )->sqlite3.Row|None:
        return db.execute(
            "SELECT * FROM v10_core_recipient_policy "
            "WHERE owner_id=? AND tenant_id=? AND account_id=?",
            (
                self._caller.principal_id,self._caller.tenant_id,account_id,
            ),
        ).fetchone()

    def replace_by_host(
        self,*,account_id:str,allow_emails:list[str],
        allow_domains:list[str],deny_emails:list[str],
        expected_generation:int,authorized_operator:str,
        operator_confirmed:bool,
    )->dict:
        """Local host administrator only; NOT exported as an MCP/WIT tool."""
        self._check()
        if (
            operator_confirmed is not True
            or type(expected_generation) is not int
            or expected_generation<0
            or not isinstance(authorized_operator,str)
            or authorized_operator!=self._caller.principal_id
        ):
            raise NativeV10RecipientPolicyDenied(
                "current explicit host operator + version required"
            )
        self._drafts._reader.assert_mail_account_for_draft(account_id)
        rules=_rules(
            allow_emails=allow_emails,allow_domains=allow_domains,
            deny_emails=deny_emails,
        )
        plaintext=_bytes(rules)
        digest=self._drafts._review_hmac(
            b"explicit-recipient-policy-v1",plaintext,
        )
        ciphertext=self._drafts._cipher.encrypt(plaintext)
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=self._get_in_tx(db,account_id=account_id)
            old_gen=0 if row is None else row["generation"]
            if old_gen!=expected_generation:
                raise NativeV10RecipientPolicyDenied(
                    "stale operator policy compare-and-swap"
                )
            if row is not None:
                self._validated_row(row)
            new_gen=old_gen+1
            db.execute(
                "INSERT INTO v10_core_recipient_policy("
                "owner_id,tenant_id,account_id,generation,"
                "rules_ciphertext,rules_hmac,updated_unix) VALUES(?,?,?,?,?,?,?)"
                " ON CONFLICT(owner_id,tenant_id,account_id) DO UPDATE SET "
                "generation=excluded.generation,"
                "rules_ciphertext=excluded.rules_ciphertext,"
                "rules_hmac=excluded.rules_hmac,"
                "updated_unix=excluded.updated_unix",
                (
                    self._caller.principal_id,self._caller.tenant_id,account_id,
                    new_gen,ciphertext,digest,int(time.time()),
                ),
            )
        return {
            "ok":True,"account_id":account_id,
            "policy_generation":new_gen,
            "allow_rule_count":len(rules["allow_emails"])+len(rules["allow_domains"]),
            "blocked_rule_count":len(rules["deny_emails"]),
            "trusted_local_operator_confirmed":True,
            "old_sent_history_not_approved":True,
            "smtp_send_possible":False,"approved_to_send":False,
        }

    def _evaluate_in_tx(self,db:sqlite3.Connection,*,payload:dict)->dict:
        self._check()
        if not isinstance(payload,dict):
            raise NativeV10RecipientPolicyDenied("decrypted draft required")
        account_id=payload.get("account_id")
        if not isinstance(account_id,str) or not account_id:
            raise NativeV10RecipientPolicyDenied("original sender missing")
        recipients=[]
        for role in ("to","cc","bcc"):
            array=payload.get(role)
            if not isinstance(array,list) or len(array)>50:
                raise NativeV10RecipientPolicyDenied("invalid original recipient roles")
            for address in array:
                if not isinstance(address,str) or not _ADDRESS.fullmatch(address):
                    raise NativeV10RecipientPolicyDenied("invalid decrypted recipient")
                recipients.append(address.casefold())
        if not recipients or len(recipients)>50:
            raise NativeV10RecipientPolicyDenied("bounded recipients required")
        row=self._get_in_tx(db,account_id=account_id)
        if row is None:
            allowed=0
            gen=0
            digest=""
        else:
            rules=self._validated_row(row)
            gen=row["generation"]
            digest=row["rules_hmac"]
            exact=set(rules["allow_emails"])
            domains=set(rules["allow_domains"])
            denied_exact=set(rules["deny_emails"])
            allowed=sum(
                1 for addr in recipients
                if addr not in denied_exact
                and (addr in exact or addr.rsplit("@",1)[1] in domains)
            )
        return {
            "policy_configured_by_host":row is not None,
            "policy_generation":gen,"policy_hmac":digest,
            "recipient_count":len(recipients),
            "allowlisted_recipient_count":allowed,
            "unapproved_recipient_count":len(recipients)-allowed,
            "all_recipients_match_current_allowlist":bool(
                row is not None and allowed==len(recipients)
            ),
        }

    def check_draft(self,*,draft_id:str)->dict:
        """MCP may CHECK only its own draft; never modify an operator policy."""
        self._check()
        if not isinstance(draft_id,str) or not _DRAFT.fullmatch(draft_id):
            raise NativeV10RecipientPolicyDenied("original draft ID required")
        snapshot=self._drafts.get(draft_id=draft_id)
        payload=snapshot["message"]
        self._drafts._reader.assert_mail_account_for_draft(payload["account_id"])
        with self._broker._lock,self._broker._connect() as db:
            db.execute("BEGIN")
            row=db.execute(
                "SELECT state,revision,payload_sha256 "
                "FROM v10_core_mail_drafts WHERE id=? AND owner_id=? AND tenant_id=?",
                (
                    draft_id,self._caller.principal_id,self._caller.tenant_id,
                ),
            ).fetchone()
            if (
                row is None or row["state"]!="draft"
                or row["revision"]!=snapshot["revision"]
                or not hmac.compare_digest(
                    row["payload_sha256"],
                    hashlib.sha256(_bytes(payload)).hexdigest(),
                )
            ):
                raise NativeV10RecipientPolicyDenied(
                    "draft changed before recipient evaluation"
                )
            decision=self._evaluate_in_tx(db,payload=payload)
        return {
            "ok":True,"draft_id":draft_id,
            "draft_revision":snapshot["revision"],
            "account_id":payload["account_id"],**decision,
            "all_roles_checked_including_bcc":True,
            "suppression_policy_verified":False,
            "smtp_send_authorized":False,
            "smtp_send_possible":False,
            "live_cutover_authorized":False,
        }


__all__=["NativeV10RecipientPolicy","NativeV10RecipientPolicyDenied"]
