"""Independent, bounded READ-ONLY recovery of the original CI Portainer journal.

All writes are made by the signed-original, one-use host operator controller,
NOT by this module. A crash can happen before/after any Portainer request;
lack of an HTTP response is NEVER proof of lack of remote effects.

This verifier checks the complete HMAC-predecessor chain, original
source-pinned Compose and v9 stack identities, file owner/permissions,
canonical serialization, durable ordered states and no unapproved files.
The only output is a fixed-redacted manual recovery classification. It
does NOT reconnect, auto-delete, retry, execute Core, open v9 source or
authorize release. No external Portainer/GHCR/SMTP interactions.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import stat
from typing import Any

from v10_portainer_isolated_stack_rehearsal import (
    _SCHEMA, _FILES, _SHA, _NAME, _canonical, _json,
    _mode_0700, _private_bytes,
)

_DENIAL="original v10 isolated Portainer crash journal readback denied"
_PREFIX=b"v10-portainer-isolated-journal\x00"
_KEYS=(
    frozenset(("schema","state","previous_mac","mac",
               "v9_metadata_sha256","v9_compose_sha256",
               "candidate_sha256","v9_stack_id","endpoint_id",
               "candidate_stack_name","operator_approval_sha256")),
    frozenset(("schema","state","previous_mac","mac","stack_id")),
    frozenset(("schema","state","previous_mac","mac","stack_id")),
    frozenset(("schema","state","previous_mac","mac",
               "stack_id","v9_metadata_sha256","v9_compose_sha256")),
)
_STATES=("intent","created","rollback-intent","completed")
_PHASES=(
    "create_outcome_unknown_manual_only",
    "created_candidate_known_manual_only",
    "candidate_delete_outcome_unknown_manual_only",
    "disposable_cleanup_complete_in_previous_process_not_reverified_now",
)


class V10OriginalPortainerJournalRecoveryDenied(PermissionError):
    """Fixed refusal; don't expose the original Compose or operator key."""


def _deny()->None:
    raise V10OriginalPortainerJournalRecoveryDenied(_DENIAL)


def _require_sha(value:Any)->None:
    if type(value) is not str or _SHA.fullmatch(value) is None:
        _deny()


def verify_original_v10_portainer_one_use_crash_journal(
    *,
    exclusive_journal_root:Path,
    journal_hmac_key:bytes,
    expected_original_v9_stack_id:int,
    expected_endpoint_id:int,
    independently_pinned_v9_metadata_sha256:str,
    independently_pinned_v9_compose_sha256:str,
    independently_pinned_signed_candidate_yaml_sha256:str,
    independently_pinned_operator_approval_sha256:str,
    independently_pinned_new_candidate_name:str,
    explicit_offline_preproduction_only:bool=False,
)->dict[str,Any]:
    """One bounded O(4KiB) audit, no transport, never an action resume.

    The expected digests must originate from a separate owner preflight.
    A valid journal HMAC authenticates what the PREVIOUS process recorded,
    not current Portainer state or actual Docker/OCI/SMTP operation success.
    """
    try:
        if (
            explicit_offline_preproduction_only is not True
            or os.name!="posix" or os.geteuid()==0
            or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
            or os.getenv("POSTMASTER_V10_OPERATOR_CI_ONLY")!="1"
            or not isinstance(exclusive_journal_root,Path)
            or not exclusive_journal_root.is_absolute()
            or exclusive_journal_root.parent!=Path("/tmp")
            or not exclusive_journal_root.name.startswith("postmaster-v10-portainer-ci-")
            or type(journal_hmac_key) is not bytes
            or len(journal_hmac_key)!=32
            or type(expected_original_v9_stack_id) is not int
            or not 1<=expected_original_v9_stack_id<=2**31-1
            or type(expected_endpoint_id) is not int
            or not 1<=expected_endpoint_id<=2**31-1
            or type(independently_pinned_new_candidate_name) is not str
            or not _NAME.fullmatch(independently_pinned_new_candidate_name)
            or not independently_pinned_new_candidate_name.startswith(
                "postmaster-v10-ci-"
            )
        ):
            _deny()
        for value in (
            independently_pinned_v9_metadata_sha256,
            independently_pinned_v9_compose_sha256,
            independently_pinned_signed_candidate_yaml_sha256,
            independently_pinned_operator_approval_sha256,
        ):
            _require_sha(value)
        _mode_0700(exclusive_journal_root)
        journal=exclusive_journal_root/"one-use-portainer"
        _mode_0700(journal)
        before=journal.lstat()
        if (
            before.st_nlink!=2
            or before.st_uid!=os.geteuid()
        ):
            # A directory can have additional subdirectories; this
            # journal must contain files ONLY (no unexpected mounts).
            _deny()
        entries=os.listdir(journal)
        if (
            not 1<=len(entries)<=4
            or entries!=list(_FILES[:len(entries)])
                and set(entries)!=set(_FILES[:len(entries)])
            or any(name not in _FILES for name in entries)
        ):
            _deny()
        previous="0"*64
        stack_id=None
        for index,name in enumerate(_FILES[:len(entries)]):
            blob=_private_bytes(journal/name,max_bytes=4096)
            if not blob.endswith(b"\n"):
                _deny()
            record=_json(blob[:-1])
            if (
                type(record) is not dict
                or set(record)!=_KEYS[index]
                or record.get("schema")!=_SCHEMA
                or record.get("state")!=_STATES[index]
                or record.get("previous_mac")!=previous
            ):
                _deny()
            signature=record.pop("mac")
            _require_sha(signature)
            if not hmac.compare_digest(
                hmac.new(journal_hmac_key,_PREFIX+_canonical(record),
                         hashlib.sha256).hexdigest(),
                signature,
            ):
                _deny()
            # Enforce ONLY canonical write-once records, no duplicate JSON
            # members, whitespace or reordered fields may bypass parser.
            if _canonical({**record,"mac":signature})+b"\n"!=blob:
                _deny()
            if index==0:
                if (
                    type(record["v9_stack_id"]) is not int
                    or record["v9_stack_id"]!=expected_original_v9_stack_id
                    or type(record["endpoint_id"]) is not int
                    or record["endpoint_id"]!=expected_endpoint_id
                    or record["v9_metadata_sha256"]!=
                        independently_pinned_v9_metadata_sha256
                    or record["v9_compose_sha256"]!=
                        independently_pinned_v9_compose_sha256
                    or record["candidate_sha256"]!=
                        independently_pinned_signed_candidate_yaml_sha256
                    or record["candidate_stack_name"]!=
                        independently_pinned_new_candidate_name
                    or record["operator_approval_sha256"]!=
                        independently_pinned_operator_approval_sha256
                ):
                    _deny()
            else:
                value=record["stack_id"]
                if (
                    type(value) is not int
                    or not 1<=value<=2**31-1
                    or value==expected_original_v9_stack_id
                    or (stack_id is not None and value!=stack_id)
                ):
                    _deny()
                stack_id=value
                if index==3 and (
                    record["v9_metadata_sha256"]!=
                        independently_pinned_v9_metadata_sha256
                    or record["v9_compose_sha256"]!=
                        independently_pinned_v9_compose_sha256
                ):
                    _deny()
            previous=signature
        after=journal.lstat()
        if (
            (before.st_dev,before.st_ino,before.st_mode,before.st_uid,
             before.st_nlink, before.st_mtime_ns)!=
            (after.st_dev,after.st_ino,after.st_mode,after.st_uid,
             after.st_nlink,after.st_mtime_ns)
            or set(os.listdir(journal))!=set(entries)
        ):
            _deny()
        phase=_PHASES[len(entries)-1]
        return {
            "kind":"postmaster.v10.preproduction.portainer-journal-recovery.v1",
            "hmac_chained_one_use_journal_physically_verified":True,
            "original_v9_compose_and_metadata_digests_bound_to_prior_intent":True,
            "signed_source_candidate_compose_digest_bound_to_prior_intent":True,
            "external_operator_approval_record_sha256_bound_to_prior_intent":True,
            "external_operator_signature_independently_reverified_now":False,
            "previous_process_journal_stage":phase,
            "last_journal_record_count":len(entries),
            "candidate_id_known_from_durable_host_receipt":stack_id is not None,
            "durably_journaled_new_candidate_stack_id":stack_id,
            "candidate_delete_might_have_occurred":
                len(entries)>=3,
            "candidate_creation_might_have_occurred":True,
            "manual_operator_review_required":len(entries)<4,
            "resume_create_or_delete_automatically_authorized":False,
            "new_portainer_mutating_request_executed_by_this_readback":False,
            "original_v9_source_or_Portainer_contacted_by_this_readback":False,
            "original_v9_live_state_reverified_now":False,
            "new_candidate_live_absence_reverified_now":False,
            "real_external_portainer_verified":False,
            "production_ready":False,
            "live_cutover_authorized":False,
        }
    except BaseException:
        _deny()


__all__=(
    "V10OriginalPortainerJournalRecoveryDenied",
    "verify_original_v10_portainer_one_use_crash_journal",
)
