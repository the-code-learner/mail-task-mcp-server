#!/usr/bin/env python3
"""Compare OLD v9 vs candidate v10 offline operator-provided environment.

Only validated local, owner-private KEY=VALUE files are accepted. This script
does NOT inspect Docker/Portainer, retrieve secrets, upload config, write an
output containing values, or change any running instance. No shell/eval.
The result is a REDACTED compatibility gate, never a deployment permission.
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys

KEY_RE=re.compile(r"[A-Z_][A-Z0-9_]*")
# ONLY old bootstrap implementation controls, which must not be allowed to
# pin/reselect the independent v10 OCI release. User preferences such as
# stable/beta are preserved separately from the legacy mcp_code volume.
V9_BOOTSTRAP_ONLY=frozenset({
    "POSTMASTER_VERSION",
    "POSTMASTER_REF",
    "POSTMASTER_REPO",
    "POSTMASTER_CHECK_UPDATES_ON_START",
    "POSTMASTER_FORCE_REFRESH",
    "POSTMASTER_REFRESH_ON_START",
    "POSTMASTER_RUNTIME_CONTROL_PATH",
})


class V10ExternalConfigDenied(RuntimeError):
    pass


def _expected_migrated_setting(key: str, old: bytes) -> bytes:
    """Only deterministic in-volume old-code path remaps are permitted.

    The legacy code volume is copied to /data/.postmaster-v10-migration/
    legacy-code. All other application settings must be byte-identical.
    """
    from v10_state_path_audit import expected_migrated_setting
    from v10_state_transition import V10StageDenied
    try:
        return expected_migrated_setting(key, old)
    except V10StageDenied as exc:
        raise V10ExternalConfigDenied("legacy state remapping invalid") from exc


def read_private_env_values(path: Path) -> dict[str, bytes]:
    """Strict literal dotenv, one line per setting: no shell expansion."""
    if not isinstance(path,Path) or path.is_symlink() or not path.is_file():
        raise V10ExternalConfigDenied("private offline environment input required")
    metadata=path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid!=os.getuid()
        or metadata.st_nlink!=1
        or stat.S_IMODE(metadata.st_mode)&0o077
        or metadata.st_size>256*1024
    ):
        raise V10ExternalConfigDenied("unsafe external configuration file permissions")
    try:
        # A standard OS variable cannot contain NUL; explicit literal values
        # are compared exactly, WITHOUT stripping whitespace or quotes.
        data=path.read_bytes()
        if b"\x00" in data or b"\r" in data or len(data)>256*1024:
            raise V10ExternalConfigDenied("invalid offline environment encoding")
        lines=data.decode("utf-8").splitlines()
        if len(lines)>4096:
            raise V10ExternalConfigDenied("too many offline configuration lines")
        result:dict[str,bytes]={}
        for line in lines:
            if not line or line.lstrip().startswith("#"):
                continue
            key,sep,value=line.partition("=")
            if not sep or not KEY_RE.fullmatch(key) or key in result:
                raise V10ExternalConfigDenied(
                    "ambiguous or unsupported private environment syntax"
                )
            if "\n" in value or "\x00" in value:
                raise V10ExternalConfigDenied("multiline private config unsupported")
            result[key]=value.encode("utf-8")
        return result
    except (OSError,ValueError,UnicodeError) as exc:
        raise V10ExternalConfigDenied("private configuration cannot be read safely") from exc


def compare_legacy_environment(
    previous: dict[str,bytes], proposed: dict[str,bytes],
) -> dict:
    if not isinstance(previous,dict) or not previous or not isinstance(proposed,dict):
        raise V10ExternalConfigDenied("complete old and new stack configurations required")
    if set(proposed)&V9_BOOTSTRAP_ONLY:
        # Even if the old and new values match, a v9 source selector cannot
        # be carried into the independent v10 OCI bootstrap environment.
        raise V10ExternalConfigDenied(
            "candidate v10 configuration still includes v9-only updater controls"
        )
    original_keys=set(previous)-V9_BOOTSTRAP_ONLY
    if not original_keys:
        raise V10ExternalConfigDenied("legacy configuration contains no application settings")
    for key in original_keys:
        old=previous[key]
        new=proposed.get(key)
        if (
            not isinstance(old,bytes) or not isinstance(new,bytes)
            or not hmac.compare_digest(_expected_migrated_setting(key,old),new)
        ):
            raise V10ExternalConfigDenied(
                "old Postmaster setting/credential missing or changed in v10 candidate"
            )
    return {
        "ok":True,
        "mode":"upgrade",
        "original_application_config_fields_preserved":len(original_keys),
        "excluded_legacy_bootstrap_only_fields":len(set(previous)&V9_BOOTSTRAP_ONLY),
        "v10_additional_config_fields":len(set(proposed)-set(previous)),
        "original_stack_config_values_match":True,
        # Values that live in external Docker secrets mounts, or Portainer
        # secret managers, are NOT proven by comparing environment alone.
        "requires_external_secret_mount_audit":True,
        "requires_runtime_application_decryption_test":True,
        "authorized_for_live_cutover":False,
    }


def audit_fresh_environment(candidate: dict[str,bytes]) -> dict:
    if not isinstance(candidate,dict) or not candidate:
        raise V10ExternalConfigDenied("fresh v10 candidate environment required")
    if set(candidate)&V9_BOOTSTRAP_ONLY:
        raise V10ExternalConfigDenied(
            "fresh v10 cannot inherit v9 source-download bootstrap settings"
        )
    return {
        "ok":True,"mode":"fresh",
        "candidate_config_field_count":len(candidate),
        "has_no_legacy_source_bootstrap_settings":True,
        "requires_v10_runtime_configuration_validation":True,
        "authorized_for_live_cutover":False,
    }


def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-fresh",action="store_true")
    group.add_argument("--check-upgrade",action="store_true")
    parser.add_argument("--old-private-env",type=Path)
    parser.add_argument("--new-private-env",type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        next_config=read_private_env_values(args.new_private_env)
        if args.check_fresh:
            if args.old_private_env is not None:
                raise V10ExternalConfigDenied("fresh installation must not use legacy environment")
            result=audit_fresh_environment(next_config)
        else:
            if args.old_private_env is None:
                raise V10ExternalConfigDenied("v9 original environment comparison required")
            old=read_private_env_values(args.old_private_env)
            result=compare_legacy_environment(old,next_config)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (V10ExternalConfigDenied,OSError,ValueError,TypeError) as exc:
        print(json.dumps({
            "ok":False,"error_type":type(exc).__name__,
            "message":"external config migration not proven; no credentials printed",
        },sort_keys=True))
        return 2


if __name__=="__main__":
    sys.exit(main())
