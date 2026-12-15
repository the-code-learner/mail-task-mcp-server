"""First-boot native upgrade wiring from fixed operator-private files.

Only the original, already completed signed offline stage is opened.
All derivative construction happens AFTER durable owner approval consumption.
No recovery, v9 writer, provider, plugin or production authority.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from postmaster.plugin_tool_catalog_v10 import VerifiedArtifact
from v10_offline_handoff_cli import _private_bytes, _require_owner_context
from v10_owner_file_first_party_runtime_profile import _identity, _disjoint
from v10_owner_file_remote_head_files import OwnerRemoteHeadFiles, allowed_native_files
from v10_original_stage_sqlite_core_mount import open_original_migrated_eight_sqlite_in_core
from v10_original_migrated_file_store_core_binding import OriginalV10MigratedCoreReadOnlyFileStore
from v10_original_eight_db_private_derivative import derive_private_original_eight_sqlite, _locked_root
from v10_original_host_generation_head_witness import load_original_v10_host_witness_bound_generation_by_host
from v10_original_file_blobs_private_derivative import derive_private_original_file_blobs

_RUNNER=Path("/opt/postmaster/bin/postmaster-plugin-runner")
_KEYS=("database-derivative","blob-derivative","generation","host-head","outside-head")
_ANCHOR="v10-outside-original-head-native"
_CANDIDATE="candidate-v10-private-001"
_ROOTS=("candidate-derived-v10-sqlite","candidate-derived-v10-blobs",
        "candidate-mutable-generation-journal","candidate-host-generation-head-witness")
_FILES=frozenset(("runner.sha256","tls.pem","tls.key",_ANCHOR,
                  *(name+".key" for name in _KEYS)))


class V10UpgradeNativeBootstrapDenied(PermissionError):
    """Fixed redacted bootstrap denial."""


def _deny():
    raise V10UpgradeNativeBootstrapDenied("v10 private native upgrade bootstrap refused")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


@dataclass(repr=False)
class UpgradeNativeBootstrap:
    root:Path
    ipc_root:Path
    workspace:Path
    identities:dict
    keys:dict
    runner_sha:str
    claim:dict
    remote_head:OwnerRemoteHeadFiles|None=None

    def assert_first_boot_by_host(self,workspace:Path,job_id:str):
        if (
            workspace!=self.workspace
            or _identity(workspace)!=self.identities["workspace"]
            or _identity(self.root)!=self.identities["root"]
            or _identity(self.ipc_root)!=self.identities["ipc"]
            or _identity(self.root/_ANCHOR)!=self.identities["outside_head"]
            or tuple(self.ipc_root.iterdir())
            or tuple((self.root/_ANCHOR).iterdir())
            or any((workspace/name).exists() or (workspace/name).is_symlink()
                   for name in _ROOTS)
        ):
            _deny()

    def layout(self):
        db,blobs,journal,head=(self.workspace/name for name in _ROOTS)
        return dict(
            blob_derivative_parameters={
                "root":blobs,"database_derivative_parameters":{"root":db},
            },
            generation_seal_host_parameters={
                "root_db":db,"root_blobs":blobs,"journal":journal,
                "candidate":_CANDIDATE,"host_key":self.keys["generation"],
            },
            host_head_witness_parameters={
                "root":head,"witness_host_key":self.keys["host-head"],
                "previous_witness_sha256":None,
            },
        )

    def runner_args(self):
        args=dict(
            runner_binary=_RUNNER,expected_original_runner_sha256=self.runner_sha,
            runner_private_directory=self.ipc_root,
            startup_signed_wit_identity=VerifiedArtifact(
                "com.postmaster.smoke","inst_smoke123",
                _sha(bytes.fromhex("0061736d0d000100")),
            ),
            tls_cert_file=self.root/"tls.pem",tls_key_file=self.root/"tls.key",
            external_anchor_root=self.root/_ANCHOR,
            external_anchor_host_key=self.keys["outside-head"],
            explicit_development_opt_in=True,
        )
        if self.remote_head is not None:
            args["remote_monotonic_head_client_by_host"]=self.remote_head.client_by_host()
        return args

    def _open_recovery_source(self,*,stage,settings,proof_only):
        if (
            stage["workspace"]!=self.workspace
            or _identity(self.workspace)!=self.identities["workspace"]
            or _identity(self.root)!=self.identities["root"]
            or _identity(self.ipc_root)!=self.identities["ipc"]
            or _identity(self.root/_ANCHOR)!=self.identities["outside_head"]
        ):
            _deny()
        for name in _ROOTS:
            _identity(self.workspace/name)
        mount=open_original_migrated_eight_sqlite_in_core(
            offline_install_parameters=stage,explicit_readonly_core_opt_in=True,
        )
        try:
            source=OriginalV10MigratedCoreReadOnlyFileStore(
                mount=mount,offline_install_parameters=stage,
                host_system_settings=settings,explicit_readonly_generation_proof=proof_only,
                explicit_development_opt_in=True,
            )
            return mount,source
        except BaseException:
            mount.close()
            _deny()

    def _recover_proof(self,*,source,layout,generation,head):
        gen=layout["generation_seal_host_parameters"]
        witness=layout["host_head_witness_parameters"]
        # The exact original private clone locks: same order as the canonical
        # mutating FileStore. The actual constructor verifies again under them.
        with ExitStack() as stack:
            for root in sorted((gen["root_db"],gen["root_blobs"]),key=str):
                stack.enter_context(_locked_root(root,exclusive=True))
            proof=load_original_v10_host_witness_bound_generation_by_host(
                source=source,root=witness["root"],witness_host_key=witness["witness_host_key"],
                generation_root_db=gen["root_db"],generation_root_blobs=gen["root_blobs"],
                generation_journal=gen["journal"],candidate=gen["candidate"],
                generation_host_key=gen["host_key"],expected_generation=generation,
                expected_host_witness_sha256=head,explicit_development_opt_in=True,
            )
            if proof.spent or proof.generation_index!=generation or (
                proof.host_head_guard.expected_witness_sha256!=head
            ):
                _deny()
            return proof

    def verify_recovery_by_host(self,*,stage,generation,head):
        """Read-only immutable source and clone proof, no profile SQL."""
        mount=None
        try:
            mount,source=self._open_recovery_source(stage=stage,settings=None,proof_only=True)
            self._recover_proof(source=source,layout=self.layout(),generation=generation,head=head)
        except BaseException:
            _deny()
        finally:
            if mount is not None:
                mount.close()

    def construct_recovered_upgrade_by_host(self,*,preview,stage,settings,generation,head):
        """Only after durable owner recovery spend. Never derive new copies."""
        mount=None
        try:
            mount,source=self._open_recovery_source(stage=stage,settings=settings,proof_only=False)
            layout=self.layout()
            gen=layout["generation_seal_host_parameters"]
            witness=layout["host_head_witness_parameters"]
            proof=self._recover_proof(source=source,layout=layout,generation=generation,head=head)
            witness["previous_witness_sha256"]=head
            db_args=dict(
                mount=mount,preview_parameters=preview,offline_install_parameters=stage,
                root=gen["root_db"],candidate_name=_CANDIDATE,
                host_key=self.keys["database-derivative"],explicit_development_opt_in=True,
            )
            blob_args=dict(
                store=source,database_derivative_parameters=db_args,root=gen["root_blobs"],
                candidate_name=_CANDIDATE,host_key=self.keys["blob-derivative"],
                explicit_development_opt_in=True,
            )
            return ({
                **self.runner_args(),**layout,"source":source,
                "blob_derivative_parameters":blob_args,
                "recovered_clean_generation_by_host":proof,
            },mount)
        except BaseException:
            if mount is not None:
                mount.close()
            _deny()

    def construct_upgrade_by_host(self,*,preview,stage,settings):
        """One first generation, after the signed activation marker exists."""
        mount=None
        try:
            self.assert_first_boot_by_host(stage["workspace"],stage["job_id"])
            layout=self.layout()
            generation=layout["generation_seal_host_parameters"]
            db=generation["root_db"]
            blobs=generation["root_blobs"]
            # Exclusive mkdir; partial derivatives remain quarantined.
            db.mkdir(mode=0o700)
            blobs.mkdir(mode=0o700)
            mount=open_original_migrated_eight_sqlite_in_core(
                offline_install_parameters=stage,explicit_readonly_core_opt_in=True,
            )
            source=OriginalV10MigratedCoreReadOnlyFileStore(
                mount=mount,offline_install_parameters=stage,
                host_system_settings=settings,explicit_development_opt_in=True,
            )
            db_args=dict(
                mount=mount,preview_parameters=preview,offline_install_parameters=stage,
                root=db,candidate_name=_CANDIDATE,host_key=self.keys["database-derivative"],
                explicit_development_opt_in=True,
            )
            derive_private_original_eight_sqlite(**db_args)
            blob_args=dict(
                store=source,database_derivative_parameters=db_args,root=blobs,
                candidate_name=_CANDIDATE,host_key=self.keys["blob-derivative"],
                explicit_development_opt_in=True,
            )
            derive_private_original_file_blobs(**blob_args)
            return ({
                **self.runner_args(),**layout,"source":source,
                "blob_derivative_parameters":blob_args,
            },mount)
        except BaseException:
            if mount is not None:
                try:
                    mount.close()
                except BaseException:
                    pass
            _deny()


def load_upgrade_native_bootstrap_by_host(*,root,ipc_root,workspace,excluded_roots):
    """Strict read-only claim material; no source mount or SQLite here."""
    try:
        _require_owner_context()
        identities={"root":_identity(root),"ipc":_identity(ipc_root),
                    "outside_head":_identity(root/_ANCHOR),
                    "workspace":_identity(workspace)}
        if (
            ipc_root.parent!=Path("/tmp")
            or not _disjoint(root,ipc_root)
            or any(not _disjoint(path,other) for path in (root,ipc_root)
                   for other in (workspace,*excluded_roots))
            or not allowed_native_files(root,_FILES)
            or len(set(identities.values()))!=4
            or not _RUNNER.is_file() or _RUNNER.is_symlink()
        ):
            _deny()
        pin=_private_bytes(str(root/"runner.sha256"),limit=64,exact=64)
        digest=pin.decode("ascii")
        if re.fullmatch(r"[a-f0-9]{64}",digest) is None:
            _deny()
        with _RUNNER.open("rb") as f:
            if hashlib.file_digest(f,"sha256").hexdigest()!=digest:
                _deny()
        keys={name:_private_bytes(str(root/(name+".key")),limit=32,exact=32)
              for name in _KEYS}
        if len(set(keys.values()))!=len(keys):
            _deny()
        hashes={name+".key":_sha(key) for name,key in keys.items()}
        for name in ("tls.pem","tls.key"):
            hashes[name]=_sha(_private_bytes(str(root/name),limit=16384))
        hashes["runner.sha256"]=_sha(pin)
        if (
            _identity(root)!=identities["root"]
            or _identity(ipc_root)!=identities["ipc"]
            or _identity(root/_ANCHOR)!=identities["outside_head"]
            or _identity(workspace)!=identities["workspace"]
            or not allowed_native_files(root,_FILES)
        ):
            _deny()
        claim={
            "first_party_native_upgrade_bootstrap_sha256":_sha(json.dumps(
                {"files":hashes,"directories":identities,"candidate":_CANDIDATE,
                 "derived_roots":_ROOTS},sort_keys=True,separators=(",",":"),
                ensure_ascii=True,allow_nan=False,
            ).encode("ascii")),
            "first_party_native_upgrade_initial_boot_only":True,
        }
        return UpgradeNativeBootstrap(root,ipc_root,workspace,identities,keys,digest,claim)
    except BaseException:
        _deny()
