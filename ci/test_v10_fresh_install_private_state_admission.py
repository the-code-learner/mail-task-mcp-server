"""35 actual fresh-install v10 state admission tests: separate from v9 migration.

Only disposable synthetic /tmp storage and source files. Never operates on
installed DATA/CODE, real credentials, SMTP, Portainer or external services.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from v10_state_transition import (
    MARKER, V10StageDenied, prepare_fresh, verify_fresh, main,
)


class V10PrivateFreshStagingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="v10-fresh-source-admission-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.protected=self.root/"synthetic-old-v9"
        self.protected.mkdir(mode=0o700)
        self.code=self.protected/"code"
        self.data=self.protected/"data"
        self.data.mkdir(mode=0o700)
        self.code.mkdir(mode=0o700)
        (self.data/"mail-accounts.key").write_bytes(b"synthetic-private-old-key-\x00")
        (self.data/"scheduler.db").write_bytes(b"synthetic-untrusted-v9-SQLite")
        (self.code/"version").write_text("v9.8.12-beta.3")
        self.fresh=self.root/"new-v10-fresh"
        self.before=self.snapshot_protected()

    def snapshot_protected(self):
        evidence=[]
        for path in (self.protected,self.data,self.code,
                     self.data/"mail-accounts.key",self.data/"scheduler.db",
                     self.code/"version"):
            st=path.lstat()
            evidence.append((
                path.relative_to(self.protected).as_posix() if path!=self.protected else ".",
                st.st_mode,st.st_dev,st.st_ino,st.st_size,
                st.st_mtime_ns,st.st_ctime_ns,
                hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None,
            ))
        return tuple(evidence)

    def tearDown(self):
        self.assertEqual(self.snapshot_protected(),self.before,
                         "fresh stage or hostile source test modified original v9 DATA/CODE")

    def stage(self):
        response=prepare_fresh(self.fresh,protected=(self.data,self.code))
        self.assertTrue(response["ok"])
        self.assertEqual(response["install_mode"],"fresh")
        self.assertIs(response["activation_allowed"],False)
        return self.fresh/"data"/MARKER

    def assert_denied(self):
        with self.assertRaises(V10StageDenied):
            verify_fresh(self.fresh)

    def test_exact_fresh_stage_has_only_marker_no_legacy(self):
        marker=self.stage()
        self.assertEqual(set(self.fresh.iterdir()),{self.fresh/"data"})
        self.assertEqual(set((self.fresh/"data").iterdir()),{marker})
        self.assertEqual(verify_fresh(self.fresh)["install_mode"],"fresh")

    def test_marker_always_denies_cutover_and_has_no_backup_source(self):
        marker=self.stage()
        values=json.loads(marker.read_text())
        self.assertEqual(values["state"],"STAGED_NOT_ACTIVATED")
        self.assertIsNone(values["backup_manifest_sha256"])
        self.assertFalse(values["origin_complete_v9_data_and_code_preserved"])
        self.assertFalse(values["authorized_for_live_cutover"])
        self.assertFalse(values["external_stack_secrets_reconciled"])
        self.assertFalse(values["application_restore_test_passed"])
        self.assertFalse(values["legacy_release_pin_reused"])

    def test_fresh_stage_private_mode_owner_and_nlink(self):
        marker=self.stage()
        for folder in (self.fresh,self.fresh/"data"):
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode),0o700)
            self.assertEqual(folder.stat().st_uid,os.geteuid())
        meta=marker.stat()
        self.assertEqual(stat.S_IMODE(meta.st_mode),0o600)
        self.assertEqual(meta.st_uid,os.geteuid())
        self.assertEqual(meta.st_nlink,1)

    def test_fresh_does_not_import_or_generate_user_private_keys(self):
        self.stage()
        for name in (
            "mail-accounts.key","email-analytics.key","scheduler.db",
            "analytics.db","contacts.db",".postmaster-v10-migration",
            "plugins","settings.db","release-channel",
        ):
            self.assertFalse((self.fresh/"data"/name).exists(),name)

    def test_reverify_fresh_is_idempotent_and_zero_write(self):
        marker=self.stage()
        before=(marker.read_bytes(),marker.stat().st_mtime_ns,
                marker.stat().st_ino,marker.stat().st_ctime_ns)
        for _ in range(10):
            self.assertEqual(verify_fresh(self.fresh)["install_mode"],"fresh")
        after=(marker.read_bytes(),marker.stat().st_mtime_ns,
               marker.stat().st_ino,marker.stat().st_ctime_ns)
        self.assertEqual(before,after)

    def test_repeated_fresh_stage_destination_denied_without_mutation(self):
        marker=self.stage()
        original=(marker.read_bytes(),marker.stat().st_ino)
        with self.assertRaises(V10StageDenied):
            prepare_fresh(self.fresh,protected=(self.data,self.code))
        self.assertEqual((marker.read_bytes(),marker.stat().st_ino),original)

    def test_competing_fresh_installers_have_exactly_one_success(self):
        def attempt(_):
            try:
                prepare_fresh(self.fresh,protected=(self.data,self.code))
                return "one-success"
            except V10StageDenied:
                return "one-refusal"
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=sorted(pool.map(attempt,range(2)))
        self.assertEqual(outcomes,["one-refusal","one-success"])
        self.assertFalse(verify_fresh(self.fresh)["activation_allowed"])

    def test_two_disjoint_new_installations_have_no_shared_state(self):
        first=self.stage()
        second=self.root/"another-completely-new-v10"
        result=prepare_fresh(second,protected=(self.data,self.code,self.fresh))
        self.assertEqual(result["install_mode"],"fresh")
        self.assertNotEqual(first.stat().st_ino,(second/"data"/MARKER).stat().st_ino)
        self.assertEqual(verify_fresh(second)["install_mode"],"fresh")

    def test_absolute_staging_required(self):
        with self.assertRaises(V10StageDenied):
            prepare_fresh(Path("relative-v10"),protected=(self.data,self.code))
        self.assertFalse(self.fresh.exists())

    def test_fresh_verifier_refuses_relative_target(self):
        self.stage()
        with self.assertRaises(V10StageDenied):
            verify_fresh(Path("relative-v10"))

    def test_parent_symlink_redirect_to_old_v9_rejected(self):
        alias=self.root/"old-volume-link"
        alias.symlink_to(self.data,target_is_directory=True)
        with self.assertRaises(V10StageDenied):
            prepare_fresh(alias/"fake-v10",protected=(self.data,self.code))
        self.assertFalse((self.data/"fake-v10").exists())

    def test_verifier_refuses_symlink_root_even_when_bytes_match(self):
        self.stage()
        alias=self.root/"alias-v10"
        alias.symlink_to(self.fresh,target_is_directory=True)
        with self.assertRaises(V10StageDenied):
            verify_fresh(alias)

    def test_verifier_refuses_symlink_parent_even_when_bytes_match(self):
        self.stage()
        alias=self.root/"alias-stage-parent"
        alias.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(V10StageDenied):
            verify_fresh(alias/self.fresh.name)

    def test_verifier_refuses_unprivileged_root_mode_expansion(self):
        self.stage()
        self.fresh.chmod(0o755)
        self.assert_denied()

    def test_verifier_refuses_unprivileged_data_mode_expansion(self):
        self.stage()
        (self.fresh/"data").chmod(0o750)
        self.assert_denied()

    def test_verifier_refuses_public_marker_mode(self):
        marker=self.stage()
        marker.chmod(0o644)
        self.assert_denied()

    def test_verifier_refuses_hardlinked_marker(self):
        marker=self.stage()
        os.link(marker,self.root/"hardlinked-stage-intent")
        self.assert_denied()

    def test_verifier_refuses_symlinked_marker(self):
        marker=self.stage()
        copy=self.root/"saved-marker"
        marker.rename(copy)
        marker.symlink_to(copy)
        self.assert_denied()

    def test_instant_symlink_swap_between_lstat_and_open_denied(self):
        marker=self.stage()
        copy=self.root/"original-stage-marker"
        original_open=os.open
        swapped=False
        def swap_before_open(name,flags,*args,**kwargs):
            nonlocal swapped
            if str(name)==str(marker) and not swapped:
                swapped=True
                marker.rename(copy)
                marker.symlink_to(copy)
            return original_open(name,flags,*args,**kwargs)
        with patch("v10_state_transition.os.open",side_effect=swap_before_open):
            self.assert_denied()
        self.assertTrue(swapped)

    def test_original_inode_swapped_after_open_but_before_read_denied(self):
        marker=self.stage()
        replacement=self.root/"replacement-with-identical-json"
        replacement.write_bytes(marker.read_bytes())
        replacement.chmod(0o600)
        original_fstat=os.fstat
        swapped=False
        def replace_before_fstat(fd):
            nonlocal swapped
            if not swapped:
                swapped=True
                os.replace(replacement,marker)
            return original_fstat(fd)
        with patch("v10_state_transition.os.fstat",side_effect=replace_before_fstat):
            self.assert_denied()
        self.assertTrue(swapped)

    def test_fifo_marker_rejected_without_blocking_read(self):
        marker=self.stage()
        marker.unlink()
        os.mkfifo(marker,0o600)
        self.assert_denied()

    def test_verifier_refuses_missing_or_interrupted_marker(self):
        marker=self.stage()
        marker.unlink()
        self.assert_denied()
        marker.write_bytes(b'{"format_version":')
        marker.chmod(0o600)
        self.assert_denied()

    def test_verifier_refuses_oversized_marker(self):
        marker=self.stage()
        marker.write_bytes(b"{" + b" "*8192 + b"}")
        self.assert_denied()

    def test_forged_active_cutover_flag_is_denied(self):
        marker=self.stage()
        value=json.loads(marker.read_text())
        value["authorized_for_live_cutover"]=True
        marker.write_text(json.dumps(value))
        self.assert_denied()

    def test_fake_upgrade_marker_and_backup_pin_denied(self):
        marker=self.stage()
        value=json.loads(marker.read_text())
        value["install_mode"]="upgrade"
        value["backup_manifest_sha256"]="f"*64
        value["origin_complete_v9_data_and_code_preserved"]=True
        marker.write_text(json.dumps(value))
        self.assert_denied()

    def test_forged_upgrade_field_in_fresh_marker_denied(self):
        marker=self.stage()
        value=json.loads(marker.read_text())
        value["unexpected_legacy_credentials"]="fake"
        marker.write_text(json.dumps(value))
        self.assert_denied()

    def test_foreign_sqlite_state_in_data_denied(self):
        self.stage()
        (self.fresh/"data"/"mail_policy.db").write_bytes(b"v9-synthetic")
        self.assert_denied()

    def complete_receipt(self):
        self.stage()
        root=self.fresh/"v10-offline-complete-admission"
        root.mkdir(mode=0o700)
        receipt=root/"complete.v1.json"
        receipt.write_bytes(b'{"synthetic":"not-an-authenticated-host-HMAC"}')
        receipt.chmod(0o600)
        return root,receipt

    def test_real_complete_offline_receipt_structure_is_allowed_but_inert(self):
        root,receipt=self.complete_receipt()
        self.assertEqual(root.stat().st_mode & 0o777,0o700)
        self.assertEqual(receipt.stat().st_mode & 0o777,0o600)
        result=verify_fresh(self.fresh)
        self.assertEqual(result["install_mode"],"fresh")
        self.assertFalse(result["activation_allowed"])
        # This low-level verifier is structural; only the separate genuine
        # installer may verify its keyed HMAC and original source evidence.
        self.assertFalse((self.fresh/"data"/"scheduler.db").exists())

    def test_completed_fresh_rejects_unexpected_root_siblings(self):
        root,receipt=self.complete_receipt()
        (self.fresh/"invented-legacy-source").mkdir()
        self.assert_denied()
        (self.fresh/"invented-legacy-source").rmdir()
        self.assertFalse(verify_fresh(self.fresh)["activation_allowed"])

    def test_completed_fresh_rejects_extra_receipt_directory_entries(self):
        root,receipt=self.complete_receipt()
        (root/"unreviewed.env").write_bytes(b"synthetic-dont-adopt")
        self.assert_denied()

    def test_completed_fresh_rejects_public_or_linked_receipt(self):
        root,receipt=self.complete_receipt()
        receipt.chmod(0o644)
        self.assert_denied()
        receipt.chmod(0o600)
        link=self.root/"outside-stage-hardlink-to-completion"
        os.link(receipt,link)
        self.assert_denied()
        link.unlink()
        self.assertFalse(verify_fresh(self.fresh)["activation_allowed"])

    def test_completed_fresh_rejects_symlink_or_incomplete_receipt(self):
        root,receipt=self.complete_receipt()
        original=self.root/"outside-stage-copy"
        receipt.rename(original)
        receipt.symlink_to(original)
        self.assert_denied()
        receipt.unlink()
        receipt.write_bytes(b"")
        receipt.chmod(0o600)
        self.assert_denied()

    def test_foreign_legacy_archive_in_root_denied(self):
        self.stage()
        (self.fresh/"legacy-code").mkdir()
        self.assert_denied()

    def test_cli_fresh_rejects_v9_backup_and_redacts_paths(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--prepare-fresh",str(self.fresh),
                "--backup",str(self.protected),
                "--protect-root",str(self.data),
            ])
        self.assertEqual(rc,2)
        self.assertFalse(self.fresh.exists())
        self.assertNotIn(str(self.root),out.getvalue())
        self.assertNotIn("synthetic-private-old-key",out.getvalue())

    def test_cli_fresh_without_backup_is_staged_but_not_activated(self):
        out=StringIO()
        with redirect_stdout(out):
            rc=main([
                "--prepare-fresh",str(self.fresh),
                "--protect-root",str(self.data),
                "--protect-root",str(self.code),
            ])
        self.assertEqual(rc,0)
        data=json.loads(out.getvalue())
        self.assertEqual(data["install_mode"],"fresh")
        self.assertFalse(data["activation_allowed"])
        self.assertFalse(verify_fresh(self.fresh)["activation_allowed"])


if __name__=="__main__":
    unittest.main()
