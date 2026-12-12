"""v10 private Portainer config diff: exact secret preservation with no logs."""
from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from v10_external_config_audit import (
    V10ExternalConfigDenied, audit_fresh_environment,
    compare_legacy_environment,read_private_env_values,main,
)


class PrivateExternalConfigurationPreservation(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.old=self.root/"old-private.env"
        self.new=self.root/"v10-private.env"
        self.secret="unique-private-password-DO-NOT-LOG"
        self.old_values=(
            "POSTMASTER_VERSION=latest\n"
            "POSTMASTER_RUNTIME_CONTROL_PATH=/opt/postmaster/.postmaster-runtime-control.json\n"
            "TZ=Europe/Rome\n"
            "MCP_HOST=0.0.0.0\n"
            "MAIL_EMAIL=test@example.test\n"
            "MAIL_PASSWORD="+self.secret+"\n"
            "IMAP_HOST=mail.example.test\n"
            "SMTP_HOST=mail.example.test\n"
            "ENABLE_SEND=false\n"
            "SCHEDULER_DB_PATH=/data/scheduler.db\n"
            "FILE_STORE_ROOT=/data/files\n"
            "MAIL_ACCOUNTS_DB_PATH=/data/mail-accounts.db\n"
            "MAIL_ACCOUNTS_KEY_PATH=/data/mail-accounts.key\n"
        )
        self.new_values=(
            "TZ=Europe/Rome\n"
            "MCP_HOST=0.0.0.0\n"
            "MAIL_EMAIL=test@example.test\n"
            "MAIL_PASSWORD="+self.secret+"\n"
            "IMAP_HOST=mail.example.test\n"
            "SMTP_HOST=mail.example.test\n"
            "ENABLE_SEND=false\n"
            "SCHEDULER_DB_PATH=/data/scheduler.db\n"
            "FILE_STORE_ROOT=/data/files\n"
            "MAIL_ACCOUNTS_DB_PATH=/data/mail-accounts.db\n"
            "MAIL_ACCOUNTS_KEY_PATH=/data/mail-accounts.key\n"
            "POSTMASTER_V10_PLUGIN_SDK_LEVEL=1\n"
        )
        self.old.write_text(self.old_values)
        self.new.write_text(self.new_values)
        self.old.chmod(0o600)
        self.new.chmod(0o600)

    def test_exact_v9_application_settings_and_passwords_survive(self):
        result=compare_legacy_environment(
            read_private_env_values(self.old),read_private_env_values(self.new),
        )
        self.assertTrue(result["original_stack_config_values_match"])
        self.assertEqual(result["excluded_legacy_bootstrap_only_fields"],2)
        self.assertEqual(result["v10_additional_config_fields"],1)
        self.assertFalse(result["authorized_for_live_cutover"])
        self.assertTrue(result["requires_external_secret_mount_audit"])

    def test_old_v9_bootstrap_controls_must_not_appear_in_v10_candidate(self):
        new=read_private_env_values(self.new)
        new["POSTMASTER_VERSION"]=b"latest"
        with self.assertRaises(V10ExternalConfigDenied):
            compare_legacy_environment(read_private_env_values(self.old),new)

    def test_changed_password_or_mail_provider_fails_closed(self):
        original=read_private_env_values(self.old)
        for key in ("MAIL_PASSWORD","IMAP_HOST","SCHEDULER_DB_PATH"):
            modified=read_private_env_values(self.new)
            modified[key]=b"WRONG"
            with self.subTest(key=key):
                with self.assertRaises(V10ExternalConfigDenied):
                    compare_legacy_environment(original,modified)
        missing=read_private_env_values(self.new)
        del missing["MAIL_PASSWORD"]
        with self.assertRaises(V10ExternalConfigDenied):
            compare_legacy_environment(original,missing)

    def test_private_files_cannot_be_symlinks_or_world_readable(self):
        self.new.chmod(0o644)
        with self.assertRaises(V10ExternalConfigDenied):
            read_private_env_values(self.new)
        self.new.chmod(0o600)
        link=self.root/"link.env"
        link.symlink_to(self.new)
        with self.assertRaises(V10ExternalConfigDenied):
            read_private_env_values(link)

    def test_duplicate_keys_or_shell_commands_denied(self):
        for suffix in (
            "MAIL_PASSWORD=another-secret\n",
            "export MAIL_PASSWORD=unsafe\n",
            "MAIL_PASSWORD=$(cat /private/key)\nMAIL_PASSWORD=another\n",
        ):
            with self.subTest(suffix=suffix):
                self.new.write_text(self.new_values+suffix)
                with self.assertRaises(V10ExternalConfigDenied):
                    read_private_env_values(self.new)

    def test_fresh_install_requires_only_new_config_without_v9_updater(self):
        self.assertTrue(audit_fresh_environment({
            "TZ":b"Europe/Rome","ENABLE_SEND":b"false",
        })["ok"])
        with self.assertRaises(V10ExternalConfigDenied):
            audit_fresh_environment({
                "TZ":b"Europe/Rome","POSTMASTER_VERSION":b"latest",
            })

    def test_cli_prints_only_redacted_counts_not_email_passwords(self):
        output=StringIO()
        with redirect_stdout(output):
            rc=main([
                "--check-upgrade","--old-private-env",str(self.old),
                "--new-private-env",str(self.new),
            ])
        self.assertEqual(rc,0)
        printed=output.getvalue()
        self.assertNotIn(self.secret,printed)
        self.assertNotIn("test@example",printed)
        self.assertNotIn("MAIL_PASSWORD",printed)
        self.assertNotIn(str(self.root),printed)


if __name__=="__main__":
    unittest.main()
