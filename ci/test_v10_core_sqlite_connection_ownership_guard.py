"""22 mandatory source-level SQLite connection owner admission regressions.

AST only; no Postmaster runtime/module imports, SMTP, Docker or network.
"""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from v10_core_sqlite_connection_ownership_guard import (
    SQLiteOwnershipAdmissionDenied,audit_source,audit_tree,
)


SAFE="""from .sqlite_owned_connection_v10 import OwnedSQLiteConnection
import sqlite3
def _connect():
    return sqlite3.connect("synthetic", factory=OwnedSQLiteConnection)
"""

LEGACY="""from contextlib import closing
import sqlite3
class Index:
    def _connect(self):
        return sqlite3.connect("synthetic")
    def status(self):
        with closing(self._connect()) as db:
            return db.execute("SELECT 1").fetchone()
"""


class V10SQLiteOwnershipASTAdmissionTests(unittest.TestCase):
    def deny(self,path,source):
        with self.assertRaises(SQLiteOwnershipAdmissionDenied):
            audit_source(path,source)

    def test_allowed_shared_owned_connection_is_accepted(self):
        self.assertEqual(audit_source("safe.py",SAFE),1)

    def test_original_core_tree_has_no_unowned_sqlite_calls(self):
        source=Path(__file__).resolve().parents[1]/"src"/"postmaster"
        receipt=audit_tree(source)
        self.assertGreaterEqual(receipt["python_modules_scanned"],50)
        self.assertGreaterEqual(receipt["sqlite_connect_calls_verified"],10)

    def test_raw_sqlite_with_connection_is_denied(self):
        self.deny("unsafe.py","""import sqlite3
def run():
    with sqlite3.connect("source") as conn:
        return conn.execute("SELECT 1").fetchone()
""")

    def test_raw_connection_returned_from_factory_is_denied(self):
        self.deny("unsafe.py","""import sqlite3
def _connect():
    return sqlite3.connect("source")
""")

    def test_sqlite_import_alias_is_detected(self):
        self.deny("unsafe.py","""import sqlite3 as sql
def run():
    return sql.connect("source")
""")

    def test_from_sqlite_import_connect_alias_is_detected(self):
        self.deny("unsafe.py","""from sqlite3 import connect as connect_src
def run():
    return connect_src("source")
""")

    def test_untrusted_owned_factory_name_without_real_import_is_denied(self):
        self.deny("unsafe.py","""import sqlite3
class OwnedSQLiteConnection(sqlite3.Connection):
    pass
def run():
    return sqlite3.connect("source",factory=OwnedSQLiteConnection)
""")

    def test_original_legacy_email_search_closing_is_recognized(self):
        self.assertEqual(audit_source("email_search_v984.py",LEGACY),1)

    def test_original_legacy_tracking_approvals_closing_is_recognized(self):
        self.assertEqual(audit_source("tracking_policy_v984.py",LEGACY),1)

    def test_new_raw_helper_cannot_copy_legacy_closing_exception(self):
        self.deny("new_module.py",LEGACY)

    def test_nested_legacy_filename_cannot_bypass_exact_file_rule(self):
        self.deny("nested/email_search_v984.py",LEGACY)

    def test_legacy_plain_with_does_not_close_and_is_denied(self):
        self.deny("email_search_v984.py",LEGACY.replace(
            "with closing(self._connect()) as db:",
            "with self._connect() as db:",
        ))

    def test_legacy_raw_helper_not_only_used_in_closing_is_denied(self):
        self.deny("tracking_policy_v984.py",LEGACY+"""
    def leaked(self):
        return self._connect()
""")

    def test_legacy_closing_import_must_be_present(self):
        self.deny("email_search_v984.py",LEGACY.replace(
            "from contextlib import closing","",
        ))

    def test_direct_sqlite_readonly_forensics_with_closing_is_owned(self):
        source="""from contextlib import closing
import sqlite3
def inspect_original(uri):
    with closing(sqlite3.connect(uri,uri=True)) as db:
        return db.execute("PRAGMA integrity_check").fetchone()
"""
        self.assertEqual(audit_source("core_candidate_copy_parity_v10.py",source),1)

    def test_nested_with_closing_direct_sqlite_source_and_target_are_owned(self):
        source="""from contextlib import closing
import sqlite3
def inspect_original(before,after):
    with closing(sqlite3.connect(before,uri=True)) as old:
        with closing(sqlite3.connect(after,uri=True)) as new:
            return old.execute("SELECT 1").fetchone(),new.execute("SELECT 1").fetchone()
"""
        self.assertEqual(audit_source("core_candidate_copy_parity_v10.py",source),2)

    def test_direct_closing_call_without_with_is_not_owner(self):
        self.deny("unowned.py", """from contextlib import closing
import sqlite3
def open_original():
    return closing(sqlite3.connect("source"))
""")

    def test_direct_with_closing_requires_contextlib_import(self):
        self.deny("unowned.py", """import sqlite3
def inspect_original():
    with closing(sqlite3.connect("source")) as db:
        return db.execute("SELECT 1")
""")

    def test_cas_witnessed_broker_exact_finally_close_is_accepted(self):
        source="""import sqlite3
class _WitnessedConnection(sqlite3.Connection):
    def __exit__(self,typ,val,tb):
        try:
            self.commit()
        finally:
            sqlite3.Connection.close(self)
def open_witness(path):
    return sqlite3.connect(path,factory=_WitnessedConnection)
"""
        self.assertEqual(audit_source("plugin_core_broker_witness_v10.py",source),1)

    def test_cas_witnessed_broker_missing_finally_close_is_denied(self):
        source="""import sqlite3
class _WitnessedConnection(sqlite3.Connection):
    def __exit__(self,typ,val,tb):
        return super().__exit__(typ,val,tb)
def open_witness(path):
    return sqlite3.connect(path,factory=_WitnessedConnection)
"""
        self.deny("plugin_core_broker_witness_v10.py",source)

    def test_cas_witnessed_broker_cannot_copy_exception_to_other_file(self):
        source="""import sqlite3
class _WitnessedConnection(sqlite3.Connection):
    def __exit__(self,typ,val,tb):
        try:
            return super().__exit__(typ,val,tb)
        finally:
            sqlite3.Connection.close(self)
def open_witness(path):
    return sqlite3.connect(path,factory=_WitnessedConnection)
"""
        self.deny("plugin_other_broker.py",source)

    def test_bespoke_closing_class_must_close_in_finally(self):
        source="""import sqlite3
class _ClosingConnection(sqlite3.Connection):
    def __exit__(self,typ,val,tb):
        return super().__exit__(typ,val,tb)
def run():
    return sqlite3.connect("source",factory=_ClosingConnection)
"""
        self.deny("structured_data_v980.py",source)


if __name__=="__main__":
    unittest.main()
