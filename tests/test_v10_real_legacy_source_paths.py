"""Pin every migration default to the actual historic v9 application source.

No app import or constructor is used: importing constructors could CREATE or
migrate account DBs. AST-only contract comparisons catch silent changes in
legacy default names and protect upgrades from accepting empty wrong stores.
"""
from __future__ import annotations

import ast
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from v10_configured_storage_audit import LEGACY_DEFAULTS


class V9RuntimeDefaultPaths(unittest.TestCase):
    def _default_from_source(self,source:str,key:str)->str:
        program=ast.parse((ROOT/"src"/"postmaster"/source).read_text(encoding="utf-8"))
        defaults=set()
        for node in ast.walk(program):
            if (isinstance(node,ast.Call)
                and isinstance(node.func,ast.Attribute)
                and node.func.attr=="getenv"
                and isinstance(node.func.value,ast.Name)
                and node.func.value.id=="os"
                and len(node.args)>=2
                and isinstance(node.args[0],ast.Constant)
                and node.args[0].value==key
                and isinstance(node.args[1],ast.Constant)
                and isinstance(node.args[1].value,str)):
                defaults.add(node.args[1].value)
        self.assertEqual(len(defaults),1,(
            "Real legacy default changed or cannot be extracted: "+source
        ))
        return next(iter(defaults))

    def test_account_file_tracking_and_scheduler_defaults_match_real_v9(self):
        for source,key in (
            ("account_store.py","MAIL_ACCOUNTS_DB_PATH"),
            ("account_store.py","MAIL_ACCOUNTS_KEY_PATH"),
            ("file_store.py","FILE_STORE_DB_PATH"),
            ("file_store.py","FILE_STORE_ROOT"),
            ("email_analytics.py","EMAIL_ANALYTICS_DB_PATH"),
            ("email_analytics.py","EMAIL_ANALYTICS_KEY_PATH"),
            ("scheduler_engine.py","SCHEDULER_DB_PATH"),
        ):
            with self.subTest(source=source,key=key):
                self.assertEqual(
                    self._default_from_source(source,key),
                    LEGACY_DEFAULTS[key].decode("utf-8"),
                )


if __name__=="__main__":
    unittest.main()
