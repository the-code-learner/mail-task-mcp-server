"""Static-only inventory proof for explicit Python os variable aliases.

No imports or execution of the analyzed source, no environment values,
no plugin paths outside a trusted Core package root, and no secret display.
"""
from pathlib import Path
import tempfile
import unittest

from postmaster.system_environment_inventory_v10 import (
    environment_names_from_python,
    discover_runtime_environment_names,
)


class V10EnvironmentAliasStaticInventoryTests(unittest.TestCase):
    def scan(self,src):
        return environment_names_from_python(src)

    def test_direct_legacy_os_reads_and_explicit_aliases(self):
        src='''
import os
import os as platform_os
from os import getenv as envget, environ as environment
one=os.getenv("CORE_DIRECT_GETENV", "fallback")
two=os.environ["CORE_DIRECT_SUBSCRIPT"]
three=platform_os.getenv("CORE_MODULE_ALIAS")
four=platform_os.environ.get("CORE_MODULE_ENV_ALIAS")
five=envget("CORE_IMPORTED_GETENV")
six=environment.get("CORE_IMPORTED_ENVIRON")
seven=environment["CORE_IMPORTED_SUBSCRIPT"]
eight=environment.pop("CORE_IMPORTED_POP", None)
nine=platform_os.environ.setdefault("CORE_MODULE_SETDEFAULT", "")
ten=platform_os.environ.__getitem__("CORE_IMPORTED_GETITEM")
'''
        self.assertEqual(self.scan(src),frozenset({
            "CORE_DIRECT_GETENV","CORE_DIRECT_SUBSCRIPT",
            "CORE_MODULE_ALIAS","CORE_MODULE_ENV_ALIAS",
            "CORE_IMPORTED_GETENV","CORE_IMPORTED_ENVIRON",
            "CORE_IMPORTED_SUBSCRIPT","CORE_IMPORTED_POP",
            "CORE_MODULE_SETDEFAULT","CORE_IMPORTED_GETITEM",
        }))

    def test_default_imported_getenv_and_environ(self):
        self.assertEqual(
            self.scan('from os import getenv, environ\n'
                      'a=getenv("CORE_PLAIN_GETENV")\n'
                      'b=environ["CORE_PLAIN_ENVIRON"]\n'),
            frozenset({"CORE_PLAIN_GETENV","CORE_PLAIN_ENVIRON"}),
        )

    def test_other_module_and_unqualified_variables_never_match(self):
        src='''
import os.path as fake_module
from pathlib import getenv as fake
class Something:
    def getenv(self,name): return "secret"
other=Something()
a=other.getenv("FAKE_UNKNOWN_READ")
b=fake("FAKE_PATHLIB_IMPORT")
c=fake_module.getenv("FAKE_OS_PATH")
d=environment["FAKE_UNIMPORTED_ENVIRON"]
'''
        self.assertEqual(self.scan(src),frozenset())

    def test_computed_and_invalid_keys_are_never_inferred(self):
        src='''
import os as o
prefix="DYNAMIC_"
a=o.getenv(prefix+"KEY")
b=o.environ[f"DYNAMIC_{prefix}"]
c=o.getenv("not_a_valid_uppercase_name")
d=o.getenv("")
e=o.getenv("A")
f=o.getenv("OK_SYSTEM_KEY")
g=o.getenv("OVERLONG_"+"A"*400)
'''
        self.assertEqual(self.scan(src),frozenset({"OK_SYSTEM_KEY"}))

    def test_parsing_never_executes_analyzed_source(self):
        source='''
raise RuntimeError("analyzed source must never execute")
import os as safe
p=safe.getenv("ONLY_STATIC_SYSTEM_ENV")
from os import environ as safe_map
q=safe_map["ONLY_STATIC_IMPORTED_ENVIRON"]
'''
        self.assertEqual(self.scan(source),frozenset({
            "ONLY_STATIC_SYSTEM_ENV","ONLY_STATIC_IMPORTED_ENVIRON",
        }))

    def test_syntax_error_fails_without_executing_code(self):
        with self.assertRaises(SyntaxError):
            self.scan('import os\nbroken=(\nos.getenv("NOT_A_VALID_PROGRAM")')

    def test_plugin_directory_symlink_outside_trusted_core_is_ignored(self):
        with tempfile.TemporaryDirectory() as temp:
            top=Path(temp)
            core=top/"core"
            core.mkdir()
            outside=top/"evil_module.py"
            outside.write_text('import os\nos.getenv("SECRET_OUTSIDE_PLUGIN_ROOT")\n')
            (core/"safe_module.py").write_text(
                'import os as os_module\n'
                'os_module.environ.get("SAFE_CORE_BOOTSTRAP_ENV")\n'
            )
            (core/"external_plugin.py").symlink_to(outside)
            self.assertEqual(
                discover_runtime_environment_names(core),
                frozenset({"SAFE_CORE_BOOTSTRAP_ENV"}),
            )

    def test_discovered_settings_are_names_only_not_environment_values(self):
        src='''
import os as alias
password=alias.getenv("PRIVATE_PROVIDER_PASSWORD","a_sensitive_default")
'''
        result=self.scan(src)
        self.assertEqual(result,frozenset({"PRIVATE_PROVIDER_PASSWORD"}))
        self.assertNotIn("a_sensitive_default",repr(result))


if __name__=="__main__":
    unittest.main()
