# V10 System Environment Inventory: Explicit Alias Support

**Scope:** OSS-only v10 draft. This is a safe and purely static extension
of the source inventory used by the typed System Settings registry; it does
not add a process-environment editor, evaluate source, read environment
values, disclose provider secrets or change the old v9 deployment.

The inventory now recognizes literal-key uses of:
- os.getenv, os.environ indexing and dictionary methods;
- import os as alias and subsequent alias.getenv and alias.environ calls;
- from os import getenv as alias, and from os import environ as alias;
- os.environ.__getitem__ with a literal variable name.

It parses each Python file using AST and never imports or executes it.
Unknown names discovered in reviewed Core source remain protected
bootstrap metadata with hidden values until a separately reviewed typed
SettingSpec explicitly authorizes any changes. The special exclusions
for file paths, SMTP/IMAP credentials, tracking HMAC keys and deployment
authority remain in force.

A syntactically generated key, computed f-string, computed module alias,
attribute lookup through getattr, dynamically loaded plugin, or a
value obtained from arbitrary runtime execution is **NOT** inferred. Such
keys require a first-party registered manifest and continue to be
inaccessible via the Settings editor. This is a deliberately bounded
source-audit improvement, not a guarantee of complete dynamic discovery.

The v10 source-only GitHub Actions workflow runs eight zero-skip Python
3.12 tests for direct and aliased os imports, imported environ,
non-os false positives, invalid/dynamic keys, no execution of analyzed
source, syntax errors, symlink exclusion from the trusted Core root and
absence of environment values in results. It also checks that no original
v9 runtime/bootstrap has imported this v10-only module.

**No production migration, restart, environment mutation, backend secret
exposure or Portainer change is authorized by this draft.**
