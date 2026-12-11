# v10 Core SQLite connection ownership — source-wide static CI admission

**Preproduction draft in stacked OSS Core v10 only.** No installed v9/Portainer, real user DATA+CODE, credentials, SMTP, release or change to `main`.

## Prevent recurrence, not merely repair known instances

A large series of v10 source-migration fixes (#414–#426) identified the same failure mode in many first-party Core SQLite owners: Python `sqlite3.Connection.__exit__` commits or rolls back but does **not close the connection**. A delayed GC last-owner close can checkpoint into original physical SQLite DB bytes after a source freeze, even when logical row hashes remain unchanged. After the individual fixes, a future Core module could accidentally reintroduce a plain `sqlite3.connect` used inside `with connection` and bypass the core nine-service/eight-SQLite-store source parity work.

The new `ci/v10_core_sqlite_connection_ownership_guard.py` performs a **static AST-only scan of every first-party `src/postmaster/**/*.py` file** on the Actions host *before any disposable migration container runs*. It does not import the runtime, run user code, access data, send mail or read secrets. It fails closed if an unowned SQLite factory is found:

- Ordinary `sqlite3.connect` or `from sqlite3 import connect` (including import aliases) is denied when not supplied a recognized owner factory. A simple `with sqlite3.connect(...)` is **not** mistakenly accepted as a valid close.
- `factory=OwnedSQLiteConnection` is accepted only with the explicit first-party `from .sqlite_owned_connection_v10 import OwnedSQLiteConnection` import; a forged same-name local class cannot claim ownership.
- The existing original `StructuredDataService._ClosingConnection` is accepted only in its exact source file, and only if its subclass of `sqlite3.Connection` defines `__exit__` with `self.close()` in `finally`.
- Two known legacy exceptions are retained without changing their public API: `email_search_v984.py` and `tracking_policy_v984.py` return ordinary connections, but use `with contextlib.closing(self._connect())` at **every** call site. The guard checks the exact file, a single raw connection factory, presence of the real `contextlib.closing` import, and every `_connect()` call within `closing`. Nested paths copying the same file name do not inherit the exception. Any new unchecked raw connector requires an explicit reviewed fix or additional narrow exception.
- Malformed Python, source symlinks, unexpectedly large files, empty scan, or unrecognized SQLite factory patterns deny acceptance rather than silently skipping a module. CI reports only counts, never code contents or credentials.

Fifteen explicit source-level tests cover a pass on the real first-party Core tree, known safe factories, import aliases, `from sqlite3 import connect`, ordinary `with connection`, forged factory names, raw factory returns, missing/incorrect `closing`, nested-filename exception spoofing, unsafe custom `_ClosingConnection`, malformed input and a valid exact legacy closing helper. These tests are mandatory in the full original nine-service/eight-original-SQLite-store synthetic migration workflow, **before** the existing pidfd/procfs/Docker-event/inotify/frozen-source checks.

## Scope and limitations

This is static defense-in-depth; it cannot detect every dynamic import, `ctypes`/native SQLite handle, explicit source writes made through a correctly owned connection, plugin/host process outside this first-party source tree, or a privileged operator host restart. It also cannot prove that a particular read method does not write, and does not replace the **kernel-VFS read-only** original DATA+CODE migration checks. Full v10 production approval still requires a genuine authoritative host-wide all-writer shutdown/no-restart fence, source+code+secrets migration, signed physical rollback, crash-safe SMTP owner and operator permission. Keep #405/#130/#381 open, never use as a reason to touch deployed v9.
