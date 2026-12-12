# v10 preproduction: ban raw Python fork while original SQLite and Core TLS are live

**Context: issue #405**: a raw os.fork() of a multithreaded
asyncio/SQLite/TLS Core parent previously coincided with raw analytics.db
byte drift. The root cause is not yet isolated and the blocker stays OPEN.

The trusted original signed stage runtime installs a one-time process-level
Python audit hook before spawning the real authenticated HTTPS/Rust service
and after the signed frozen-source SQLite mount has opened. While armed,
it rejects os.fork and os.forkpty from every Python thread before child
creation. It does NOT forbid separately exec'd subprocesses using the
approved host launcher with close_fds=True. The source verifier still
checks original inode, SHA256, sidecars and unchanged v9 rollback.

Guard remains armed until the TLS/Rust supervisor reports stopped and all
original stage SQLite handles are closed. If cleanup is incomplete,
disarming is refused. Re-arming a consumed guard is also forbidden.
All errors are fixed redacted denials. Guest plugins do not get a
control to activate or disarm this guard.

Four original full-source nonroot offline OCI tests raise signed long-lived
Core/Runner test count from 56 to 60: one-use host admission, direct
attempted raw fork with TLS and eight open original DBs, attempted fork
from asyncio.to_thread, and isolated clean-fds Python exec preserving all
eight raw DB hashes and leaving the authenticated TLS Core responsive.

**Limitations:** Python audit hooks only cover the audited Python APIs,
not arbitrary native C fork syscalls or deliberately hostile same-process
extensions. This is a first-party trusted-parent safety measure, NOT a
kernel plugin sandbox and NOT proof that prior source byte drift was
caused by fork. Linux seccomp/privilege separation, original source writer
fencing and a true production Portainer pre-cutover proof remain required.
No installed v9/Portainer volumes are accessed and no SMTP mail is sent.
