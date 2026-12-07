# v10 OSS — bidirectional kernel PID/UID for signed Runner IPC

Stacked on continuous strict isolation PR #218. Development-only security.

PR #215 authenticated Core-to-Runner requests by the original Core PPid and
UID, but several Python clients authenticated their Unix socket peer with
UID alone. A same-user process that replaces or races the signed Runner's
socket pathname could forge WIT host import callbacks and learn Core data.

Four original Core IPC clients now share one kernel SO_PEERCRED verifier.
Expected Runner PID is optional for older standalone synthetic smoke tests,
but Core-owned signed sessions ALWAYS pin the exact Popen child PID and UID;
the supervised signed client does the same. The verifier runs after connect
and BEFORE any Core request bytes, callback or resource value is sent.

Real Linux nonroot regression: another Python process binds a Unix socket
under an owned private directory, running under the SAME UID as Core but
under a different PID. The signed multi-service Core client is given the
original expected PID and must raise RunnerIPCRejected. The counterfeit
listener receives ZERO bytes, and the Core callback is never invoked.

Same-user attack surface is further narrowed, but PID+UID credentials do not
protect against compromise of the original Core process, kernel privilege
or code execution inside the real signed Runner. Actual Portainer isolation
and dedicated per-plugin OS identities remain release blockers in #136.

No v9, beta/stable release, Portainer YAML or proprietary SaaS changes.