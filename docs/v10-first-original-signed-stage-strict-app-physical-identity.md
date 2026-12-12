# v10 preproduction: exact first-party eight-source ASGI Core versus signed stage observer

CI-only, signed original V3 DATA+CODE upgrade stage. Does not access installed
v9, Portainer, real user providers, public network or create a release.

The original signed stage runtime guard previously mounted an independent
eight-database immutable observer, while a separately constructed Core app
could be handed into its HTTPS/Rust supervisor. Even though both had their
own source validation, there was no direct assertion of exact SAME app,
v9 backup, stage and per-database inode/content identity between them.

The new optional `strict_original_eight_service_core` host argument requires
an OriginalV10EightStoreStagedCoreAssembly with all eight first-party
read-only services, the exact ASGI app actually carried by the verified
Core Runner supervisor, the exact original signed offline upgrade stage
and rollback directory, and the same original owner PID. The runtime
independently opens its eight source SQLite observer FDs. Before starting
HTTPS/Rust, then periodically while running, then after stopping, it
checks the app mount and observer: 8 names, identical original source
paths, pinned device/inode/size/metadata, raw SHA256 and manifest-relative
file names, and full signed app/service source readiness. No guest or
HTTP client can choose an original source or replace the pinned app.

The guard takes ownership of that strict app mount for one lifecycle;
it shuts down actual HTTPS/Rust before closing BOTH sets of source SQLite
handles, and only then disarms the no-live-fork audit. Abnormal changes
in any app source evidence fail-closed and reap Rust.

Four additional real offline nonroot OCI cases increase the strict
signed stage/Core/Runner suite from 60 to 64: exact same source but
independent FDs while HTTPS serves, reject unrelated Core supervisor
before any socket, reject source upgrade/fresh mismatch, and detect
live app-only source evidence change followed by real HTTPS/Rust teardown.

Without this optional binding the existing generic source-only/fresh
staging tests remain supported, but those generic receipts MUST NOT be
presented as proof that all eight source-backed app services are mounted.
Even the strict source-backed path is development-only, read-only and
not a full production daemon. Original v9 writer cutover, signed operator
migration, real mail provider and kernel plugin isolation remain blocked.
