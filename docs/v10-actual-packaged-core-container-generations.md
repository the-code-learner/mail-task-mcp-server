# Actual immutable Core container generations (preproduction)

Complements #537, where the baked owner-file Core entrypoint ran as an
independent child of a test process, not the actual Docker service.
The original compiled Runner rejects parent PID 1 to prevent orphan
admission. Preserve that kernel guard and the signed Compose init:true
contract rather than weaken it. A no-init attempt with the real valid
approval must exit 71 before spending it; the same approval then starts
successfully with init:true.

The exact audited source-built OCI archive and original image are reused.
A root-host CI harness creates a new private disposable state directory
per fresh/upgrade mode. An independent owner fixture OCI prepares the
existing original signed handoff, holds the synthetic Ed25519 signer
only in memory, and independently recomputes and signs the packaged
activation claim. It never mounts the Docker socket. No checkout mount.

A distinct Docker container starts its **default image entrypoint** as
a direct child of Docker init (namespace PID1), with only the exact disposable /tmp state bind
and owner-private read-only OCI archive bind. Inspect image ID, network,
nonroot user, readonly rootfs, restart=no, init=true, no ports or extra mounts.
An actual exec checks /proc/1 (docker-init), its exact Core child and
that Core's direct Rust child, and authenticates HTTPS
MCP inside the isolated network namespace. Write synthetic Knowledge,
send Docker SIGTERM, require clean generation 1 and exit 0. Remove
the first container, independently verify clean state and sign new
recovery approval. A replay of generation 1 must exit 71. A second
container recovers generation 2 using the same actual persistent
directory/inodes and new IPC directory; query the Knowledge from
generation 1, SIGTERM and verify the full stopped generation 2 and
original v9 fixture preservation. Both modes are mandatory.

No live customer source, SMTP, Portainer/API token, arbitrary plugin,
external network, restart supervisor, or production storage layout.
This is the actual container lifecycle prerequisite to a signed single
YAML stack through the independent external controller. The owner
process deliberately stays alive on the same host for test-only signing;
no off-host key custody or real operator deployment claim.
