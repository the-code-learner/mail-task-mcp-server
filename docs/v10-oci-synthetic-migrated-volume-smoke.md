# v10 OCI development image: separate original and resumed synthetic volumes

This is a non-publishing GitHub Actions smoke on top of the original
nonroot OCI **prototype**. It does NOT run the final v10 plugin/Core image.

The workflow now uses a real v9 application API fixture inside a disposable
networkless nonroot container to create test-only account encryption,
Stored File ID + owner/project and binary blob, tracking campaign and
token, and an explicitly authorized **future** scheduled email job.
The original v9 data folder is frozen. All files are copied to a NEW
second data folder with independent inode identity; no old/new shared
writable volume can cause accidental double writers.

Using the same candidate OCI image, a nonroot, network-disabled,
read-only verification container checks all original identities and
decrypts all fixture credentials from the restored original keys.
The copied volume is then used to start a separate MCP server with
`ENABLE_SEND=false`, all IMAP/SMTP targets ending in `.invalid`,
no model preparation and no Docker socket. Only the GitHub runner's
127.0.0.1 port connects to the actual Streamable HTTP MCP initialize,
tools/list and read-only build_status smoke.

After the disposable server stops, the OCI image's read-only checker
again validates the original account/file/tracking/job state. The original
v9 seed folder is checksummed before/after, must be identical and is
never mounted into the resumed container. Every container is removed;
no OCI image is published.

This test proves only that the **prototype containing current v9 Core**
can bootstrap from the original synthetic state and survive one restart
under an immutable root filesystem. It does NOT prove that the ultimate
v10 plugin architecture can restore every old version's data, network
isolation of third-party plugins or a production Portainer update.
Those remain explicit release blockers (#130/#133/#136).