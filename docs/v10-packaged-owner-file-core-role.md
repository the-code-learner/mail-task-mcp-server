# Baked owner-file Core role — preproduction source-built OCI

The previous actual 19-case native owner-file lifecycle mounted reviewed
operator Python code from the Git checkout into the image. An immutable
image alone could not execute the independently authorized Core role.

This change stages a fixed, reviewed 14-module owner-file allowlist in
the original networkless build context, excluding the Portainer and
deployment controller and all signing secrets. The existing rootfs layer
proof now optionally verifies these exact 14 modules plus three OCI
verifier modules, in addition to the prior eight Core/Rust runtime
identities. Whiteout, hardlink, symlink, omitted file, duplicate and
replacement rules remain fail-closed.

The original image entrypoint accepts explicit preproduction
`--core fresh|upgrade preview|serve|verify-stopped|recovery-preview|recover`
with the existing private file CLI arguments. Bare `--core` remains
denied. No checkout mount over /opt/postmaster is allowed, and the image
root must be read-only; only the baked module path is accepted. Before
any profile SQL or one-use approval consumption, authenticate the
independently signed release, exact archived image/source/leaf and
selected running rootfs bytes. Add the exact packaged image leaf to the
separately Ed25519-signed owner claim; a prior host-only approval cannot
activate this role. The claim is rechecked against the original signed
receipt at later lifecycle edges. No new installer, provider, or plugin
authority.

The full mandatory existing 19 owner-file cases now run without an
operator source mount. The actual exported-OCI suite grows 7→9,
including fresh and upgrade packaged entrypoint subprocess, independent
new signed approval, authenticated TLS/MCP, SIGTERM clean generation and
read-only stopped verification against the same full exported OCI.
No claim of a live Portainer stack or production PID1 activation;
the explicit role is still restricted to networkless UID65532 CI,
the independent signed exported archive mount and no /data. The one-YAML
production controller, external network authority, persistent deployment
mount topology, and real provider/plugin effect permission remain pending.
