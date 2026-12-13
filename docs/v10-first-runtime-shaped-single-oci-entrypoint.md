# v10 one image entrypoint — source-built role routing (preproduction)

**NOT A DEPLOYABLE PRODUCT. No real user-v9 cutover, Portainer modification,
SMTP/IMAP, host Docker control, GitHub Release or production OCI publisher.**

## Actual architecture progress

The immutable original source-built Core/Rust/Wasmtime image previously
always started `ci/v10_container_boot_probe.py`: a useful exhaustive
research harness, but not a role-aware v10 installer or Core runtime.
Now its **actual OCI ENTRYPOINT** is
`/opt/venv/bin/python /opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py`.

This is a nonroot (`65532:65532`), networkless, read-only-rootfs, single
binary-image startup dispatcher with three separate, explicit roles:

| Role | Executed action | Permitted outcome |
|---|---|---|
| `--ci-*` | Replaces the process image with the **unchanged** original vetted CI probe via `os.execv`; all 42 exact old flags preserved. | All source-compiled original v9 DATA+CODE, v10 Core+Rust, Wasmtime, TLS/MCP, signed generation, stale WAL/SMTP, snapshot/rollback CI gates continue. |
| `--operator-offline-role stage --mode fresh/upgrade` | Invokes the **actual original** one-use `complete_original_v10_offline_install` with uniquely loaded nonroot 0600 host keys and a strictly disposable, source-audited original /tmp staging tree. Re-verifies original DATA+CODE, no-send and rollback, never activates service. | One disposable offline candidate; original v9 remains untouched. Not live or deployable. |
| `--operator-offline-role verify --mode fresh/upgrade` | Re-opens the original complete installation transaction and rollback witness **read-only**, without rerunning the one-use mutating installer. | Safe offline readback; does not launch Core or send mail. |
| `--core`, `--offline-migration` | **Denied with exit 71** until the separately signed host deployment controller and complete source-derived live Core/Rust binding exist. | No fake readiness, insecure privileged fallback, implicit migration or auto-replay. |

The distinction is important: the offline **stage** and **verify** subcommands
are substantive executable operations, but they are now locked to the
EXACT original audited one-use workspace name and location:
`/tmp/postmaster-v10-offline-ci-*` owned by UID65532 with mode 0700,
and both explicit development flags. Original frozen v9 backup and
candidate/old environment inputs must be in **different owner-private
/tmp subtrees** (not under that candidate). This matches the already
source-proven original full DATA+CODE transaction, rather than inventing
an incompatible second workspace topology. They remain **invalid** against
real user v9 or future Docker volumes; operator cutover is not authorized.

## Operator-only isolation contract

- Source SHA1, pinned original Rust Runner binary, original CI probe and
  entrypoint must be present in the image. UID 65532, CPython 3.12 and
  loopback-only kernel network interface required.
- `/data`, Docker socket, SMTP, IMAP and Cloudflare secrets not present.
- The one-use workspace must be an owner-private 0700 direct child of
  /tmp with prefix `postmaster-v10-offline-ci-`; each key is unique
  32 bytes from an owner-only 0600 regular file in this workspace,
  using `O_NOFOLLOW`/inode/mode/mtime/size checks. Symlinks,
  hardlinks, job-contained keys and duplicate key bytes are refused.
- The independent FULL v9 DATA+CODE backup and original+candidate env files
  MUST be physically outside the mutable staging workspace: backup is a
  separate owner-private 0700 directory, old/candidate env are each 0600
  regular files in an owner-private 0700 /tmp folder. The original source
  audit reopens and checks the sealed external backup and both inodes.
- Fresh-install rejects all v9 backup, old environment, no-send,
  adoption and non-genesis inputs. Upgrade requires an explicit original
  isolated backup, pinned manifest SHA, old environment, three distinct
  keys, and a signed runtime generation SHA.
- Original offline workflow returns its real no-send and rollback readback.
  The dispatcher denies a falsely claimed clean migration, active mail or
  production flag, reports only redacted fixed facts, **never** grants
  production readiness. It never writes original source or mail accounts.

## Evidence and remaining blockers

The new fast Linux UID65532 CI runs 15 source contract cases including exact
42/42 legacy dispatch equality, nonroot secret inode validation, fresh and
upgrade CLI parameter isolation, no production route, no replay/fake rollback,
and strict stage versus verify call routing. The calling seam is mocked ONLY
in these fast tests. A SECOND mandatory 4-case original 9-service OCI suite
now calls the actual new runtime role CLI with NO mock to perform full
source-derived DATA+CODE upgrade, no-send SMTP-held WAL, independent original
v9 rollback, and truly fresh source-free install+readback. It also checks
one-use refusal and no fictitious state re-creation on verify.

The *entire* original source-built CI now rebuilds and reimports the image
with the new immutable ENTRYPOINT, verifies the full Docker-save OCI archive
metadata and pinned entrypoint against a real signed archive, executes the
15 nonroot tests INSIDE that image, and tests three denied service roles in
real separate networkless OCI processes. It then executes the complete
original Rust/Wasmtime Core+MCP/TLS, nine-service original v9 DATA+CODE,
two independent generation HEADs and no-send rollback suites as before.

This is NOT a claimed shipping completion. The canonical candidate Portainer
YAML intentionally retains its **unresolved image digest** and a
**nonexistent deployment entrypoint**: do not update it until a real release
image and source-backed always-on Core operator installer are operational.

Still missing: complete signed runtime object provisioner, independent
actual off-host trust service, Docker/Portainer v9 writer/restart quiescence,
copy/rollback approval and safe version switch, arbitrary plugins and typed
effectful WIT, external v10 signed feed, and owner-reconciled uncertain SMTP.
Tracked in #130, #133, #136, #381, #394 and #405. Never run on the user's
existing installation yet.
