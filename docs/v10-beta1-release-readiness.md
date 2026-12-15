# v10.0.0-beta.1 release preparation — NOT RELEASED

The requested target is the SemVer prerelease 10.0.0-beta.1, with a v-prefixed
release identifier in the **separate v10 distribution feed**. The separate V10_CANDIDATE_VERSION file names the intended prerelease.
Keep legacy VERSION at major 9 until a genuinely deployable v10 is promoted
with the new primary YAML under the approved transition contract. The existing public GitHub
release feed is reserved for v9 (#133). Do not tag/publish a v10 release
there or edit the live v9 YAML to enable it.

This change binds V10_CANDIDATE_VERSION to the actual OCI configuration
label during the build and archive verification. The existing image
remains CI-only, network-disabled and explicitly nondeployable. No
promotion by changing its tag, version label, or a status boolean.

## Mandatory approved product contract

The operator-approved [product and architecture contract](v10-beta1-product-contract.md)
and [134-operation baseline inventory](v10-beta1-v9-operation-inventory.json)
are additional release gates. Infrastructure-only success does not establish
functional parity or authorize release. Require exact-head end-to-end
functional evidence for both fresh and upgrade and the full WebGUI/plugin
contract; preserve all approved original capabilities and retire only
explicitly approved organizational owner behavior.

## Gates still required before an installable beta

1. Exact candidate CI (including real fresh and upgrade, rollback, SMTP
   no-replay, signed Core/Runner and Docker/Portainer tests), all green.
2. Actual off-CI owner-admitted runtime and signed deployment controller
   path. Current entrypoint requires development opt-ins, loopback-only
   networking and synthetic fixture topology; current owner-file handoff
   is CI-only. Do not weaken those checks to manufacture a release.
3. One reviewed v10 YAML with immutable signed registry image identity,
   operator-specific volume mapping, real persistent mount/health/ingress
   contract and safe upgrade/recovery path. Existing generated YAML is
   an isolated preproduction preview; never paste it over the live v9
   stack. No fabricated digest or placeholder deployment.
4. Separately provisioned v10 registry/release feed and independent
   owner-controlled release and witness keys. Verify all compressed and
   unpacked layers, source/runtime identity, signatures, provenance and
   legacy v9 resolver isolation. The current review archive is unsigned
   and public if exported from this repository; it is not the release.
5. Owner-specific backup and restore plan, before any YAML replacement.
   Neither a code merge nor a beta release authorizes real migration.

Only after the approved product contract gates AND gates 1–4 can the installable beta be published. Gate 5 and
explicit operator approval are separate prerequisites to actual cutover.
