# v9 legacy and v10 single-file Compose transition contract (preproduction)

**NOT DEPLOYABLE. Do not copy the candidate YAML into Portainer.**

The primary root `postmaster-mcp.yml` is the EXISTING v9 operational
bootstrap and remains byte-for-byte unchanged. No source release, test,
or CI step here restarts, edits, renames or deletes an installed v9 stack.

The added `postmaster-mcp-v9-legacy.yml` is an immutable **source-level
copy** of the existing v9 bootstrap, with a single deprecation comment.
In current major-9 development the legacy content must equal the
current primary YAML byte-for-byte, after stripping that comment.

The added `postmaster-mcp-v10.candidate.yml` is the first **declarative
schema-2 single-YAML architectural placeholder**, NOT the production
installer. It illustrates two independent services: Core (original v9
DATA+CODE volumes read-only and separate v10 target) and a Runner that
mounts only its own plugin-private volume. The original source physical
volume names must be independently inspected and supplied — **Compose
volume prefixes vary across Portainer projects**, and using a fresh
empty replacement is prohibited. All four volumes are external, so the
candidate cannot silently create an empty data volume.

The file intentionally refuses real deployment in several independent
ways: both service profiles are disabled by default; each image reference
contains a required, non-hex `REPLACE_WITH_VERIFIED_*_IMAGE_DIGEST`; each
entrypoint names an intentionally nonexistent executable; no published
ports, external networking, providers, SMTP/IMAP, privileged Docker socket
or Portainer credentials exist; policies require no restarts and no
production approval. The distinct v10 and plugin volumes are also
unresolved external placeholders. None of these placeholders should be
removed until actual independently signed immutable Core/Runner images
and a reviewed operator deployment controller exist.

The Linux CI now runs the existing v10 transition contract and additional
negative assertions, then asks **real Docker Compose** to normalize the
candidate into JSON and checks root volume segregation, image placeholders,
disabled profiles, read-only source mounts and missing executable
entrypoints. It does NOT run `compose up`, pull an image, create a volume,
open sockets, inspect real v9 data, send mail or authorize cutover.

This closes a source-tree integrity gap: tests for the v9/v10 YAML contract
previously referred to two nonexistent root files and obsolete text
patterns for the separate v9 stable/beta feed, so they provided no real
assurance. This implementation supplies both files and updates assertions
to the actual v9-major-only publisher guards. It is an intermediate
release-readiness prerequisite under #130/#133, not their closure.
