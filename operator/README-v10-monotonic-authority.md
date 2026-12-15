# v10 independent monotonic HEAD authority — operator executable

**Preproduction reference, not a deployment recipe for an installed v9
machine.** Never use this executable inside the Postmaster Core/Runner image,
with `/data`, v9 `mcp_code`, MailAccount keys, Portainer, or a plugin.

## Separate process and trust boundary

`operator/v10_remote_head_service.py` is an actual self-contained service
entrypoint using the backend in
`scripts/v10_remote_monotonic_head_authority.py`. It does not import the
Core factory, first-party SQLite/mail accounts, Docker/Portainer API, an
updater, or any WASM guest. Its dedicated 0700 private directory is the
signing service's OWN storage, not a Postmaster data directory.

The operator must provision, all **owned by UID 65532 and mode 0600**:

- One Ed25519 32-byte raw private signer seed or Ed25519 PKCS8 PEM.
- A separately registered **raw 32-byte Ed25519 public key** exactly
  corresponding to that signer. This is also the public trust root pinned
  independently in the Postmaster trusted host client.
- A 64-character lowercase-hex confidential bearer token in a separate
  owner-only file, with an optional final newline.
- One TLS server certificate and corresponding private key, both owner-only.
  The client independently pins its CA and checks certificate hostname.
- A dedicated 0700 directory for the service's **FULL WAL** SQLite
  monotonic-head ledger. Keep it OUTSIDE all Postmaster backups and
  app/container snapshots, or the anti-rollback guarantee is meaningless.

The CLI requires `POSTMASTER_V10_DEV_ONLY=1`,
`POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1` and the explicit
`--explicit-development-opt-in` flag. It never accepts a private key or
token in an environment variable or on the command line. In this draft it
binds **only to TLS on 127.0.0.1 with an ephemeral port** and prints a
bounded JSON readiness receipt with that port. This does **not** make a
remotely deployable production service. A separately managed, approved
TLS tunnel and release controller must eventually provide access from an
independent host trust domain without allowing network egress from the Core
container.

On SIGTERM/SIGINT the executable drains its TLS server and exits. It
does not auto-start, auto-restart or repair anything. After a crash the
authority reopens its own durable ledger, revalidates the entire stored
SHA256 chain, and only then signs a fresh nonce-bound read. A concurrent
POST from two authorized clients has exactly one winning next-generation
`BEGIN IMMEDIATE` commit. A network timeout, denied authorization or
ambiguous response means **no clean Core activation**. Do not retry
automatically, rewrite the preceding HEAD or resend uncertain mail.

## Executable acceptance in GitHub CI

The independent fast workflow stages only audited trust-protocol and
operator executable files into a 0700 scratch tree, switches to real Linux
UID65532 and exercises: a separate executable and true TLS connection;
Ed25519 CAS; graceful SIGTERM and state-preserving restart; refused
missing opt-in, foreign signer/public key and untrusted file mode. All
original locked cryptography wheels are SHA256 verified first.

The full signed original source+Rust Core acceptance is in draft #495.
The operator CLI is a separately reviewed draft #496 and intentionally
does not add an extra binary/daemon to the Core's CI-only OCI. It is not
a shipped customer installer.

For current blockers see #130, #133, #136, #381, #394 and #405. Neither
this service nor the Core is authorized to replace v9/Portainer until the
whole v10 runtime, signed OCI release, global writer quiescence, arbitrary
plugin isolation, real provider mail and safe reversible migration are
complete and approved.

## Explicit private-network preproduction listener

The existing loopback default is unchanged. An operator can provision a
separate authority host/security and rollback domain with a dedicated token,
Ed25519 identity, TLS certificate with the exact RFC1918 IPv4 SAN, and owner-only
state. The service requires all four options together:
`--explicit-private-network-preproduction --bind-private-ip <assigned RFC1918 IPv4>
--bind-port <1024..65535> --allowed-stream <64 lowercase hex characters>`.
A private-network client must explicitly opt in, pin that same literal IP,
provide the exact independent SHA256 of the private CA file and use TLS 1.3.
No DNS, public IP, wildcard listener, proxy, redirect, or other stream is allowed.
Keep the endpoint restricted by operator-managed network/firewall policy; do
not expose it to the Internet. This is not a production service or a guarantee
of independent rollback domains. CI proves the private-IP protocol in one
isolated network namespace on one runner, not two physical hosts. Existing
Core bootstrap is unchanged. No automated provisioning or live deployment.

The release-specific operator factory `build_private_network_release_witness_by_host`
derives its one stream from the independently pinned release owner policy.
It reads distinct owner-only token, raw Ed25519 public key and CA files,
requires independent SHA256 pins for the witness key and CA, refuses reuse
of the release signing key as witness, and returns a typed client for the
verified publication and complete registry admission functions. No witness
private key or registry upload token is accepted. Dedicated isolated CI
joins the real private-address authority executable to a separate actual TLS
registry. This is still one runner, not deployed external infrastructure.

## Explicit owner-file release publication command

The operator-only `operator/v10_verified_release_publication_cli.py` accepts
`--intent-file`, an independently retained `--expected-intent-sha256`, and
`--explicit-preproduction-publication`. Run only as the dedicated nonroot
UID 65532 with the existing two development flags and reviewed source on
PYTHONPATH (src:scripts:operator). The public CLI accepts **only**
`ghcr.io/the-code-learner/postmaster-v10` as a proposed separate v10 package;
it does not create that package, upload images, or write GitHub Releases.
The operator must provision the namespace and upload the independently
built candidate by a separate approved process before this command.

The owner-only canonical JSON intent schema is
`postmaster.v10.preproduction.owner-release-publication-intent.v1`.
Exact fields: schema, feed_root, bundle_directory, release_public_key_file,
release_public_key_sha256, owner (image_repository, channel,
previous_version, sequence_floor), pins (the five independently_pinned_*
arguments of the witnessed publisher), runtime_config (independently
reviewed original image configuration), witness (endpoint_https_url,
operator_token_file, pinned_public_key_file, pinned_tls_ca_file,
expected_witness_public_key_sha256, expected_ca_sha256).
Use canonical sorted compact ASCII JSON without a trailing newline; retain
its SHA256 separately. Paths must be existing canonical absolute paths;
owner directories 0700, files 0600 or 0400. The bundle directory has exactly
v1-manifest.json, v1-signature.ed25519, v2-registry-link.json and
v2-signature.ed25519; no private key. The feed root must use the existing
postmaster-v10-private-distribution- prefix. The intent's original source
pins must be independently reviewed, not copied from untrusted manifest
claims. The witness uses its own public identity and CA pins. No paths or
credentials printed. Exit 71 means refused or uncertain: inspect both
authorities manually, never automatically retry. The successful receipt
does not authorize activation. Three additional real isolated CI cases
exercise signed physical input files and private-address witness with
a separate actual TLS registry, and prove that the public command
refuses local/legacy namespaces. External GHCR publication and off-host
rollback independence are not established by this test.

Private-network connection admission now uses a raw listening socket and
bounded TLS workers: eight simultaneous connections, two-second socket
idle timeout and six-second absolute connection deadline; excess sockets
are closed without a handshake, one request per connection. Duplicate
Authorization or Content-Length, Transfer-Encoding, and Expect: 100-continue
are refused. This bounds concurrent slow clients, not aggregate DoS, OS
backlog pressure or SQLite transaction duration. Closing a connection
never proves a CAS did not commit; no replay. The private endpoint can
restart on the same address/port without SO_REUSEPORT. Six mandatory real
private-network cases include stalled TLS, capacity recovery, trickled
headers, duplicate authorization and same-port restart. Still require
separate rollback domain, firewall, owner-controlled keys and service
monitoring; no public listener or automatic deployment.

## Read-only owner-file install preflight

After the independently approved image upload and witnessed metadata publication,
run `operator/v10_owner_witnessed_install_preflight_cli.py` on a separate
nonroot operator host (UID65532; PYTHONPATH=src:scripts:operator:ci) with
the two original development flags, `--intent-file`,
`--expected-intent-sha256` and `--explicit-preproduction-readonly-only`.
The private canonical JSON schema is
`postmaster.v10.preproduction.owner-witnessed-install-intent.v1`.
Exact fields: schema, feed_root, archive, offline_manifest_file,
offline_signature_file, release_public_key_file, release_public_key_sha256,
owner and witness (same fields as the publication intent), and pins
(independently_pinned_source_commit, independently_pinned_archive_sha256,
independently_pinned_original_store_id_sha256, expected_release_version,
expected_release_sequence). Independently retain the intent hash.
The detached offline manifest must be separately signed under the same
release key and repository/channel/version/sequence as the current
witnessed registry release, but name the exact original local OCI **leaf**,
not the registry index. The archive must be owner-only mode 0400 or 0600.
No supplied runtime configuration: the existing physical archive verifier
derives it and ordered diffIDs from the actual signed TAR, verifies all
remote layers and rechecks the witness and original bytes after streaming.
The beta CLI also verifies the exact signed beta version against the actual
OCI configuration version label (not just the filename or manifest version).
The public CLI only accepts the dedicated v10 GHCR namespace and never
a loopback registry. Three real CI cases exercise the private-address
witness and separate TLS registry with a physical synthetic TAR.
This receipt is not an installer or an activation grant; no Core network
permission, automatic retry, data migration, production readiness or real
external publisher proof is implied.
