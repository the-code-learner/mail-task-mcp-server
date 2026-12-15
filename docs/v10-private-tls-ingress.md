# Private ingress without giving Core external networking

Transport prototype only. Keep the actual v10 Core and Rust Runner in their
existing networkless namespace. The inside relay joins that exact network
namespace and connects only to the independently pinned original 127.0.0.1
TLS port. The outside relay has a separate network namespace, binds one
literal RFC1918 IPv4 address and accepts only one explicitly pinned private
peer address (a separately controlled reverse proxy or tunnel). They share
only a dedicated owner-private Unix socket directory, not /data, Core
credentials, signing keys, Runner IPC, Docker API or a Core volume.

TLS is passed through byte-for-byte; the Core keeps its original certificate,
JWT/session/authentication and HTTP semantics. The inside relay checks the
independently pinned original certificate and hostname before opening the
Unix listener. The client must still authenticate the original TLS server
on every connection. No wildcard listener, arbitrary URL, stale socket
replacement or automatic restart. Same UID65532 on both relays, socket 0600
in a private 0700 directory, SO_PEERCRED and inode checks. Bounded concurrent
streams, chunk size, idle and total lifetime.

Both commands use the same separately retained canonical compact JSON
intent hash and explicit preproduction flag. Schema
postmaster.v10.preproduction.private-ingress-intent.v1, fields:
schema, bridge_directory (name begins postmaster-v10-private-ingress-),
core_loopback_port, core_tls_server_name, core_tls_ca_file,
core_tls_ca_sha256, core_tls_cert_sha256 (DER), private_bind_address,
private_bind_port, allowed_peer_address. Existing absolute owner-private
paths and exact hashes. The bridge directory must be empty before inside
startup. Do not copy any key to the shared socket directory. Both processes
run UID65532 with the two dev flags, no Docker socket. Invoke
operator/v10_private_tls_ingress.py inside|outside --intent-file ...
--expected-intent-sha256 ... --explicit-preproduction-only. Inside first,
outside second. The trusted external controller obtains the original
authenticated Core readiness port and approves the exact intent; no
automatic discovery, no Docker exec/log scraping by these relays.

The CI transport test uses a genuine TLS fixture and two real Linux network
namespaces. It is NOT yet an original Core/MCP container or Portainer
integration. Before using this architecture for beta deployment: bind the
relay intent to the exact signed Core activation and witnessed registry
identity; stage separate least-privilege mounts and network policies;
exercise original Core HTTPS/MCP through the relays in real Compose,
including crash, recovery, invalid JWT, readiness loss and external proxy/TLS
identity. No source writer fence, actual ingress or release is authorized.

## Original packaged Core acceptance

The existing mandatory both-mode owner-lab Docker generation harness now also
checks the actual original TLS/MCP knowledge service through the same relay
implementation, on both first and recovered generations, after the existing
local PID/Runner and write/read checks. The independent synthetic owner retains
the original public certificate pin. Root on the disposable CI runner only
constructs namespaces; the stdlib-only relay runs UID65532, with the Docker
socket hidden. An isolated client verifies the original TLS certificate,
authenticated MCP read, unauthenticated refusal and failure after Core stop.
This adds no network interfaces to Core; not yet a signed Compose ingress
controller or real operator deployment. The test namespace and client are
synthetic, and its credential files are not an operator trust architecture.
