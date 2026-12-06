# Postmaster MCP v10 OSS — actual HTTPS/TLS contract on isolated loopback

**Stacked development-only draft after PR #174.** No provider credentials or real internet requests, no production MCP/mail/WebGUI/runtime connections and no Portainer deployment changes.

## Purpose

Prior v10 Core tests proved DNS, TLS and credential control flow with mocks, but that cannot prove that the *actual* Python stdlib HTTP/TLS stack enforces the certificate hostname and trust chain, handles HTTP bytes correctly or sends the intended SNI.

`tests/test_v10_core_real_tls_loopback.py` creates an ephemeral, private elliptic-curve root CA and a short-lived leaf certificate whose DNS SAN matches the **host-reviewed** name `api.linkedin.com`. It binds a real TLS server to `127.0.0.1` on an unpredictable local port, starts a local thread, and makes a real SSL client handshake and HTTP/1.1 request through `CorePinnedHttpsTransport` using its actual `_PinnedHttpsConnection`.

**Important test-only restriction:** the local network fixture monkeypatches the numeric-IP *dial* so an already-vetted synthetic public IP `8.8.8.8:443` is actually connected to the local ephemeral TLS server instead. The production transport itself is not changed, and its normal resolver independently rejects loopback, private, reserved, mapped and mixed public/private records. This deliberate fixture does **not** make localhost or other private networks valid real destinations. GitHub CI explicitly verifies that neither `127.0.0.1` nor the synthetic public IP appears in the Core transport implementation.

## Kernel/TLS acceptance evidence

The test suite requires actual socket and cryptographic behavior (no mocked SSL object):

- Verified short-lived CA-issued server certificate and **SNI** equal to the exact reviewed hostname; HTTP `Host`, GET path and verified JSON response must match.
- A host-only Bearer credential bound to the exact tenant, installation, SHA256, generation and destination is injected into the real HTTP POST headers. The test verifies the actual body and confirms the Core receipt/audit do not contain the secret.
- A certificate signed by a trusted CA but valid for a **different DNS name** must fail hostname verification **before HTTP bytes**.
- A certificate with the right hostname but signed by an **untrusted CA** must fail chain verification before any HTTP request.
- A genuine HTTP `302 Location: https://127.0.0.1/... ` must be rejected, with no second connection or follow-up request.
- A consumed Core lease cannot be replayed to start another TLS connection.

The fixture uses ephemeral files under a test-only temporary directory and deletes them after the run. The server key is never checked into the repository or used with third-party accounts. All TLS failures and revocations close the exact socket; the tests assert that in-flight quota reservations are released. Existing mocked DNS rebinding/SSRF/ACL/credential-revision/rate tests are rerun in the same CI job.

## What this proves — and does not

This **does** verify the real local TLS handshake and certificate identity checks used by the new Core transport. It **does not** prove safe operation against arbitrary internet infrastructure, bypass Linux network policy, exercise a real upstream SaaS API, or implement OAuth. Production still requires independent external integration tests, persistent authenticated secret management, DNS timeout and overall deadline, secure audit of real external effects, provider-specific idempotency, rate quotas and vetted WIT service outputs.

No new installed plugin becomes able to access the network, and no existing v9 server, SMTP/IMAP tracking service, MCP registration or WebGUI is modified.
