# First **real Portainer CE read-only crash-journal observation** (v10 CI only)

A previous process can fsync an HMAC intent and then die **before or after**
Portainer creates or deletes a stack. The original source-verified controller
cannot distinguish these two cases from its own journal alone. The verified
journal is a record of what a *previous* process knew, not proof of what
Portainer contains today.

#517 provided the independent physically fsynced, owner-private,
HMAC-predecessor journal verifier (INTENT, CREATED, ROLLBACK-INTENT,
COMPLETED), always fail-closed and **never automatically retrying POST/DELETE**.
#518 anchored intent to the separate Ed25519 operator approval digest. #520
has proven original source-built Core+Rust actually starts via genuine
disposable Portainer CE and Docker; #521 adds real startup refusal/rollback.

This development branch adds a **different kind of evidence**: actual
current read-only Portainer REST observation, *after* verifying prior
original HMAC evidence and strict independently pinned source metadata,
candidate YAML and operator approval digest.

## Host observation contract

`operator/v10_portainer_original_live_get_only_review.py`:

1. Requires explicit nonroot GitHub Actions CI-only role and rejects
   production Portainer or mail tokens. All caller inputs are exact
   preflight-pinned; no guest/plugin-supplied path, callback or identity.
2. Independently verifies original journal HMAC chain, canonical fsynced
   records, private 0700 directories and 0600 files, correct v9 stack ID,
   endpoint, signed candidate YAML SHA, operator-approval SHA and exact
   new stack name BEFORE ANY network connection.
3. Reopens independently SHA-pinned, private 0600 TLS CA and X-API-Key
   and constructs the existing original `_LocalPortainer` X509 HTTPS
   transport pinned to `127.0.0.1`, fixed endpoint and protected old ID.
4. Only issues **GET** `/api/stacks`, `/api/stacks/{id}` and
   `/api/stacks/{id}/file`. No POST, PUT, PATCH, DELETE, Docker socket,
   GHCR, SMTP, container startup, local v9 SQL or operator key material.
5. Requires exact original Portainer full metadata and Compose SHA match
   **both before and after** candidate inspection; rejects missing/renamed
   original v9, duplicate stack IDs/names, foreign endpoints and races
   where inventory changes between reads.
6. If candidate is visible, pins the currently observed exact name,
   ID (including previous HMAC-created ID if known), endpoint, standalone
   type and **current Compose SHA equal to independently pinned signed
   candidate YAML**. If no candidate is listed, does *not* claim
   remote Docker container absence or that the previous POST/DELETE had
   no side effect.
7. Reports a **fixed redacted, mandatory MANUAL-REVIEW classification**.
   Even a previously completed journal cannot authorize a new mutation
   or certify production readiness. An operator must independently
   examine the source and Docker state; this observer does NOT provide
   a production authority or an automatic replay/retry algorithm.

## True CE + Docker acceptance

The dedicated
`.github/workflows/v10-real-portainer-ce-docker-engine-ci.yml`
continues its previous original restricted HTTPS create/health/delete
test and adds a **second** independent, disposable actual Portainer CE
2.39.0 + Docker Engine session. This fresh session creates two synthetic
BusyBox stacks, keeps a randomly generated fake v9 secret/metadata
unchanged, and writes real `O_EXCL`+fsync 0600 HMAC records in 0700
private `/tmp` directories.

Read-only observer live HTTPS GET occurs at **five real-world windows**:
after POST but only INTENT persisted, after CREATED persisted, after
DELETE-INTENT persisted before DELETE, after DELETE while result remains
unknown in the journal, and after COMPLETED. Both ambiguous windows
must remain manual-only. Observed candidate presence with the exact
signed Compose must not promote it to a healthy active Core. No candidate
listed after DELETE cannot independently prove a Docker process is
absent; a separate original Docker engine assertion checks actual
absence, and original synthetic v9 remains running. The live observer
never issues a Portainer DELETE, even in test cleanup.

Seventeen additional physical HMAC and read-only source/TLS/adversarial
tests cover: missing/create/rollback/completed ambiguity, wrong original
metadata SHA, wrong signed candidate YAML, foreign operator-approval
SHA, mismatched original stack/endpoint/name/ID, duplicate stacks,
HMAC tamper before networking, foreign CA digest, unsafe key file
permissions, API-token env rejection, attempted observer mutating
requests and refusal to classify missing candidate as safe retry.

## Strict limits

No actual owner v9 data, live Portainer, production image activation
or automatic database rollback is involved; the CA and operator approval
digest in this standalone CI are synthetic (the observer therefore
**does not revalidate the external Ed25519 signature**). The actor is
GitHub Actions only and cannot be invoked from production. The same
source compiled original OCI image can still only run as CI smoke via
real Portainer; a globally fenced v9 DATA+CODE migration, human signer
custody, genuine signed production YAML and Core --core operator
activation remain separate release blockers.

The report must always say
`operator_manual_review_required=true`,
`resume_create_or_delete_automatically_authorized=false`,
`current_candidate_docker_container_absence_verified=false`,
`production_ready=false`, and `live_cutover_authorized=false`.
No change to main, any installed v9 data, real operator Portainer
instance or v9 update feed.
