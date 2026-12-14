# v10 original signed Core+Rust → REAL Portainer CE + Docker crash witness (CI-only)

**Draft / source-compiled disposable CI only. No installed v9/Portainer, real user DATA/CODE,
GHCR publication, production Core activation, mail, v9 rollback mutation or cutover.**
This is stacked on draft #523 (which is stacked on #522). Parent #523 established
the actual Portainer CE HTTPS GET-only Docker Engine physical witness with a
synthetic candidate image. This change joins that proof to the **original
source-built, signed and reimported Core+compiled Rust Wasmtime image**.

## One existing signed original image, both real startup outcomes

The source-built full-original OCI workflow already:

1. Builds the actual original Core+Rust OCI image from source.
2. Verifies its source revision and release signatures / original v9 DATA+CODE
   offline migration; exports, independently verifies and reimports the image.
3. Runs the exact image through REAL disposable Portainer CE + Docker Engine,
   verifying `--ci-synthetic-smoke` exits `0` and that the same actual
   image refuses unapproved `--core` with terminal exit `71`, no restart.

Previously those **two original image real CE sessions** did not use the
new Portainer HMAC journal → physical Engine GET-only witness (which had
only been exercised with disposable BusyBox). The original OCI workflow
now requires `include_live_crash_review=True` for **both already existing**
real CE sessions, without extra CE/Docker instances or an image rebuild.

The source-image CI admission pins the exact original built Docker image
`sha256` through the Portainer-sourced `GET` Engine container inventory
and exact container inspect, checks Compose-project identity, same original
v9-like synthetic running service and the candidate's **expected terminal
exit code 0 or 71**. For this integration the real original image must
already have reached its terminal state before two GET snapshots are
compared. The HMAC crash journal remains at INTENT when remote POST may
already have happened, so it remains ambiguous and never authorizes a
second POST or attempt to resume after crash.

The synthetic non-original candidate path continues using the same real
CE witness with `expected_exit_code=None`, without falsely claiming
source-built runtime coverage. The read-only observer refuses a running
container when an original terminal exit is pinned, refuses any exit-code
mismatch (0 versus 71), OOM, restart or restart in progress. Both
original image cases undergo five journal phases: durable INTENT with
already effected remote POST, CREATED, ROLLBACK-INTENT, physical DELETE
while still ambiguous, and COMPLETED. Portainer and Engine GET snapshots
do not modify either stack; rollback DELETE remains limited to the
separately authenticated *new disposable candidate only*.

## Verification obligations

The fast independent HMAC / Portainer / Docker GET-only suite expands
25 → **32** tests: original Core success exit zero, exact denied exit 71,
wrong 71-vs-0 or 0-vs-71, still-running Core, interrupted/oom Core,
untrusted exit type (including booleans and floats), and the previous
physical source, TLS, token, identity, tamper, orphan and replay cases.

The disposable real CE/Engine workflow runs the 32 tests and strict
source safety gates. The heavy original signed Core+Rust full-OCI workflow
makes successful completion of **both exact source image tests with real
CE/Engine read-only HMAC witnesses mandatory**, before continuing the
normal nine-service original source upgrade/rollback validations.

## Security semantics and remaining release blockers

The test still uses a **synthetic v9-like stack**, not a customer's v9
processes, source volumes, mail data or Portainer instance. A Docker
image hash and exit code do **not** certify Core health, live multi-DB
migration correctness, absence of future Engine changes or external
signer custody. Both double-snapshot reads are not atomic; ambiguous
Portainer POST/DELETE is always manual-review only. An exit `0` from
`--ci-synthetic-smoke` is never permission to start `--core`. An
exit `71` is the required refusal; neither proves production readiness.

The original v9 writer-freeze/SQLite physical byte gate #405, scheduled
mail crash reconciliation #381, generic extension dispatch #394, release
feed isolation #133, independent operator-owned production signer and
real operator-approved cutover #130 still block deployment.

Always:
`production_ready=false`, `live_cutover_authorized=false`,
`resume_create_or_delete_automatically_authorized=false`. Never alter
`main`, the installed v9 Portainer stack or the operator's data.
