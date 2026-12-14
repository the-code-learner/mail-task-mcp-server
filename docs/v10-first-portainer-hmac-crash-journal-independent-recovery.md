# v10 external operator Portainer one-use crash journal: independent HMAC recovery

**Preproduction CI only. No live stack, v9 machine, network, Docker,
Portainer token, external GHCR, SMTP, release or mail replay.**

This completes the durable-journal READ side of the separate original
operator REST proof from draft #516. A true externally controlled
deployment has at least TWO independent side-effect domains: host local
journal and remote Portainer API. There is NO atomic transaction spanning
those two. A transport timeout does NOT prove no remote stack was created
or deleted.

## Immutable facts, not optimistic guesses

The existing original one-use assembler must first reverify full nine-service
v9 DATA+CODE, original rollback, signed Ed25519 OCI archive and runnable
Core+Rust leaf, exact source-pinned single inert Compose, and owner-HMAC
receipt. The separate operator process writes owner 0600 journals with
os.O_CREAT|os.O_EXCL, fsync both file and parent directory, and a
HMAC-SHA256 with a predecessor-MAC chain. The new reader opens ONLY
the exact 0700 /tmp/postmaster-v10-portainer-ci-*/one-use-portainer
directory, requires **exactly one ordered prefix** of the four expected
journal files, each 0600 and original owner, no symlinks/hardlinks/
unexpected files, canonical JSON, no duplicate members or NaN, exact
record fields, exact HMAC and predecessor MAC, exact original v9 stack
ID, endpoint ID, original metadata SHA, original Compose SHA, and exact
original signed candidate YAML SHA plus candidate name. The new
candidate ID must be positive, distinct from old v9 ID and constant
across created, rollback-intent and completed. A signed complete receipt
also preserves original v9 metadata/Compose SHA equality.

The independent reader **does not re-run the original installer or
connect to Portainer**. It returns a non-sensitive stage classification:

| Journal prefix | Correct conservative interpretation |
|---|---|
| intent only | Original POST may or may not have reached Portainer. Creation outcome unknown. Manual operator reconciliation only. |
| intent + created | A distinct new candidate ID was previously received, but it may or may not still exist. Review before any action. |
| intent + created + rollback-intent | DELETE may or may not have taken effect. Never retry automatically. |
| All four including completed | The previous owner process recorded successful disposable candidate cleanup and original v9 equality. Reader has NOT rechecked current Portainer state. |

In every case: `resume_create_or_delete_automatically_authorized=false`,
`original_v9_live_state_reverified_now=false`,
`new_candidate_live_absence_reverified_now=false`,
`production_ready=false`, `live_cutover_authorized=false`.
No stage can be promoted to production by reusing the HMAC. Missing,
reordered, truncated, counterfeit, cross-job or corrupt signed journals
DENY completely, rather than silently treating a crash as a new install.

## Mandatory evidence

- **16 independent physical journal tests** exercise all four states,
  HMAC key mismatch, changed original metadata/candidate SHA, wrong
  endpoint/source stack, missing/reordered steps, unexpected file,
  symlink/hardlink policy, insecure mode, bitflip/truncation, invalid
  new stack ID, O_EXCL one-use writer and zero external HTTP during audit.
- Extend the original source-built OCI Core+Rust **real signed first-party
  original nine-service upgrade → X509 Portainer REST** path from eight
  to **ten genuine end-to-end tests**. One checks completed journal after
  true original upgrade and full candidate cleanup. Another kills the
  success path via a simulated ambiguous POST while leaving a candidate
  on the remote REST mock, and separately verifies correct no-replay
  classification without issuing ANY additional Portainer request.

No production operator credentials, original volumes or source DB are
opened. The separate real TLS REST Portainer endpoint is a **CI
simulator**, not Portainer itself. The signer/HMAC and all original
first-party source verification remain genuine in the source-built OCI.
Actual Portainer-version-specific deployment, operator approval, external
GHCR publisher provenance/key custody, freeze and exact byte invariance
of old v9, independent monotonic release witness and original mail/
plugin crash safety remain blockers (#130, #133, #381, #394, #405).
