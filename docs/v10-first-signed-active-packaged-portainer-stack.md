# Signed active packaged Core stack, isolated real Portainer CE

The original handoff YAML deliberately stays inert. A separate external
controller must review its exact signed Core owner grant, source/archive/
OCI leaf, independently verified local image store identity, original
receipt HMAC, protected old stack identity, exact active single Compose
document, mount identities and TLS endpoint before a new service stack.

The active plan is CI-only: strict owner CLI flag schema, exactly two
synthetic binds, no source-checkout bind, network none, nonroot,
read-only image, init true, restart no, all caps dropped, no port
publication and pull_policy never. Local Compose image uses the exact
Engine store ID, which must be the authenticated runnable manifest,
a verified ancestor index or its exact config ID, never an attestation
or arbitrary blob. Re-read all ordered rootfs diffIDs and executable
config from that exact Engine ID and compare with archived config.
Sign the store ID, config hash, ancestor chain and complete runtime
and diffID hashes independently; never use a mutable tag.
The real registry leaf remains bound separately. The Core owner approval
and any new recovery approval are verified with their own public pin;
a third independent controller key signs the exact active YAML claim.
No publisher key or Core owner key may self-approve the stack.

A separate real disposable Portainer CE uses its restricted TLS transport:
one new CREATE and only that exact candidate DELETE (removeVolumes=false),
durable HMAC journal before effects, old synthetic stack unchanged and
running. The Core is started by the default immutable image entrypoint
under Docker init; actual MCP Knowledge persistence, clean stop and
replacement generation continue to use the previous complete native
lifecycle. No Portainer token/socket in the Core, no external network,
no real original stack or customer data. A local store ID is not a
production registry distribution reference. Off-host controller custody,
production storage layout, real provider authorization and signed
cutover/rollback still require integration.
