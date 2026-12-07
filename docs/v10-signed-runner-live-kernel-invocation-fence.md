# v10 OSS — continuous kernel isolation fence for signed Core WIT callbacks

Stacked on strict Runner admission PR #217; development only.

An isolation snapshot at installation is not sufficient after migration or
unexpected kernel/host cgroup changes. Each strict SignedExternalRunnerSession
now stores its original Core PID. It refuses to release Core data if called
from a foreign Core process, after worker death, or without its original
attested cgroup allocation. On strict sessions, both original multi-service
and bounded-flex IPC transports receive a Core-owned preflight callback.

The callback re-reads kernel process, namespace and cgroup evidence:
- before opening every new socket for a WIT operation;
- before EACH separate original Core host service callback reads resources.

Legacy development clients are unchanged unless the trusted Core explicitly
creates a strict isolated session. A guest cannot disable or supply this
callback, nor does the callback grant any resource access. Existing owner,
actor, tenant, grant and scoped resource checks remain independently required.

The Core supervisor additionally checks strict evidence when polling a live
process, and quarantines an unhealthy exact generation instead of treating
mere process liveness as success. The generation fence prevents the old
worker from disabling a newer signed upgrade.

Limitations: kernel checks are not a substitute for irreversible syscall
confinement or a dedicated per-plugin OS UID. A future RPC outside these
two transport clients must integrate the same trusted Core preflight.
Actual Portainer v10 deployment and independent Landlock proof remain
open under security issue #136. No production/v9/YAML or SaaS changes.