# Local Docker writer observation before v10

On a reviewed Linux host checkout, run with existing access to the
conventional rootful local Docker Unix socket (/run/docker.sock):

    python3 operator/v10_host_docker_writer_observation.py --data /actual/DATA --code /actual/CODE --explicit-readonly-observation

The paths are examples. Do not grant Docker access to new users or expose
the Docker API over TCP. This command makes two bounded GET-only container
list calls (fixed API v1.44), including stopped containers. A daemon
that does not support this version is refused; no unversioned fallback. It does not inspect container
environment, enter containers, stop anything or touch source payloads.
It projects visible mount aliases using filesystem coordinates and reports
only counts and fixed blocker codes, not names, paths or labels.

Exit 72 means observed blockers (expected during ordinary v9 operation);
71 means observation refused or changed; 0 means only visible inventory
checks passed. This is not a quiescence proof. Privileged containers,
native processes, hidden mount namespaces, remote Docker daemons and raw
device writers are outside this observation. Do not stop or remove any
container to make the diagnostic pass. Use the separate storage topology
observation for mount and capacity checks. Neither command authorizes
deployment or rollback.
