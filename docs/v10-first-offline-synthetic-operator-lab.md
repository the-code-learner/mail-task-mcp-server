# First offline operator pilot — synthetic only

This is a supported preproduction lab wrapper around three original baked
synthetic probe modes. It does NOT run the owner-file CI-only installer
or set GITHUB_ACTIONS/POSTMASTER_V10_OPERATOR_CI_ONLY. It does not expose
a live Core endpoint. It is not a deployment or migration of customer data.

Use a separate disposable Linux amd64 VM, with an empty rootful Docker
Engine at /run/docker.sock, standard bridge/host/none networks, no swarm,
no images, volumes, containers, mounted user data, account credentials,
shared folders or access to the existing v9 host. VM independence must
be established by the operator; an empty Docker Engine alone cannot prove
it. Do not remove existing objects or grant Docker rights to make it pass.
Disconnect VM networking after transferring the reviewed artifact and
checkout; the probes run with network=none. Require a reviewed exact
checkout, complete successful Actions run, independently retained source,
archive and review JSON SHA256, and the two exported files (0400/0600,
owner only). The unsigned JSON is not a release signature. Do not use
checksums computed solely from an untrusted download as independent pins.

    PYTHONPATH=ci:operator python3 operator/v10_offline_synthetic_lab.py \
      --archive /absolute/private/image.oci.tar \
      --review-file /absolute/private/review.json \
      --expected-source-sha FULL_REVIEWED_SOURCE_SHA \
      --expected-archive-sha256 INDEPENDENT_ARCHIVE_SHA256 \
      --expected-review-sha256 INDEPENDENT_REVIEW_JSON_SHA256 \
      --explicit-empty-disposable-vm

The wrapper reconstructs the physical review receipt, checks the empty
Engine, loads the exact archive, verifies its image ID and rootfs pins,
and runs only the baked Core/Rust smoke, synthetic migration/fresh/restore,
and original SMTP no-replay probes. Each new container is nonroot,
init-supervised, root read-only, no extra capabilities, no host mounts,
no exposed ports, bounded CPU/memory/PIDs and only a private tmpfs.
It verifies a single expected receipt per probe and checks the exit code.
Only the exact newly created containers are removed; the reviewed image
remains in the lab Engine. Exit 71 means refusal or failure, no automatic
retry; examine the disposable VM manually. No production authorization.
The dedicated CI tests the wrapper's physical receipt and container policy;
the baked probe execution is already part of the full OCI regression.
Actual execution of this wrapper against the exported candidate remains
a separate operator-lab acceptance step, not proven by these unit cases.

The additional real Docker Engine policy regression uses the exact shared
container-create arguments on a disposable fixture image and inspects the
three created containers without starting them. It also checks refusal of
a nonempty Engine and unknown probe arguments with unchanged inventory.
This verifies actual Docker metadata compatibility, not execution of the
source-built lab image or independent VM provisioning.

After authorized review export, retrieve the JSON pin record from the
successful exact Actions run's final log/summary, separately from the
downloaded artifact. It includes source, archive and review JSON SHA256,
run/attempt, and the upload action's reported artifact ID/digest. The
workflow pins review.json before upload and checks both local files again
after upload. A failed or incomplete run is not acceptable, even if an
artifact exists. The record is CI evidence, not independent publisher
provenance, release signature, or proof of the artifact service's actual
stored/downloaded bytes. Verify the downloaded bytes against those pins
and independently review the exact run conclusion and source.
