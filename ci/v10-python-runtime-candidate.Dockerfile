# v10 PREPRODUCTION CI-ONLY Python/Wasmtime container
# Never deploy or publish this image. Builder must pass original reviewed sha256
# manifest under BASE_REF and build --network=none with exact locked wheels.
ARG BASE_REF
FROM ${BASE_REF} AS wheel_install

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_INDEX=1 \
    PIP_NO_CACHE_DIR=1
COPY python-lock.txt /opt/v10/requirements.lock
COPY wheelhouse/ /opt/v10/wheelhouse/
RUN --network=none python -m venv --copies /opt/venv \
    && /opt/venv/bin/python -m pip install \
       --no-index --no-deps --require-hashes --only-binary=:all: \
       --find-links=/opt/v10/wheelhouse \
       -r /opt/v10/requirements.lock \
    && /opt/venv/bin/python -m pip check

FROM ${BASE_REF} AS candidate
# Exact source pin in image config; no permission to auto-upgrade the live v9.
ARG SOURCE_SHA
ARG CANDIDATE_VERSION
LABEL org.opencontainers.image.title="Postmaster v10 disposable offline CI candidate" \
      org.opencontainers.image.revision="${SOURCE_SHA}" \
      org.opencontainers.image.version="${CANDIDATE_VERSION}" \
      com.postmaster.runtime.distribution="NO-AUTO-UPDATE" \
      com.postmaster.runtime.status="PREPRODUCTION-NOT-DEPLOYABLE" \
      com.postmaster.runtime.cutover="DENIED" \
      com.postmaster.runtime.network="DISABLED-IN-CI" \
      com.postmaster.runtime.migration="NOT-PERFORMED"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/opt/postmaster/operator:/opt/postmaster/src:/opt/postmaster/tests:/opt/postmaster/scripts:/opt/postmaster/ci \
    POSTMASTER_V10_RUNNER_BIN=/opt/postmaster/bin/postmaster-plugin-runner \
    HOME=/tmp \
    PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin
COPY --from=wheel_install /opt/venv /opt/venv
COPY --chown=65532:65532 src/postmaster/ /opt/postmaster/src/postmaster/
COPY --chown=65532:65532 tests/ /opt/postmaster/tests/
# Required by ORIGINAL Rust seccomp ordering test; first-party source only.
COPY --chown=65532:65532 plugin-runner/src/main.rs /opt/postmaster/plugin-runner/src/main.rs
# Only isolated offline preflight scripts are staged; no v9 startup or updater.
COPY --chown=65532:65532 scripts/ /opt/postmaster/scripts/
# Context contains ONLY the explicit reviewed owner-file activation modules.
COPY --chown=65532:65532 operator/ /opt/postmaster/operator/
COPY --chown=65532:65532 --chmod=0500 bin/postmaster-plugin-runner /opt/postmaster/bin/postmaster-plugin-runner
COPY --chown=65532:65532 --chmod=0500 bin/postmaster-v10-linux-fence /opt/postmaster/bin/postmaster-v10-linux-fence
COPY --chown=65532:65532 --chmod=0500 bin/postmaster-v10-eight-service-kernel /opt/postmaster/bin/postmaster-v10-eight-service-kernel
COPY --chown=65532:65532 ci/v10_container_boot_probe.py /opt/postmaster/ci/v10_container_boot_probe.py
COPY --chown=65532:65532 ci/v10_container_long_lived_service_child.py /opt/postmaster/ci/v10_container_long_lived_service_child.py
COPY --chown=65532:65532 ci/v10_container_migration_probe.py /opt/postmaster/ci/v10_container_migration_probe.py
COPY --chown=65532:65532 ci/v10_container_supervisor_probe.py /opt/postmaster/ci/v10_container_supervisor_probe.py
COPY --chown=65532:65532 ci/v10_container_supervised_child.py /opt/postmaster/ci/v10_container_supervised_child.py
COPY --chown=65532:65532 ci/v10_container_kernel_supervisor_probe.py /opt/postmaster/ci/v10_container_kernel_supervisor_probe.py
COPY --chown=65532:65532 ci/v10_container_rollback_mail_egress_parent.py /opt/postmaster/ci/v10_container_rollback_mail_egress_parent.py
COPY --chown=65532:65532 ci/v10_container_rollback_mail_egress_child.py /opt/postmaster/ci/v10_container_rollback_mail_egress_child.py
COPY --chown=65532:65532 ci/v10_container_original_mail_broker_parent.py /opt/postmaster/ci/v10_container_original_mail_broker_parent.py
COPY --chown=65532:65532 ci/v10_container_original_mail_broker_child.py /opt/postmaster/ci/v10_container_original_mail_broker_child.py
COPY --chown=65532:65532 ci/v10_container_signed_plugin_full_chain.py /opt/postmaster/ci/v10_container_signed_plugin_full_chain.py
COPY --chown=65532:65532 ci/v10_container_cross_restart_rehearsal.py /opt/postmaster/ci/v10_container_cross_restart_rehearsal.py
COPY --chown=65532:65532 ci/v10_container_real_loopback_tls_core.py /opt/postmaster/ci/v10_container_real_loopback_tls_core.py
COPY --chown=65532:65532 ci/v10_container_signed_catalog_sdk_probe.py /opt/postmaster/ci/v10_container_signed_catalog_sdk_probe.py
COPY --chown=65532:65532 ci/v10_container_actual_mcp_signed_wasmtime_probe.py /opt/postmaster/ci/v10_container_actual_mcp_signed_wasmtime_probe.py
COPY --chown=65532:65532 ci/v10_container_real_tls_mcp_signed_wasmtime_probe.py /opt/postmaster/ci/v10_container_real_tls_mcp_signed_wasmtime_probe.py
COPY --chown=65532:65532 ci/v10_container_supervised_https_child.py /opt/postmaster/ci/v10_container_supervised_https_child.py
COPY --chown=65532:65532 ci/v10_container_supervised_https_watchdog.py /opt/postmaster/ci/v10_container_supervised_https_watchdog.py
COPY --chown=65532:65532 ci/v10_container_durable_smtp_handoff_probe.py /opt/postmaster/ci/v10_container_durable_smtp_handoff_probe.py
COPY --chown=65532:65532 ci/v10_offline_image_archive_gate.py /opt/postmaster/ci/v10_offline_image_archive_gate.py
COPY --chown=65532:65532 ci/v10_signed_image_archive_binding.py /opt/postmaster/ci/v10_signed_image_archive_binding.py
COPY --chown=65532:65532 ci/v10_original_oci_rootfs_runtime_binding.py /opt/postmaster/ci/v10_original_oci_rootfs_runtime_binding.py
COPY --chown=65532:65532 ci/v10_monotonic_signed_oci_ledger.py /opt/postmaster/ci/v10_monotonic_signed_oci_ledger.py
COPY --chown=65532:65532 ci/EIGHT_SERVICE_LAUNCHER.sha256 /opt/postmaster/ci/EIGHT_SERVICE_LAUNCHER.sha256
COPY --chown=65532:65532 python-lock.txt /opt/postmaster/ci/requirements.lock
COPY --chown=65532:65532 SOURCE_COMMIT /opt/postmaster/ci/SOURCE_COMMIT

# Source image root ownership seeds an entirely EMPTY disposable Docker
# named volume on first creation; never chmod or chown a real host volume.
RUN --network=none install -d -o 65532 -g 65532 -m 0700 /mnt/postmaster-v10-fixture-state
WORKDIR /opt/postmaster
USER 65532:65532
# No network ports exposed. Without explicit developer opt-in entrypoint
# refuses start; this candidate is NOT a production service or installer.
ENTRYPOINT ["/opt/venv/bin/python","/opt/postmaster/scripts/v10_candidate_runtime_entrypoint.py"]
