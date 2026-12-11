# Non-release test runner for original source-backed nine-service v9→v10 mail.
# Docker may access package registries ONLY while building this ephemeral
# test image. Runtime is --network none, nonroot, read-only rootfs and no
# original data mounts other than the GitHub Actions test checkout :ro.
# This is not a distributable Postmaster/Core/Runner OCI image.
FROM python:3.12.16-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/repo/src:/repo/scripts:/repo/ci:/repo/tests \
    POSTMASTER_V10_DEV_ONLY=1 \
    POSTMASTER_V10_PERSISTENCE_DEV_ONLY=1
RUN python -m pip install --no-cache-dir --only-binary=:all: \
    'cryptography==50.0.2' 'httpx==0.29.0' \
    'uvicorn==0.56.0' 'mcp==2.3.0' \
    'croniter==6.2.4' 'pypdf==6.21.4' \
    'dnspython==2.9.2' 'bleach==6.4.0' \
    'mistune==3.4.0' 'PyYAML==6.0.4'
WORKDIR /repo
USER 65532:65532
ENTRYPOINT ["python"]
