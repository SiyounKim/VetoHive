# Honeybee Security backend image: the API (gateway or admin surface), migrations, and the
# isolated demo services. One image, several roles (see deploy/compose.yaml):
#
#   docker build -t honeybee-api backend/
#   docker run honeybee-api serve --surface gateway     (default: serve on 0.0.0.0:8000)
#   docker run honeybee-api migrate
#
# Build and runtime stages use the same Google distroless base (Debian 13, Python 3.13), so the
# wheels resolved for the build interpreter run unchanged. The runtime image has no shell and no
# package manager, and runs as uid 65532. Base images are pinned by digest in the FROM lines
# (checked by .github/ci/image_pins.py, updated by Dependabot). uv is downloaded from
# PyPI with a pinned checksum and installs exactly what uv.lock lists; the lock pins every
# package by hash. Nothing is compiled: a dependency without a wheel fails the build.
#
# Behind a TLS-intercepting proxy, pass its CA bundle as a build secret. Only the download steps
# use it, and it is never written to an image layer:
#   docker build --secret id=ca_bundle,src=/path/to/ca-bundle.crt -t honeybee-api backend/

ARG TARGETARCH

FROM gcr.io/distroless/python3-debian13:debug@sha256:b567dd80edd69a5c9e9e14782efc5c170bdf775d8507baab290e0b2f5cfd4296 AS build-base

# uv 0.11.32, one wheel per architecture (sha256 from PyPI).
FROM build-base AS uv-amd64
ADD --checksum=sha256:3da76cd4e2697de30928b8a8524bd39183ac1e08cb7e72833807c022b7cba6c4 \
    https://files.pythonhosted.org/packages/90/b0/114463d056b6b328d45557001e848b8ab15539bd8f4fa7a457ccb83e2b5d/uv-0.11.32-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl \
    /tmp/uv.whl

FROM build-base AS uv-arm64
ADD --checksum=sha256:125c142363d0842c8506a057da56bae182e2aa3957344f57dd9ef20ea10f06b0 \
    https://files.pythonhosted.org/packages/5d/61/0d6a8ee5066385fce65a5ef57939b1f63e9ff955afa07fa423c3e7e0abdb/uv-0.11.32-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64.whl \
    /tmp/uv.whl

FROM uv-${TARGETARCH} AS build
SHELL ["/busybox/sh", "-eu", "-c"]
RUN mkdir -p /opt/uv && python3 -c "import zipfile; z = zipfile.ZipFile('/tmp/uv.whl'); \
name = next(n for n in z.namelist() if n.endswith('.data/scripts/uv')); \
open('/opt/uv/uv', 'wb').write(z.read(name))" && chmod 0755 /opt/uv/uv && rm /tmp/uv.whl
ENV UV_PROJECT_ENVIRONMENT=/app/venv \
    UV_PYTHON=/usr/bin/python3.13 \
    UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1
WORKDIR /src
# Dependencies first, so this layer is rebuilt only when the lock changes.
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=secret,id=ca_bundle \
    if [ -f /run/secrets/ca_bundle ]; then export SSL_CERT_FILE=/run/secrets/ca_bundle; fi; \
    /opt/uv/uv sync --frozen --no-dev --extra otel --no-install-project
COPY src ./src
RUN --mount=type=secret,id=ca_bundle \
    if [ -f /run/secrets/ca_bundle ]; then export SSL_CERT_FILE=/run/secrets/ca_bundle; fi; \
    /opt/uv/uv sync --frozen --no-dev --extra otel --no-editable

FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
LABEL org.opencontainers.image.title="honeybee-api" \
      org.opencontainers.image.description="Honeybee Security: zero-trust gateway and control plane for AI agents"
COPY --from=build /app/venv /app/venv
COPY alembic.ini /app/alembic.ini
COPY migrations /app/migrations
ENV PATH=/app/venv/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HONEYBEE_ALEMBIC_INI=/app/alembic.ini \
    HONEYBEE_LOG_FORMAT=json
WORKDIR /app
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/app/venv/bin/python", "-m", "honeybee.cli"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
