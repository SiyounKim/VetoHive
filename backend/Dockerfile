# Honeybee Security backend image: the API (gateway or admin surface), migrations, and the
# isolated demo services. One image, several roles (see deploy/compose.yaml):
#
#   docker build -t honeybee-api backend/
#   docker run honeybee-api serve --surface gateway     (default: serve on 0.0.0.0:8000)
#   docker run honeybee-api migrate
#
# PROTOTYPE (RR-29): Python comes from python-build-standalone, the builds of CPython that uv installs
# and the tests run on, and not from Debian, whose Python 3.13.5 gets its fixes late or not at all.
# Build and runtime stages copy the same interpreter, so the wheels resolved for it run unchanged.
# What the platform never uses stays out: pip, Tk, IDLE, the headers, the shared library.
# The base (Google distroless, Debian 13) brings glibc, the compiler's libraries and the CA
# certificates. The runtime image has no shell and no package manager, and runs as uid 65532.
# Base images are pinned by digest in the FROM lines (checked by .github/ci/image_pins.py, updated by
# Dependabot). Python and uv are downloaded with pinned checksums; uv installs exactly what
# uv.lock lists, and the lock pins every package by hash. Nothing is compiled: a dependency without a
# wheel fails the build.
#
# Behind a TLS-intercepting proxy, pass its CA bundle as a build secret. Only the download steps
# use it, and it is never written to an image layer:
#   docker build --secret id=ca_bundle,src=/path/to/ca-bundle.crt -t honeybee-api backend/

ARG TARGETARCH

FROM gcr.io/distroless/cc-debian13:debug@sha256:83d77aa79d94f59196cd465202a399b02b8ddd3b8353153b11c07915accac78e AS build-base

# Python 3.13.18, python-build-standalone 20261215 (sha256 from the release's SHA256SUMS), and
# uv 0.11.32 (sha256 from PyPI): one file each per architecture.
FROM build-base AS tools-amd64
ADD --checksum=sha256:ff74eb4cbfedf13968cb04545b4626bbcd1c05bf976f7dbaa625cb5143ef44b7 \
    https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18%2B20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz \
    /tmp/python.tar.gz
ADD --checksum=sha256:3da76cd4e2697de30928b8a8524bd39183ac1e08cb7e72833807c022b7cba6c4 \
    https://files.pythonhosted.org/packages/90/b0/114463d056b6b328d45557001e848b8ab15539bd8f4fa7a457ccb83e2b5d/uv-0.11.32-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl \
    /tmp/uv.whl

FROM build-base AS tools-arm64
ADD --checksum=sha256:6ba18019c976442543df14609e3c8d32943a85dff417900cea3fc9290a61748d \
    https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18%2B20261215-aarch64-unknown-linux-gnu-install_only_stripped.tar.gz \
    /tmp/python.tar.gz
ADD --checksum=sha256:125c142363d0842c8506a057da56bae182e2aa3957344f57dd9ef20ea10f06b0 \
    https://files.pythonhosted.org/packages/5d/61/0d6a8ee5066385fce65a5ef57939b1f63e9ff955afa07fa423c3e7e0abdb/uv-0.11.32-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64.whl \
    /tmp/uv.whl

FROM tools-${TARGETARCH} AS build
SHELL ["/busybox/sh", "-eu", "-c"]
RUN mkdir -p /opt/uv && tar -xzf /tmp/python.tar.gz -C /opt && rm /tmp/python.tar.gz && cd /opt/python \
    && rm -r include share lib/libpython* lib/libtcl* lib/tcl* lib/tk* lib/itcl* lib/thread* lib/pkgconfig \
    && rm bin/pip* bin/idle* bin/pydoc* bin/*-config && cd lib/python3.13 \
    && rm -r site-packages/pip* ensurepip idlelib tkinter turtledemo turtle.py pydoc_data \
    && rm lib-dynload/_tkinter.* lib-dynload/_curses* lib-dynload/readline.* && rm ../libncurses*
RUN /opt/python/bin/python3.13 -c "import zipfile; z = zipfile.ZipFile('/tmp/uv.whl'); \
name = next(n for n in z.namelist() if n.endswith('.data/scripts/uv')); \
open('/opt/uv/uv', 'wb').write(z.read(name))" && chmod 0755 /opt/uv/uv && rm /tmp/uv.whl
ENV UV_PROJECT_ENVIRONMENT=/app/venv \
    UV_PYTHON=/opt/python/bin/python3.13 \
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
# What the image runs on, for the build's log; it fails if a part that is needed was left out.
RUN /opt/python/bin/python3.13 -m compileall -q /opt/python/lib/python3.13 && /app/venv/bin/python -c "\
import ctypes, sqlite3, ssl, sys, zoneinfo; import honeybee.cli, honeybee_demo; \
print(sys.version, ssl.OPENSSL_VERSION, 'SQLite', sqlite3.sqlite_version, sys.base_prefix)"

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd
LABEL org.opencontainers.image.title="honeybee-api" \
      org.opencontainers.image.description="Honeybee Security: zero-trust gateway and control plane for AI agents"
COPY --from=build /opt/python /opt/python
COPY --from=build /app/venv /app/venv
COPY alembic.ini /app/alembic.ini
COPY migrations /app/migrations
ENV PATH=/app/venv/bin:/usr/bin:/bin \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HONEYBEE_ALEMBIC_INI=/app/alembic.ini \
    HONEYBEE_LOG_FORMAT=json
WORKDIR /app
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/app/venv/bin/python", "-m", "honeybee.cli"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
