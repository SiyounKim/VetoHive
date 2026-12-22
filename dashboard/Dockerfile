# Honeybee Security dashboard image: the Next.js standalone server.
#
#   docker build -t honeybee-dashboard dashboard/
#   docker run -e HONEYBEE_API_URL=http://api-admin:8000 -p 127.0.0.1:3000:3000 honeybee-dashboard
#
# The dashboard forwards only /v1/auth/* and /v1/admin/* to HONEYBEE_API_URL (read per request,
# so one image serves any deployment). Build and runtime use the same Google distroless Node 22
# base (Debian 13), pinned by digest in the FROM lines (checked by .github/ci/image_pins.py,
# updated by Dependabot); the runtime has no shell and no package manager, runs as
# uid 65532, and cannot write to its own code. npm is fetched from the registry with a pinned
# checksum (the distroless image ships node only) and installs exactly what package-lock.json
# lists, with install scripts disabled. The build stops if the server would ship an npm package that
# is not in scripts/shipped-packages.json; /app/THIRD-PARTY-NOTICES.txt holds the licence texts.
#
# Behind a TLS-intercepting proxy, pass its CA bundle as a build secret. Only the download steps
# use it, and it is never written to an image layer:
#   docker build --secret id=ca_bundle,src=/path/to/ca-bundle.crt -t honeybee-dashboard dashboard/

FROM gcr.io/distroless/nodejs22-debian13:debug@sha256:b8dac1d1429a84db36cb7f585ed2e4327149e639ccd99d8254456d46efb9f705 AS build
SHELL ["/busybox/sh", "-eu", "-c"]
# npm 10.9.9 (sha256 of the registry tarball; its sha512 matches the registry's integrity field).
ADD --checksum=sha256:c80bd097147cce32e31010b791bab8c71a26a5e10668210ec9d2e7f4c7cea2a1 \
    https://registry.npmjs.org/npm/-/npm-10.9.9.tgz /tmp/npm.tgz
RUN mkdir -p /opt/npm && tar -xzf /tmp/npm.tgz -C /opt/npm && rm /tmp/npm.tgz
ENV PATH=/nodejs/bin:/usr/bin:/bin:/busybox \
    NEXT_TELEMETRY_DISABLED=1
WORKDIR /src
# Dependencies first, so this layer is rebuilt only when the lockfile changes.
COPY package.json package-lock.json ./
RUN --mount=type=secret,id=ca_bundle \
    if [ -f /run/secrets/ca_bundle ]; then export NODE_EXTRA_CA_CERTS=/run/secrets/ca_bundle; fi; \
    node /opt/npm/package/bin/npm-cli.js ci --ignore-scripts --no-audit --no-fund
COPY next.config.ts tsconfig.json postcss.config.mjs ./
COPY public ./public
COPY scripts ./scripts
COPY src ./src
RUN node node_modules/next/dist/bin/next build && node scripts/standalone-assets.mjs

FROM gcr.io/distroless/nodejs22-debian13:nonroot@sha256:985b7a195968208e02e7af9713e0941b395b71a0cc861f218991076a73a28533
LABEL org.opencontainers.image.title="honeybee-dashboard" \
      org.opencontainers.image.description="Honeybee Security operator dashboard"
WORKDIR /app
# Root-owned and read-only for the server's user: it cannot modify its own code.
COPY --from=build /src/.next/standalone ./
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
USER 65532:65532
EXPOSE 3000
ENTRYPOINT ["/nodejs/bin/node", "server.js"]
