# Dependencies and licences

What Honeybee's own container images contain, and under which licences. The lists were taken on 2026-12-16 from `backend/uv.lock`, `dashboard/package-lock.json` and the licence metadata of the locked versions: the `License-Expression`, `License` and classifier fields of each Python distribution, the `license` field of each npm package, and the licence files the packages ship.

This is an engineering inventory, not legal advice. Have it reviewed before you distribute the images to anyone else.

## Contents

- [Summary](#summary)
- [What needs attention](#what-needs-attention)
- [API image (Python)](#api-image-python)
- [Dashboard image (npm)](#dashboard-image-npm)
- [Development and CI tools](#development-and-ci-tools)
- [Evaluation data](#evaluation-data)
- [Keeping this list current](#keeping-this-list-current)

## Summary

| Where | What ships | Licences found | Needs attention |
|---|---|---|---|
| API image (`backend/Dockerfile`) | 62 Python packages: the runtime dependencies and the `otel` extra, as installed on Linux | MIT, MIT-0, BSD-2-Clause, BSD-3-Clause, Apache-2.0, PSF-2.0, MPL-2.0 | `certifi` is MPL-2.0 |
| Dashboard image (`dashboard/Dockerfile`) | 17 npm packages in the Next.js standalone server, one of them in two versions | MIT, ISC, Apache-2.0, LGPL-3.0-or-later | `sharp` brings prebuilt libvips binaries under LGPL-3.0-or-later; the image carries no licence texts for its npm packages |
| Base images and third-party services | distroless, PostgreSQL, Valkey, Prometheus, Grafana, Jaeger | See [deployment.md](deployment.md#image-licences) | Grafana is AGPL-3.0 |
| Development and CI tools | Nothing; they are not in any image | MIT, Apache-2.0, MPL-2.0 | None for distribution |
| Evaluation data | `evaluation/datasets/` | MIT, and data generated in this repository | None |

The comment in `backend/pyproject.toml` used to say every runtime dependency was MIT, BSD or Apache-2.0. That was wrong: certifi is MPL-2.0, and typing-extensions and part of greenlet are PSF-2.0. M11 corrected it.

## What needs attention

- **certifi (MPL-2.0).** certifi supplies the CA bundle that httpx and requests use. MPL-2.0 is a weak copyleft licence that applies file by file. Honeybee uses certifi unmodified. If you change certifi's files and distribute them, you must make those files available under MPL-2.0. Nothing else in Honeybee is affected.
- **sharp and libvips in the dashboard image.**
  - Next.js lists `sharp` as an optional dependency of its image optimiser. The standalone build copies `sharp` and its prebuilt libvips into the image.
  - libvips is a shared library, loaded at run time, under LGPL-3.0-or-later.
  - It bundles further libraries. glib, pango, fribidi, libexif, libheif, librsvg and proxy-libintl are LGPLv3. cairo is MPL-1.1. aom is BSD-2-Clause with the Alliance for Open Media patent licence. The rest are MIT, BSD, zlib or similar. The full list is in the README of `@img/sharp-libvips-linux-x64`.
  - The dashboard never uses the image optimiser: it has no `next/image`, and serves its one icon as a static file.
  - Leaving sharp out would also remove native image decoding from a path that `dashboard/src/proxy.ts` exempts from the sign-in check (`/_next/image`). This is a [roadmap](roadmap.md#dashboard) item.
- **No licence texts in the dashboard image.** Next's standalone output copies only the files the server loads, and no `LICENSE` file is among them. The notices that MIT, ISC, Apache-2.0 and LGPL require do not travel with the image. Shipping a third-party notices file in the image is a [roadmap](roadmap.md#dashboard) item.
  - Until then, add the notices yourself before you distribute the dashboard image outside your organisation.
  - The API image is different: every Python distribution keeps its licence files in its `.dist-info` directory.

## API image (Python)

`backend/Dockerfile` installs the locked runtime dependencies with the `otel` extra (`uv sync --frozen --no-dev --extra otel`). The image uses the distroless Python 3.13 runtime on Debian 13.

The table lists every package that installs on Linux. "Direct" means `backend/pyproject.toml` names the package; `otel` marks packages that come only with the `otel` extra. `uv.lock` also holds `httpx2-jsfetch`, which installs only under Emscripten (`sys_platform == 'emscripten'`) and is not in the image.

| Package | Licence | Pulled in by |
|---|---|---|
| `alembic` | MIT | direct |
| `annotated-doc` | MIT | fastapi |
| `annotated-types` | MIT | pydantic |
| `anthropic` | Apache-2.0 | direct. Changed from MIT in 2.0.0; earlier contributions stay MIT, and both texts ship in the wheel |
| `anyio` | MIT | anthropic, fastapi, httpx, httpx2, starlette, watchfiles |
| `argon2-cffi` | MIT | direct |
| `argon2-cffi-bindings` | MIT | argon2-cffi |
| `asyncpg` | Apache-2.0 | direct |
| `attrs` | MIT | jsonschema, referencing |
| `certifi` | **MPL-2.0** | httpcore, httpx, requests |
| `cffi` | MIT-0 | argon2-cffi-bindings, cryptography |
| `charset-normalizer` | MIT | requests (`otel`) |
| `click` | BSD-3-Clause | uvicorn |
| `cryptography` | Apache-2.0 OR BSD-3-Clause | direct |
| `docstring-parser` | MIT | anthropic |
| `fastapi` | MIT | direct |
| `googleapis-common-protos` | Apache-2.0 | opentelemetry-exporter-otlp-proto-http (`otel`) |
| `greenlet` | MIT AND PSF-2.0 | sqlalchemy (`asyncio` extra) |
| `h11` | MIT | httpcore, httpcore2, uvicorn |
| `httpcore` | BSD-3-Clause | httpx |
| `httpcore2` | BSD-3-Clause | httpx2 |
| `httptools` | MIT. Vendors llhttp and http-parser, both MIT | uvicorn (`standard` extra) |
| `httpx` | BSD-3-Clause | direct |
| `httpx2` | BSD-3-Clause | direct, anthropic |
| `idna` | BSD-3-Clause | anyio, httpx, httpx2, requests |
| `jiter` | MIT | anthropic |
| `jsonschema` | MIT | direct |
| `jsonschema-specifications` | MIT | jsonschema |
| `mako` | MIT | alembic |
| `markupsafe` | BSD-3-Clause | mako |
| `opentelemetry-api` | Apache-2.0 | direct, anthropic, fastapi |
| `opentelemetry-exporter-http-transport` | Apache-2.0 | opentelemetry-exporter-otlp-proto-http (`otel`) |
| `opentelemetry-exporter-otlp-common` | Apache-2.0 | opentelemetry-exporter-otlp-proto-http (`otel`) |
| `opentelemetry-exporter-otlp-proto-common` | Apache-2.0 | opentelemetry-exporter-otlp-proto-http (`otel`) |
| `opentelemetry-exporter-otlp-proto-http` | Apache-2.0 | direct (`otel`) |
| `opentelemetry-proto` | Apache-2.0 | OTLP exporters (`otel`) |
| `opentelemetry-sdk` | Apache-2.0 | direct (`otel`) |
| `opentelemetry-semantic-conventions` | Apache-2.0 | opentelemetry-sdk (`otel`) |
| `prometheus-client` | Apache-2.0 AND BSD-2-Clause | direct |
| `protobuf` | BSD-3-Clause | googleapis-common-protos, opentelemetry-proto (`otel`) |
| `pycparser` | BSD-3-Clause | cffi |
| `pydantic` | MIT | direct, anthropic, fastapi, pydantic-settings |
| `pydantic-core` | MIT | pydantic |
| `pydantic-settings` | MIT | direct |
| `pyjwt` | MIT | direct |
| `python-dotenv` | BSD-3-Clause | pydantic-settings, uvicorn |
| `pyyaml` | MIT | uvicorn (`standard` extra) |
| `redis` | MIT | direct |
| `referencing` | MIT | jsonschema, jsonschema-specifications |
| `requests` | Apache-2.0 | OTLP exporters (`otel`) |
| `rpds-py` | MIT | jsonschema, referencing |
| `segno` | BSD-3-Clause | direct. Draws the QR code for TOTP enrolment as SVG; pure Python, no dependencies |
| `sniffio` | MIT OR Apache-2.0 | anthropic |
| `sqlalchemy` | MIT | direct, alembic |
| `starlette` | BSD-3-Clause | fastapi |
| `truststore` | MIT | httpcore2, httpx2 |
| `typing-extensions` | PSF-2.0 | many (pydantic, fastapi, sqlalchemy and others) |
| `typing-inspection` | MIT | fastapi, pydantic, pydantic-settings |
| `urllib3` | MIT | requests (`otel`) |
| `uvicorn` | BSD-3-Clause | direct |
| `uvloop` | MIT OR Apache-2.0 | uvicorn (`standard` extra) |
| `watchfiles` | MIT | uvicorn (`standard` extra) |
| `websockets` | BSD-3-Clause | uvicorn (`standard` extra) |

Several packages are compiled wheels that contain vendored code:

- Rust crates in pydantic-core, jiter, rpds-py and watchfiles;
- a statically linked OpenSSL in cryptography;
- libuv in uvloop;
- llhttp and http-parser in httptools.

Only httptools declares its vendored licences in its metadata. The others were not inventoried below the package level.

## Dashboard image (npm)

The dashboard image contains only the Next.js standalone output (`.next/standalone`), which holds the files the server loads. `dashboard/package.json` has three runtime dependencies: `next`, `react` and `react-dom`. These packages were in the standalone output of a build from the current lock file on Linux x64:

| Package | Licence | Why it is there |
|---|---|---|
| `next` | MIT | direct |
| `react` | MIT | direct |
| `react-dom` | MIT | direct |
| `@next/env` | MIT | next |
| `@swc/helpers` | Apache-2.0 | next |
| `styled-jsx` | MIT | next |
| `client-only` | MIT | next |
| `sharp` | Apache-2.0 | next (optional dependency of the image optimiser) |
| `@img/sharp-linux-x64`, `@img/sharp-linuxmusl-x64` | Apache-2.0 | sharp's native bindings |
| `@img/sharp-libvips-linux-x64`, `@img/sharp-libvips-linuxmusl-x64` | **LGPL-3.0-or-later** | Prebuilt libvips with bundled libraries (see [above](#what-needs-attention)) |
| `@img/sharp-wasm32` | **Apache-2.0 AND LGPL-3.0-or-later AND MIT** | WebAssembly build of sharp and libvips |
| `@img/colour` | MIT | sharp |
| `@emnapi/runtime` | MIT | sharp's WebAssembly build |
| `detect-libc` | Apache-2.0 | sharp |
| `semver` (6.3.2 and 7.8.6) | ISC | sharp (7.x); 6.x is copied in by Next's file tracing |

Next.js also bundles third-party code in `next/dist/compiled`. The `next` package's licence covers Next.js itself, not that bundled code, and the standalone output has no licence file for either.

Some packages are not in the image even though the lock file does not mark them as development-only:

- `caniuse-lite` (CC-BY-4.0) is browser data used at build time.
- `@playwright/test`, `playwright` and `playwright-core` (Apache-2.0) are optional peer dependencies of Next. The end-to-end tests install them.
- `@next/swc-*` (MIT) is Next's compiler.
- `@next/safe-image-optimization*` (MIT) are image packages of Next that tracing did not copy.

Node.js comes from the distroless Node.js 22 base image. Its licence is listed in [deployment.md](deployment.md#image-licences).

## Development and CI tools

These tools run on developer machines and in CI. None of them is copied into an image.

| Tool | Licence |
|---|---|
| pytest, pytest-cov, ruff, mypy, PyYAML | MIT |
| pytest-asyncio, pip-audit, bandit, coverage, types-PyYAML, OpenTelemetry SDK | Apache-2.0 |
| Hypothesis | MPL-2.0 |
| uv (used inside the image build, not copied into the image) | Apache-2.0 OR MIT |
| TypeScript, Playwright | Apache-2.0 |
| ESLint, eslint-config-next, Tailwind CSS, PostCSS, Vite, Vitest, `@types/*` | MIT |
| axe-core, `@axe-core/playwright` | MPL-2.0 |

The GitHub Actions used by CI are pinned by commit in `.github/workflows/`. They run on GitHub's runners and are not distributed.

## Evaluation data

| Dataset | Licence | Notice |
|---|---|---|
| AgentDojo (test cases) | MIT, Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer and Florian Tramèr | `evaluation/datasets/agentdojo/NOTICE.txt` |
| InjecAgent (test cases) | MIT, Copyright (c) 2023 Qiusi Zhan | `evaluation/datasets/injecagent/NOTICE.txt` |
| synthetic-v1 | Generated by `honeybee_eval` in this repository | — |

The injection classifier in the API image was trained only on the synthetic-v1 train split ([evaluation.md](evaluation.md)), so no third-party data is in the model.

## Keeping this list current

- `backend/tests/unit/test_docs.py` fails when a package enters or leaves the API image's dependency set in `uv.lock`. A new runtime dependency therefore gets a licence review before it merges. Version bumps that keep the same set of packages still pass; most of Dependabot's weekly groups are like that.
- The dashboard list is checked by hand. After `dashboard/package-lock.json` changes, run `npm run build` and compare `.next/standalone/node_modules` with the table above.
- To see the Python list and the reason for each package:

```bash
cd backend
uv export --frozen --no-dev --extra otel --no-hashes --no-emit-project
```

- Before adding any dependency, check its licence and whether it is maintained. A copyleft licence (GPL, AGPL, LGPL, MPL, EPL) needs a decision recorded here.
