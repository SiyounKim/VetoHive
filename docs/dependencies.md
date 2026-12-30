# Dependencies and licences

What Honeybee's own container images contain, and under which licences. The lists were taken on 2026-12-16 (the dashboard image's on 2026-12-22) from `backend/uv.lock`, `dashboard/package-lock.json` and the licence metadata of the locked versions: the `License-Expression`, `License` and classifier fields of each Python distribution, the `license` field of each npm package, and the licence files the packages ship.

This is an engineering inventory, not legal advice. Have it reviewed before you distribute the images to anyone else.

## Contents

- [Summary](#summary)
- [What needs attention](#what-needs-attention)
- [API image (Python)](#api-image-python)
- [The Python in the API image](#the-python-in-the-api-image)
- [Dashboard image (npm)](#dashboard-image-npm)
- [Development and CI tools](#development-and-ci-tools)
- [Evaluation data](#evaluation-data)
- [Test data](#test-data)
- [Keeping this list current](#keeping-this-list-current)

## Summary

| Where | What ships | Licences found | Needs attention |
|---|---|---|---|
| API image (`backend/Dockerfile`) | 63 Python packages: the runtime dependencies and the `otel` extra, as installed on Linux | MIT, MIT-0, BSD-2-Clause, BSD-3-Clause, Apache-2.0, PSF-2.0, MPL-2.0 | `certifi` is MPL-2.0 |
| The Python in the API image | CPython from python-build-standalone, with the nine libraries it is linked with | Python-2.0, MIT, Apache-2.0, BSD, Zlib, 0BSD, bzip2, public domain | One part has to stay out ([below](#the-python-in-the-api-image)) |
| Dashboard image (`dashboard/Dockerfile`) | 7 npm packages in the Next.js standalone server, and what Next.js compiles into its own package | MIT, Apache-2.0; compiled into Next.js also ISC, BSD and Blue Oak | None |
| Base images and third-party services | distroless, PostgreSQL, Valkey, Prometheus, Grafana, Jaeger | See [deployment.md](deployment.md#image-licences) | Grafana is AGPL-3.0 |
| Development and CI tools | Nothing; they are not in any image | MIT, Apache-2.0, MPL-2.0 | None for distribution |
| Evaluation data | `evaluation/datasets/` | MIT, and data generated in this repository | None |

The comment in `backend/pyproject.toml` used to say every runtime dependency was MIT, BSD or Apache-2.0. That was wrong: certifi is MPL-2.0, and typing-extensions and part of greenlet are PSF-2.0. M11 corrected it.

## What needs attention

- **certifi (MPL-2.0).** certifi supplies the CA bundle that httpx and requests use. MPL-2.0 is a weak copyleft licence that applies file by file. Honeybee uses certifi unmodified. If you change certifi's files and distribute them, you must make those files available under MPL-2.0. Nothing else in Honeybee is affected.
- **The dashboard image needs no action.** Everything in it is under permissive licences (MIT, ISC, BSD, Apache-2.0 and similar), and the licence texts travel with it:
  - The build writes `/app/THIRD-PARTY-NOTICES.txt` ([below](#dashboard-image-npm)).
  - Until H2 the image carried no licence texts. It also held `sharp`, with prebuilt libvips binaries under LGPL-3.0-or-later, for the image optimiser of Next.js. The dashboard never used the optimiser, which is now off.
  - In the API image, every Python distribution keeps its licence files in its `.dist-info` directory.

## API image (Python)

`backend/Dockerfile` installs the locked runtime dependencies with the `otel` extra (`uv sync --frozen --no-dev --extra otel`). The image is built on distroless Debian 13, with a Python that is not Debian's ([below](#the-python-in-the-api-image)).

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
| `zxcvbn` | MIT | direct. Estimates how easily a new dashboard password is guessed, offline; pure Python with its word lists, no dependencies |

Several packages are compiled wheels that contain vendored code:

- Rust crates in pydantic-core, jiter, rpds-py and watchfiles;
- a statically linked OpenSSL in cryptography;
- libuv in uvloop;
- llhttp and http-parser in httptools.

Only httptools declares its vendored licences in its metadata. The others were not inventoried below the package level.

## The Python in the API image

Python comes from [python-build-standalone](https://github.com/astral-sh/python-build-standalone), whose builds have the libraries that Python needs linked in. The image lists them in `/usr/share/sbom/python.cdx.json` (CycloneDX), and has every licence text in `/usr/share/doc/python-runtime`. Both come from `backend/runtime/`, which `.github/ci/python_runtime.py` writes from the publisher's recipe for the pinned release.

| Part | Version | Licence | For |
|---|---|---|---|
| CPython | 3.13.18 | Python-2.0 and CNRI-Python | The interpreter and its standard library |
| bzip2 | 1.0.8 | bzip2-1.0.6 | `bz2` |
| expat | 2.11.0 | MIT | `pyexpat` |
| libffi | 3.8.3 | MIT | `ctypes` |
| mpdecimal | 4.0.0 | BSD-2-Clause | `decimal` |
| openssl | 3.5.10 | Apache-2.0 | `ssl`, `hashlib` |
| sqlite | 3.55.0 | Public domain | `sqlite3` |
| libuuid | 1.0.3 | BSD-3-Clause | `uuid` |
| xz | 5.8.5 | 0BSD | `lzma` |
| zlib | 1.4 | Zlib | `zlib`, `binascii` |
| hacl-star | bb3d0dc8d9d1 | MIT | Hash functions, in Python's source |
| libb2 | 0.98.1 | CC0-1.0 (public domain) | BLAKE2, in Python's source |
| mimalloc | 2.1.2 | MIT | Memory allocation, in Python's source |

**Berkeley DB must not be in the image.** The publisher links version 6 of it into the module `_dbm`. It is under the Sleepycat licence, which wants the source of any program that uses it to be open when that program is passed on. Nothing here uses `_dbm`, so `backend/runtime/trim.sh` takes it out, together with Tk and the modules for the terminal. The build of the image and CI fail if it is there.

The recipe itself is under MPL-2.0 and is not in the image.

## Dashboard image (npm)

The dashboard image contains only the Next.js standalone output (`.next/standalone`), which holds the files the server loads. `dashboard/package.json` has three runtime dependencies: `next`, `react` and `react-dom`. The output holds these packages:

| Package | Licence | Why it is there |
|---|---|---|
| `next` | MIT | direct |
| `react` | MIT | direct |
| `react-dom` | MIT | direct |
| `@next/env` | MIT | next |
| `@swc/helpers` | Apache-2.0 | next |
| `styled-jsx` | MIT | next |
| `client-only` | MIT | next, styled-jsx |

`dashboard/scripts/shipped-packages.json` holds the same list. The build stops when the output contains another package, or when one of these changes its licence, so either has to be reviewed first.

Other code in the image:

- **Compiled into Next.js.** `next/dist/compiled` holds further packages, 51 entries of which are in the image. Most are MIT; the others are ISC, BSD, Apache-2.0 or Blue Oak. `@vercel/og` (MPL-2.0) is in the npm package but not in the image.
- **In the browser bundles.** React, React DOM and its scheduler, `process`, `@swc/helpers`, the client side of Next.js, and core-js polyfills for older browsers. All are MIT, except `@swc/helpers` (Apache-2.0).
- **In the style sheet.** Parts of Tailwind CSS (MIT).

The licence texts are in `/app/THIRD-PARTY-NOTICES.txt`, which `dashboard/scripts/standalone-assets.mjs` writes on every build. The file covers every package compiled into Next.js, including those the image does not hold. The web server does not serve it. To read it:

```bash
docker run --rm --entrypoint /nodejs/bin/node honeybee-dashboard:local -p "fs.readFileSync('THIRD-PARTY-NOTICES.txt', 'utf8')"
```

Some packages are not in the image even though the lock file does not mark them as development-only:

- `sharp`, its `@img/*` packages, `detect-libc` and `semver` belong to the image optimiser, which `dashboard/next.config.ts` switches off. The build leaves them out of the server.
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
| Grype (the image scanner, run from its own container image) | Apache-2.0 |

The CI workflows use no third-party GitHub Actions: each step runs a command or a script from this repository.

## Evaluation data

| Dataset | Licence | Notice |
|---|---|---|
| AgentDojo (test cases) | MIT, Copyright (c) 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer and Florian Tramèr | `evaluation/datasets/agentdojo/NOTICE.txt` |
| InjecAgent (test cases) | MIT, Copyright (c) 2023 Qiusi Zhan | `evaluation/datasets/injecagent/NOTICE.txt` |
| BIPIA (test cases) | MIT, Copyright (c) Microsoft Corporation. Its e-mails come from OpenAI Evals (MIT), its tables from WikiTableQuestions and its answers from Stack Overflow (both CC BY-SA 4.0) | `evaluation/datasets/bipia/NOTICE.txt` |
| NotInject (test cases, from PIGuard) | MIT, Copyright (c) 2024 Hao Li | `evaluation/datasets/notinject/NOTICE.txt` |
| τ-bench, retail (orders, payments and the refunds its tasks ask for; no code of it runs) | MIT, Copyright (c) 2024 Sierra | `evaluation/datasets/tau-retail/NOTICE.txt` |
| synthetic-v1 | Generated by `honeybee_eval` in this repository | — |

The contents of the five public sets are not in this repository, only their manifests and notices. Anyone who needs them builds them from the upstream repositories ([evaluation.md](evaluation.md#9-reproducing)).

The injection classifier in the API image was trained only on the synthetic-v1 train split ([evaluation.md](evaluation.md)), so no third-party data is in the model.

## Test data

`backend/tests/unit/records/official.json` holds excerpts of two published API descriptions, against which the adapters for payment and ticket records are tested: Stripe's (`stripe/openapi`) and Intercom's (`intercom/intercom-openapi`), both MIT. `NOTICE.txt` beside the file has the licence texts. None of it is in an image. The gateway uses no SDK of either provider.

## Keeping this list current

- `backend/tests/unit/test_docs.py` fails when a package enters or leaves the API image's dependency set in `uv.lock`. A new runtime dependency therefore gets a licence review before it merges. Version bumps that keep the same set of packages still pass; most of Dependabot's weekly groups are like that.
- The dashboard build stops when the server holds an npm package or a licence that `dashboard/scripts/shipped-packages.json` does not list, or code without a licence text. The same docs test keeps the table above equal to that file.
- To see the Python list and the reason for each package:

```bash
cd backend
uv export --frozen --no-dev --extra otel --no-hashes --no-emit-project
```

- `backend/tests/unit/test_python_runtime.py` fails when the table of [Python's own parts](#the-python-in-the-api-image) is not the list in the image, when a licence text is missing, or when a part comes under a licence that nobody has read yet.
- Before adding any dependency, check its licence and whether it is maintained. A copyleft licence (GPL, AGPL, LGPL, MPL, EPL) needs a decision recorded here.
