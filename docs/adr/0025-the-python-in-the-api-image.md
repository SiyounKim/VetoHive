# ADR-0025: The Python in the API image

**Status:** Proposed and evaluated, **not adopted** · **Date:** 2026-12-28, evaluated on 2026-12-31

**In short:** everything that the owner asked for before a decision is built and tested, on AMD64 and ARM64. The new
scan of the libraries inside does its work, and says no for now: the OpenSSL in this Python has a severe flaw, and the
version with the fix is not released yet ([below](#what-stands-in-the-way)).

## Context
The API image takes Python from Debian, through Google's distroless image. Debian 13 stays on Python 3.13.5 for
its whole life and adds security fixes to it one by one. Some come late, and some never
([RR-29](../threat-model.md#8-residual-risks)).

How late, on 2026-12-28, from the Python project's own advisories and Debian's records:

| | Advisories |
|---|---|
| Concern Python 3.13.5 | 52 |
| Fixed by the Python project, by version 3.13.18 | 52 |
| Fixed in Debian's package | 30 |
| Open in Debian's records | 18 |
| Not in Debian's records | 4 |

Of the 12 that were published since August 2026, Debian has fixed none. The Python project had fixed all of them
by the end of October.

None of this can be used against the gateway today: six of the open ones are rated critical or high, and the code
they are in is not used ([vulnerability-review.md](../vulnerability-review.md#honeybees-own-images)). But that has
to be found out again for every new one, by reading, and the day one does matter there would be no version to
update to. There is also a mismatch: the tests and the benchmark run on the Python project's own releases, which `uv`
installs (3.13.14 in CI, 3.13.18 on the benchmark's machine), and only the image runs on Debian's.

## Options

| | What the image is made of | Severe findings in the scan | Who tells us about updates |
|---|---|---|---|
| A. Stay | Debian's Python on distroless | 42 | Dependabot, for what Debian fixes |
| B. The official `python` image | Current Python on a small Debian with a shell and a package manager | Not measured. About 30: Valkey's image is built on the same Debian and has 31 | Dependabot |
| **C. A prebuilt Python on distroless** | Current Python from `python-build-standalone`, on the distroless image without Python | **16**: 8 in Debian's packages, and 8 in the libraries inside Python, which no scanner saw before | Our weekly job |
| D. The official image's Python, copied onto distroless | Current Python and five Debian libraries, copied file by file | Not measured | Dependabot |

A and C were scanned on 2026-12-30 with the same data. On 2026-12-28 this record had 9 for C, because the libraries
inside Python were not looked up yet.

## Proposal
**C**, as soon as a release has an OpenSSL with the fix. Until then A, which has the same flaw. It is built on the
branch `claude/python-upstream` and not merged.

- **It is what we already test on.** `python-build-standalone` makes the builds that `uv` installs. All tests and
  every published speed measurement ran on them.
- **It is current:** Python 3.13.18 with OpenSSL 3.5.10, SQLite 3.55.0 and Expat 2.11.0.
- **It leaves less in the image.** No Kerberos, ncurses or util-linux. pip, Tk and the parts for the terminal are
  left out as well. The image is 237 MB, against 218 MB now.

If this supplier is not wanted, **D** is the better way: the scan sees everything, and Dependabot proposes the
updates. Its price is a build step that copies single libraries together with their package records, and Debian's
older SQLite.

## What was asked for, and what CI showed
All of it at commit `43528e6` of the branch, which contains the release candidate `4f92094`, on 2026-12-30:

| Asked for | What is there | What CI showed |
|---|---|---|
| A list of the bundled libraries (SBOM) | A CycloneDX list in the image: Python, the nine libraries linked into it, and three inside its own source. A program writes it from the publisher's recipe for exactly this release, and stops when it does not know a library | The list in the image is the repository's, and Python reports the versions on it. Four libraries cannot be asked for theirs: bzip2, xz, libffi and libuuid |
| A scan of them | Each is looked up in two sources: as the product in the American database (NVD), and as Debian's package. Before that, an old version in which a flaw is known. If that is not found, the scan is blind, and fails | It found the six flaws that this record had collected by hand, and two more. And it stopped the build ([below](#what-stands-in-the-way)) |
| Where the files come from | Pinned digests, and the publisher's signed statement: this workflow, this branch, this commit | Both files verified: release 20261215, built from `e71e642` |
| News from upstream | A weekly job fails when the newest release has another version of Python or of a library in it, and names them. One command writes the new pin, list and licences | 20261215 is the newest. Tried with the release of 2026-10-20: every difference is named |
| The same Python in tests and image | CI runs every check of the backend on the very files that the image has | 3,326 tests passed, 16 skipped, and all 107 removals of a safeguard were noticed |
| Licences | The text for every part, in the image. A part under a licence that nobody has read fails the tests | 13 texts. Berkeley DB, whose licence wants the source of whatever uses it to be open, is taken out with the module `_dbm`, and the build fails if that is there |
| AMD64 and ARM64 | Tests and deployment on machines of both kinds | The same 3,326 tests on ARM64, and the whole deployment with its demo |
| A tested way back | `update.sh --back`, or the kept `backend/Dockerfile.debian` for later | Back to Debian's Python with an update in 46 s, to this one in 30 s, and back without a build in 30 s. After each, a call was allowed, an administrator signed in, and the audit chain verified |

## What stands in the way
**OpenSSL 3.5.10 has [CVE-2026-120664](https://nvd.nist.gov/vuln/detail/CVE-2026-120664)**, rated high, published on
2026-12-22. Its advisory names 3.5.11 as the version with the fix, and OpenSSL has not released that version: on
2026-12-31 the newest of this line is 3.5.10, of 2026-12-01. So no build of Python can have the fix.

A severe flaw with a fix fails the scan until somebody decides, and nobody has made an exception for this one. By its
description it takes a program that accepts a certificate although its check has failed. Python's
[callback](https://github.com/python/cpython/blob/v3.13.18/Modules/_ssl.c) passes every failure on, so the gateway
cannot be attacked with it, as far as the code shows. Today's image has the same flaw in Debian's OpenSSL. There the
scan only lists it, because Debian names no version with a fix.

## What risks remain with it
- **The publisher decides when a fix is built.** With Debian that is so as well, and Debian leaves out more.
- **The signed statement says who built a file, and from what.** It does not say that the build could be repeated with
  the same result. The files are built on the publisher's own machines.
- **It is another supplier.** Astral has [maintained the project](https://astral.sh/blog/python-build-standalone) since
  the end of 2024, and in March 2026 OpenAI [announced](https://openai.com/index/openai-to-acquire-astral) that it
  would buy Astral. `uv` is theirs as well, so our images are built with their tools already.
- **A flaw is found when one of the two sources names it with its versions.** For five small parts (mpdecimal, libuuid,
  HACL\*, libb2 and mimalloc) no flaw is known that the look-up could be tried with.
- **The next release is linked differently.** Since 2026-12-16 the recipe brings OpenSSL as a library of its own. What is
  taken out and what is listed has to be looked at again then. A release with other contents fails the build, so this
  cannot be missed.
- **Only the AMD64 image is scanned.** Both have the same versions, or the program that writes the list stops.
- **GitHub's ARM64 machines are free for public repositories.** In a private one these jobs cost money.

## If it is declined
Nothing breaks. Each new severe finding in Debian's Python has to be read when the scan lists it, and
[vulnerability-review.md](../vulnerability-review.md) kept up to date. The branch stays as the way out for the day one
of them matters.
