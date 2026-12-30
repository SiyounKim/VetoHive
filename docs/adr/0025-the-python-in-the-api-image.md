# ADR-0025: The Python in the API image

**Status:** Proposed, waits for the owner's decision · **Date:** 2026-12-28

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
| **C. A prebuilt Python on distroless** | Current Python from `python-build-standalone`, on the distroless image without Python | **9** | Nobody yet |
| D. The official image's Python, copied onto distroless | Current Python and five Debian libraries, copied file by file | Not measured. About 17: the 9 of C and SQLite's 8 | Dependabot |

## Proposal
**C**, tried on the branch `claude/python-upstream` (`eeff001`).

- **It is what we already test on.** `python-build-standalone` makes the builds that `uv` installs. All tests and
  every published speed measurement ran on them.
- **It is current:** Python 3.13.18 with OpenSSL 3.5.10, SQLite 3.55.0 and Expat 2.11.0.
- **It leaves less in the image.** No Kerberos, ncurses or util-linux. pip, Tk and the parts for the terminal are
  left out as well. The image is 238 MB, against 218 MB now.

What CI showed on that branch: both images build, the scan finds 1 critical and 8 high, all in glibc, GCC's libraries
and OpenSSL's Debian package, the whole deployment passes its end-to-end test (demo, network checks, alerts, 36
browser tests), and so does the cycle of backup, restore, update and going back.

## What it costs
- **The scan does not see inside.** OpenSSL, SQLite, Expat, zlib, xz, bzip2, libffi and mpdecimal are part of the
  program. The scanner recognises the version of Python and not theirs. So the 9 are not all: six more severe flaws
  are known in these versions, which are the newest there are (three in Expat, two in SQLite, one in OpenSSL). They
  cannot be reached, for the reasons given in the review. Remedy: a list of these libraries that is scanned with
  the image. Not tried yet.
- **Nobody proposes updates.** Dependabot does not follow the files of a release. Remedy: the weekly job compares the
  pin with the newest release and fails when it is behind, as it does for images.
- **It is another supplier.** Astral has [maintained the project](https://astral.sh/blog/python-build-standalone) since
  the end of 2024, and in March 2026 OpenAI [announced](https://openai.com/index/openai-to-acquire-astral) that it
  would buy Astral. `uv` is theirs as well, so our images are built with their tools already. The project is open
  source (MPL-2.0), and its releases have checksums and signed statements of how they were built. The checksum is
  pinned. The statement was not checked in this trial.
- **More licences to pass on:** those of the libraries inside. All but one are permissive. Berkeley DB, behind the module
  `_dbm`, is under the Sleepycat licence, which wants the source of whatever uses it to be open as well. That module
  has to be taken out of the image, and the prototype still has it. (Corrected on 2026-12-30: this record said that
  all were permissive.)
- **arm64 was not built.** The archive for it has the same layout.

If this supplier is not wanted, **D** is the better way: the scan sees everything, and Dependabot proposes the
updates. Its price is a build step that copies single libraries together with their package records, and Debian's
older SQLite.

## Before it is merged
1. The list of the libraries inside, and the scan of it.
2. The weekly check for new releases.
3. The same version in CI's tests as in the image.
4. The licence texts, in the image and in [dependencies.md](../dependencies.md).
5. An arm64 build.

## If it is declined
Nothing breaks. Each new severe finding in Debian's Python has to be read when the scan lists it, and
[vulnerability-review.md](../vulnerability-review.md) kept up to date. The branch stays as the way out for the day one
of them matters.
