"""``honeybee shadow``: the evaluation on the company's own machine (ADR-0028).

It needs no database, no credential and no setting, and nothing of the export leaves the machine. After
:func:`nothing_leaves` this process can neither open a connection nor start another program. That holds
against a mistake in this code. Whoever wants it to hold against the code itself runs it where there is no
network: ``docker run --network none``.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from honeybee import __version__
from honeybee.policy.document import DEFAULT_POLICY, PolicyDocument
from honeybee.shadow import example, files
from honeybee.shadow.lines import BY_NAME, COLUMNS, Study
from honeybee.shadow.summary import line_views, report
from honeybee.shadow.verdicts import VERDICTS, evaluate

MAX_LINES = 200_000
DELIMITERS = ",;\t|"
_OUTSIDE = (
    "socket.", "subprocess.", "os.exec", "os.fork", "os.posix_spawn", "os.spawn", "os.startfile", "os.system",
    "pty.spawn",
)  # fmt: skip


class ShadowError(Exception):
    """What a person has to put right."""


class Map(BaseModel):
    """How a company's file is to be read, and what it decides about its refunds."""

    model_config = ConfigDict(extra="forbid")

    study: Study
    columns: dict[str, str] = Field(
        description="What an export can say, and the column of yours that says it"
    )

    @field_validator("columns")
    @classmethod
    def _v_columns(cls, v: dict[str, str]) -> dict[str, str]:
        unknown = sorted(set(v) - set(BY_NAME))
        if unknown:
            raise ValueError(f"{', '.join(unknown)[:200]}: not known here (see honeybee shadow --fields)")
        return v


def nothing_leaves() -> None:
    def refuse(event: str, _: tuple[Any, ...]) -> None:
        if event.startswith(_OUTSIDE):
            raise PermissionError(f"the shadow evaluation does not do that: {event}")

    sys.addaudithook(refuse)


def text_of(raw: bytes) -> str:
    """Spreadsheets save as UTF-8, or as Windows has done it for ever."""
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def delimiter_of(text: str) -> str:
    """The one that the first line has most of, outside quotes."""
    first = "".join(part for n, part in enumerate(text.partition("\n")[0].split('"')) if n % 2 == 0)
    return max(DELIMITERS, key=first.count)


def rows_of(text: str, columns: Mapping[str, str]) -> Iterator[tuple[int, dict[str, str]]]:
    """Each line's number, as a spreadsheet shows it, and the cells that are needed. The others are dropped
    here."""
    table = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter_of(text))
    header = [cell.strip() for cell in next(table, [])]
    for name, title in columns.items():
        if header.count(title.strip()) != 1:
            found = "twice" if title.strip() in header else "nowhere"
            raise ShadowError(f"the column {title!r}, for {name}, is {found} in the first line of the file")
    places = {name: header.index(title.strip()) for name, title in columns.items()}
    try:
        for number, cells in enumerate(table, start=2):
            if number > MAX_LINES + 1:
                raise ShadowError(f"more than {MAX_LINES:,} lines: split the file")
            if any(cell.strip() for cell in cells):
                yield number, {name: cells[at] for name, at in places.items() if at < len(cells)}
    except csv.Error as exc:  # a quote that never ends makes one cell of all that follows
        raise ShadowError(f"near line {table.line_num}: {exc}") from exc


def _json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ShadowError(f"{path}: {exc}") from exc


def _checked[T: BaseModel](model: type[T], path: Path) -> T:
    try:
        return model.model_validate(_json(path))
    except ValidationError as exc:
        wrong = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:10])
        raise ShadowError(f"{path}: {wrong}") from exc


def _write(directory: Path, contents: Mapping[str, str]) -> list[Path]:
    """New files, for whoever made them to read. One that is there may be a report that somebody has kept."""
    paths = {directory / name: text for name, text in contents.items()}
    there = [str(path) for path in paths if path.exists()]
    if there:
        raise ShadowError(f"{', '.join(there)}: there already, and nothing is overwritten")
    directory.mkdir(parents=True, exist_ok=True)
    for path, text in paths.items():
        there_alone = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with open(there_alone, "w", encoding="utf-8", newline="") as f:
            f.write(text)
    return list(paths)


def write_example(directory: Path) -> list[Path]:
    given = json.dumps(example.MAP, indent=2) + "\n"
    return _write(directory, {"refunds.csv": example.as_csv(), "map.json": given})


def fields() -> str:
    rows = []
    for column in COLUMNS:
        words = f" ({', '.join(column.words)})" if column.words else ""
        needed = " Required." if column.required else ""
        rows.append(f"{column.name:32}{column.about}{words}.{needed}")
    return "\n".join(rows)


def run(export: Path, given: Path, out: Path, policy: Path | None) -> str:
    """Writes the report and says what is in it, in a few lines."""
    how = _checked(Map, given)
    base = DEFAULT_POLICY if policy is None else _checked(PolicyDocument, policy)
    result = evaluate(how.study, rows_of(text_of(export.read_bytes()), how.columns), base)
    if not result.judged:
        first = "".join(f"; line {p.line}, {p.column}: {p.why}" for p in result.problems[:3])
        raise ShadowError(f"no line of {export} could be read{first}")
    found, lines = report(result), line_views(result)
    written = _write(
        out,
        {
            "report.html": files.as_html(found, version=f"Honeybee {__version__}"),
            "report.json": files.as_json(found, lines),
            "lines.csv": files.as_csv(found, lines),
        },
    )
    said = [f"{found['input']['read']:,} of {found['input']['lines']:,} lines read"]
    for stage in found["stages"]:
        parts = (f"{files.TITLES[v].lower()} {stage['verdicts'][v]['lines']:,}" for v in VERDICTS)
        said.append(f"{stage['title']}: {', '.join(parts)}")
    said.append(f"verdicts {found['results_sha256']}")
    return "\n".join([*said, *(str(path) for path in written)])
