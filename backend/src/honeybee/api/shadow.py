"""Shadow evaluations of a company's past refunds (``/v1/admin/shadow``, ADR-0028).

Nothing here asks, sends or executes anything: :mod:`honeybee.shadow` gets the lines of a request and a
policy. What is kept has no name in it. Names of payments and customers have to be numbers before they are
sent here: the console replaces them in the browser, and this refuses any others. So the company's file never
leaves its machine, and nobody can find a customer in our database, our backups or our logs.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee import __version__
from honeybee.api.auth import limit
from honeybee.api.definitions import audit, chosen_policy, iso, problems_of
from honeybee.api.deps import get_services, require
from honeybee.api.errors import ApiError
from honeybee.api.gateway import read_body_limited
from honeybee.auth.users import UserPrincipal
from honeybee.db.models import ShadowStudy, Tenant, TenantRetention
from honeybee.retention import RetentionWindows
from honeybee.shadow import Result, Study, catalogue, evaluate, example, files, line_views, report
from honeybee.shadow.lines import BY_NAME, COLUMNS
from honeybee.shadow.verdicts import WHY

router = APIRouter(prefix="/v1/admin/shadow", tags=["shadow"])

MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_LINES = 5_000
MAX_NUMBER = 10_000_000  # of a line
MAX_STUDIES = 50

Cell = Annotated[str, Field(max_length=200)] | StrictBool | StrictInt | StrictFloat | None


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NewStudy(_In):
    """A table: which column of ours each cell is, and a line for each refund, which begins with its number in
    the company's own file."""

    study: Study
    columns: list[str] = Field(min_length=1, max_length=len(COLUMNS))
    lines: list[list[Cell]] = Field(min_length=1, max_length=MAX_LINES)


def _rows(given: NewStudy) -> list[tuple[int, Mapping[str, Any]]]:
    unknown = [name for name in given.columns if name not in BY_NAME]
    if unknown or len(set(given.columns)) != len(given.columns):
        wrong = (
            f"{unknown[0][:64]!r} is no column that is known here" if unknown else "A column is there twice"
        )
        raise ApiError(422, "validation_error", wrong)
    names = [name for name in given.columns if BY_NAME[name].names is not None]
    rows: dict[int, Mapping[str, Any]] = {}
    for place, (number, *cells) in enumerate((line or [None] for line in given.lines), start=1):
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= MAX_NUMBER:
            raise ApiError(422, "validation_error", f"The {place}. line does not begin with its number")
        if number in rows or len(cells) != len(given.columns):
            wrong = "is there twice" if number in rows else "has not one cell for each column"
            raise ApiError(422, "validation_error", f"Line {number} {wrong}")
        said = dict(zip(given.columns, cells, strict=True))
        for name in names:
            if said[name] is not None and (isinstance(said[name], bool) or not isinstance(said[name], int)):
                raise ApiError(
                    422,
                    "names_not_replaced",
                    f"Line {number}, {name}: replace the names of payments and customers by numbers before "
                    "you send them. Nobody here needs them",
                )
        rows[number] = said
    return list(rows.items())


async def _window(tx: AsyncSession, tenant_id: uuid.UUID) -> timedelta:
    return timedelta(days=RetentionWindows.of(await tx.get(TenantRetention, tenant_id)).days("shadow"))


def _view(row: Any, window: timedelta) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "name": row.name,
        "created_at": iso(row.created_at),
        "created_by": row.created_by,
        "expires_at": iso(row.created_at + window),
        "report": row.report,
    }


async def _find(tx: AsyncSession, p: UserPrincipal, study_id: uuid.UUID, now: datetime) -> ShadowStudy:
    """One that is still to be kept: past its time it is gone, whenever ``honeybee prune`` runs."""
    row = await tx.get(ShadowStudy, study_id)
    if row is None or row.created_at + await _window(tx, p.tenant_id) <= now:
        raise ApiError(404, "not_found", "There is no such evaluation")
    return row


@router.get("/fields")
async def fields(_: UserPrincipal = Depends(require("shadow:read"))) -> dict[str, Any]:
    """What an export can say about a refund, what you state with it, and the stages it is tried at."""
    return {**catalogue(), "max_lines": MAX_LINES, "why": WHY, "verdicts": files.TITLES}


@router.get("/example")
async def made_up(_: UserPrincipal = Depends(require("shadow:read"))) -> dict[str, Any]:
    """Made-up refunds to try it with: a file, and how to read it."""
    return {"csv": example.as_csv(), "map": example.MAP}


@router.get("/studies")
async def studies(request: Request, p: UserPrincipal = Depends(require("shadow:read"))) -> dict[str, Any]:
    """The evaluations that are still kept, the newest first."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        window = await _window(tx, p.tenant_id)
        found = await tx.execute(
            select(
                ShadowStudy.id,
                ShadowStudy.name,
                ShadowStudy.created_at,
                ShadowStudy.created_by,
                ShadowStudy.report,
            )
            .where(ShadowStudy.created_at > services.clock.now() - window)
            .order_by(ShadowStudy.created_at.desc())
        )
        return {"studies": [_view(row, window) for row in found]}


@router.post("/studies", status_code=201)
async def new_study(request: Request, p: UserPrincipal = Depends(require("shadow:write"))) -> dict[str, Any]:
    """What your policy, with the ready-made workflow in it, would have decided on these refunds. Nothing is
    asked, sent or executed."""
    services = get_services(request)
    await limit(services, ((f"shadow:tenant:{p.tenant_id}", 10),), "Too many evaluations at once")
    try:  # read here, so that nobody without a session can have this much read
        body = NewStudy.model_validate_json(await read_body_limited(request, MAX_BODY_BYTES))
    except ValidationError as exc:
        raise ApiError(422, "validation_error", "Not a valid evaluation", details=problems_of(exc)) from exc
    rows = _rows(body)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        base = await chosen_policy(services, tx, p, document=None, version=None)
    # One at a time, and off the event loop: others have to be answered as well.
    async with request.app.state.shadow_evaluation:
        found, said, lines = await asyncio.to_thread(_evaluated, body.study, rows, base.document)
    if not found.judged:
        raise ApiError(
            422, "nothing_readable", "No line could be read", details=said["input"]["problems"][:20]
        )
    row = ShadowStudy(
        id=uuid.uuid4(),
        tenant_id=p.tenant_id,
        name=body.study.name,
        created_at=services.clock.now(),
        created_by=p.actor_id,
        study=body.study.model_dump(mode="json"),
        report=said,
        lines=lines,
    )
    async with services.db.tenant_tx(p.tenant_id) as tx:
        await tx.get(Tenant, p.tenant_id, with_for_update=True)  # so that two cannot both be the last one
        window = await _window(tx, p.tenant_id)
        kept = ShadowStudy.created_at > services.clock.now() - window
        if (await tx.scalar(select(func.count()).select_from(ShadowStudy).where(kept)) or 0) >= MAX_STUDIES:
            raise ApiError(409, "too_many_studies", f"{MAX_STUDIES} evaluations are kept: delete one first")
        tx.add(row)
        await audit(services, tx, p, "shadow.evaluate", target_type="shadow_study", target_id=str(row.id),
                    details=_said_in_audit(said))  # fmt: skip
        return _view(row, window)


def _evaluated(study: Study, rows: Sequence[tuple[int, Mapping[str, Any]]], base: Any) -> Any:
    found: Result = evaluate(study, rows, base)
    return found, report(found), line_views(found)


def _said_in_audit(said: Mapping[str, Any]) -> dict[str, Any]:
    given = said["input"]
    return {
        "lines": given["lines"],
        "read": given["read"],
        "input_sha256": given["sha256"],
        "results_sha256": said["results_sha256"],
    }


@router.get("/studies/{study_id}")
async def one_study(
    study_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("shadow:read"))
) -> dict[str, Any]:
    """The report of one evaluation."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        row = await _find(tx, p, study_id, services.clock.now())
        return {**_view(row, await _window(tx, p.tenant_id)), "study": row.study}


_TYPES = {"html": "text/html; charset=utf-8", "csv": "text/csv; charset=utf-8", "json": "application/json"}


@router.get("/studies/{study_id}/export")
async def export(
    study_id: uuid.UUID,
    request: Request,
    format: Literal["html", "csv", "json"] = "html",
    p: UserPrincipal = Depends(require("shadow:read")),
) -> Response:
    """The report as a page, every line as a table, or both as JSON. Taking it out is on record."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        row = await _find(tx, p, study_id, services.clock.now())
        await audit(services, tx, p, "shadow.export", target_type="shadow_study", target_id=str(row.id),
                    details={"format": format, "results_sha256": row.report["results_sha256"]})  # fmt: skip
        if format == "html":
            made = row.created_at.strftime("%Y-%m-%d %H:%M UTC")
            content = files.as_html(row.report, made_at=made, version=f"Honeybee {__version__}")
        else:
            content = (files.as_csv if format == "csv" else files.as_json)(row.report, row.lines)
    return Response(
        content,
        media_type=_TYPES[format],
        # A file to keep, never a page of ours: it is not to be shown in the console's own place.
        headers={"Content-Disposition": f'attachment; filename="shadow-{str(study_id)[:8]}.{format}"'},
    )


@router.delete("/studies/{study_id}")
async def remove(
    study_id: uuid.UUID, request: Request, p: UserPrincipal = Depends(require("shadow:write"))
) -> dict[str, Any]:
    """Delete an evaluation at once, with all its lines."""
    services = get_services(request)
    async with services.db.tenant_tx(p.tenant_id) as tx:
        row = await _find(tx, p, study_id, services.clock.now())
        await tx.delete(row)
        await audit(services, tx, p, "shadow.delete", target_type="shadow_study", target_id=str(study_id),
                    details=_said_in_audit(row.report))  # fmt: skip
    return {"deleted": True}
