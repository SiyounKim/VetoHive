"""Jobs whose absence nobody notices: backups, deleting what is past its retention, and verifying the audit
trails (RR-33, RR-36, RR-43).

When one of them stops, nothing breaks, until the day somebody needs it. So each run that succeeded leaves a
row in ``maintenance_runs``, and every process with background tasks exports when the last one was
(``honeybee_maintenance_last_success_timestamp_seconds``, 0 for never). Alerts are made of that.

Whoever does the job writes the row: ``honeybee prune`` as the owner of the schema, which verifies the audit
trails as well, and ``deploy/backup/backup.sh`` as the role that makes backups. The role that serves requests
can only read them.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from honeybee.db.models import MAINTENANCE_TASKS, MaintenanceRun
from honeybee.db.session import Database
from honeybee.metrics import Metrics
from honeybee.worker import Worker

INTERVAL_SECONDS = 60.0
KEEP_RUNS = timedelta(days=400)


async def record_run(
    tx: AsyncSession, task: str, *, started_at: datetime, finished_at: datetime, details: dict[str, Any]
) -> None:
    """Put a finished run on record. Needs the owner of the schema."""
    tx.add(MaintenanceRun(task=task, started_at=started_at, finished_at=finished_at, details=details))
    await tx.flush()


async def forget_old_runs(tx: AsyncSession, now: datetime) -> None:
    await tx.execute(delete(MaintenanceRun).where(MaintenanceRun.finished_at < now - KEEP_RUNS))


async def last_success(tx: AsyncSession) -> dict[str, datetime | None]:
    """When each job last finished; None if it never did."""
    rows = await tx.execute(
        select(MaintenanceRun.task, func.max(MaintenanceRun.finished_at)).group_by(MaintenanceRun.task)
    )
    return dict.fromkeys(MAINTENANCE_TASKS) | dict(rows.all())


async def broken_trails(tx: AsyncSession) -> int:
    """How many audit trails were not whole when they were last looked at (:mod:`honeybee.trails`)."""
    newest = select(MaintenanceRun.details).where(MaintenanceRun.task == "audit")
    details = await tx.scalar(newest.order_by(MaintenanceRun.finished_at.desc()).limit(1))
    return int(details["broken"]) if details else 0


class MaintenanceWatch(Worker):
    """Exports when each job last succeeded, and how many audit trails were not whole."""

    def __init__(self, db: Database, metrics: Metrics, *, interval_seconds: float = INTERVAL_SECONDS) -> None:
        super().__init__("maintenance", metrics, interval_seconds=interval_seconds)
        self._db = db
        self._last = metrics.maintenance_last_success
        self._broken = metrics.audit_trails_broken

    async def run_pass(self) -> None:
        async with self._db.system_tx() as tx:
            finished = await last_success(tx)
            self._broken.set(await broken_trails(tx))
        for task, at in finished.items():
            self._last.labels(task).set(at.timestamp() if at is not None else 0)
