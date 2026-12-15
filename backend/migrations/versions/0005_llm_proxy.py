"""LLM proxy bookkeeping: decision record, budget reservation, outcome.

Rows are written before the provider is called (decision and reserved budget) and completed
afterwards. Prompts and completions are never stored, only SHA-256 digests.

Revision ID: 0005
Revises: 0004
"""

from __future__ import annotations

import os
import re
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OUTCOMES = ("pending", "completed", "quarantined", "failed", "denied", "blocked", "budget_exceeded")
APP_ROLE = os.environ.get("HONEYBEE_DB_APP_ROLE", "honeybee_app")
if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", APP_ROLE):
    raise ValueError(f"invalid database role name: {APP_ROLE!r}")


def upgrade() -> None:
    op.add_column("llm_requests", sa.Column("api_key_id", sa.String(32), nullable=True))
    op.add_column("llm_requests", sa.Column("max_tokens", sa.Integer(), nullable=False, server_default="0"))
    op.add_column(
        "llm_requests", sa.Column("reserved_tokens", sa.Integer(), nullable=False, server_default="0")
    )
    op.add_column(
        "llm_requests",
        sa.Column("reason_codes", postgresql.ARRAY(sa.Text()), nullable=False, server_default="{}"),
    )
    op.add_column(
        "llm_requests", sa.Column("risk_level", sa.String(16), nullable=False, server_default="info")
    )
    op.add_column("llm_requests", sa.Column("finish_reason", sa.String(32), nullable=True))
    op.add_column("llm_requests", sa.Column("error_code", sa.String(64), nullable=True))
    op.add_column("llm_requests", sa.Column("completion_sha256", sa.String(64), nullable=True))
    op.add_column("llm_requests", sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True))
    # Stable order for pagination (timestamps can tie).
    op.add_column(
        "llm_requests", sa.Column("seq", sa.BigInteger(), sa.Identity(always=False), nullable=False)
    )
    op.create_unique_constraint(op.f("uq_llm_requests_seq"), "llm_requests", ["seq"])
    # 0002 granted sequences that existed then; this identity sequence is new.
    op.execute(
        f"GRANT USAGE, SELECT ON SEQUENCE {_sequence_name()} TO {APP_ROLE}"  # validated identifiers
    )
    quoted = ", ".join(f"'{v}'" for v in OUTCOMES)
    op.create_check_constraint(op.f("ck_llm_requests_outcome"), "llm_requests", f"outcome IN ({quoted})")
    op.create_index("ix_llm_requests_agent_created", "llm_requests", ["agent_id", "created_at"])


def _sequence_name() -> str:
    name = op.get_bind().execute(sa.text("SELECT pg_get_serial_sequence('llm_requests', 'seq')")).scalar_one()
    if not re.fullmatch(r"[a-z_][a-z0-9_.]{0,126}", str(name)):
        raise ValueError(f"unexpected sequence name {name!r}")
    return str(name)


def downgrade() -> None:
    op.drop_constraint(op.f("uq_llm_requests_seq"), "llm_requests", type_="unique")
    op.drop_column("llm_requests", "seq")
    op.drop_index("ix_llm_requests_agent_created", table_name="llm_requests")
    op.drop_constraint(op.f("ck_llm_requests_outcome"), "llm_requests", type_="check")
    for column in (
        "completed_at",
        "completion_sha256",
        "error_code",
        "finish_reason",
        "risk_level",
        "reason_codes",
        "reserved_tokens",
        "max_tokens",
        "api_key_id",
    ):
        op.drop_column("llm_requests", column)
