"""Second factor for dashboard sign-in: TOTP (RR-7, ADR-0010).

* ``users``: the encrypted TOTP secret, when it was enabled, the last accepted time step, and
  the pending sign-in challenge (its SHA-256 and expiry) between password and code.
* ``user_sessions.mfa_verified``: the session passed the second factor.
* ``tenants.mfa_required``: every session must pass it before using the admin API.

The application role's existing grants on these tables cover the new columns.

Revision ID: 0007
Revises: 0006
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_secret_enc", sa.Text(), nullable=True))
    op.add_column("users", sa.Column("totp_enabled_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger(), nullable=True))
    op.add_column("users", sa.Column("mfa_challenge_hash", sa.String(64), nullable=True))
    op.add_column("users", sa.Column("mfa_challenge_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "user_sessions", sa.Column("mfa_verified", sa.Boolean(), server_default=sa.false(), nullable=False)
    )
    op.add_column("tenants", sa.Column("mfa_required", sa.Boolean(), server_default=sa.false(), nullable=False))


def downgrade() -> None:
    op.drop_column("tenants", "mfa_required")
    op.drop_column("user_sessions", "mfa_verified")
    for column in ("mfa_challenge_expires_at", "mfa_challenge_hash", "totp_last_step", "totp_enabled_at"):
        op.drop_column("users", column)
    op.drop_column("users", "totp_secret_enc")
