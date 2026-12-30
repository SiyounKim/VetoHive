"""A synthetic financial authority for tests: its settings in a tool, and statements that it signs."""

from __future__ import annotations

from typing import Any

from honeybee_demo.authority import AUDIENCE, FINANCE_HOST, ISSUER, STATEMENT_PATH, Signer

FINANCE = Signer(key=b"synthetic key of the authority..")  # the same in every run
SECRET = "finance-read"


def source(signer: Signer = FINANCE, **changes: Any) -> dict[str, Any]:
    """The source ``authorization`` of a tool."""
    return {
        "provider": "authority",
        "id": "payment_id",
        "url": f"https://{FINANCE_HOST}{STATEMENT_PATH}{{id}}",
        "auth": {"type": "bearer", "secret": SECRET},
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "keys": [signer.public()],
    } | changes
