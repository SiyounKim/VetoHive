"""docs/financial-authority.md: its example runs as it is printed there, and the gateway accepts what it says."""

from __future__ import annotations

import contextlib
import io
import json
import re
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from honeybee.records import NONCE_HEADER, Asked, Kind, UnverifiedRecordError
from honeybee.records.authority import ALLOWED, FinancialAuthorities, FinancialAuthority, StatedAuthorization
from tests.conftest import BACKEND_DIR

GUIDE = (BACKEND_DIR.parent / "docs" / "financial-authority.md").read_text(encoding="utf-8")
AUTHORITY, PUBLIC_KEY = re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL)
ADAPTER = FinancialAuthorities()
NONCE = "3q2-7wABJmN1mTq0Yy6d0b0lK5x5rG1s"


@pytest.fixture
def example(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """The authority of the guide, running, and the public key as the guide's second program prints it."""
    monkeypatch.chdir(tmp_path)
    key = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    Path("finance.pem").write_bytes(key)
    Path("reader-token").write_text("a-reader\n", encoding="utf-8")
    there: dict[str, Any] = {"__name__": "guide"}
    exec(compile(AUTHORITY, "financial-authority.md", "exec"), there)  # noqa: S102 - our own document
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        exec(compile(PUBLIC_KEY, "financial-authority.md", "exec"), {})  # noqa: S102 - our own document
    there["Authority"].log_message = lambda *args: None
    server = there["ThreadingHTTPServer"](("127.0.0.1", 0), there["Authority"])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield there | {"port": server.server_address[1], "public": json.loads(printed.getvalue())}
    server.shutdown()
    server.server_close()


def test_the_example_answers_what_the_gateway_asks(example: dict[str, Any]) -> None:
    source = FinancialAuthority(
        provider="authority",
        id="payment_id",
        url="https://finance.example.com/v1/refund-authorizations/{id}",
        auth={"type": "bearer", "secret": "finance-read"},
        issuer=example["ISSUER"],
        audience=example["AUDIENCE"],
        keys=[example["public"]],
    )

    def ask(payment: str, **headers: str) -> httpx.Response:
        request = ADAPTER.request(source, payment)
        url = request.url.replace("https://finance.example.com", f"http://127.0.0.1:{example['port']}")
        given = {**request.headers, "Authorization": "Bearer a-reader", NONCE_HEADER: NONCE} | headers
        return httpx.get(url, headers=given, trust_env=False, timeout=5)

    asked = Asked(NONCE, int(time.time()))
    for payment, status in (("pi_3Qx", "approved"), ("pi_other", None)):
        answer = ask(payment)
        assert answer.status_code == 200 and answer.headers["Date"]
        said, proof = ADAPTER.opened(source, answer.json(), asked)
        record = ADAPTER.read(source, payment, said, Kind.AUTHORIZATION)
        assert record.values.get("status") == status and record.values["found"] is (status is not None)
        assert proof["key"] == example["KEY_ID"]
    answer = ask("pi_3Qx", **{NONCE_HEADER: "the-question-of-somebody-else"})
    with pytest.raises(UnverifiedRecordError, match="another question"):
        ADAPTER.opened(source, answer.json(), asked)
    assert ask("pi_3Qx", Authorization="Bearer somebody").status_code == 401
    assert ask("pi_3Qx", **{NONCE_HEADER: "short"}).status_code == 400


def test_the_guide_names_every_part_of_a_statement() -> None:
    claims, authorization = re.findall(r"^\| (?:Claim|Field) \|.*?\n\n", GUIDE, re.DOTALL | re.MULTILINE)

    def named(table: str) -> set[str]:
        rows = table.strip().splitlines()[2:]
        return {name for row in rows for name in re.findall(r"`([a-z_.]+)`", row.split("|")[1])}

    assert named(claims) == ALLOWED | {"payment", "authorization"}
    known = set(StatedAuthorization.model_fields) - {"constraints"} | {"constraints.uses"}
    assert named(authorization) == known
