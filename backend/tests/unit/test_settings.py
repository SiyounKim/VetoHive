"""Settings that would do harm without a word are refused, and what is refused is not repeated."""

from __future__ import annotations

import base64
import secrets

import pytest
from pydantic import SecretStr, ValidationError

from honeybee.config import JobSettings, Settings, audit_key_ring, parse_key_ring
from honeybee.rollback import of_settings
from tests.conftest import TEST_DB_OWNER_URL

A, B = "a" * 40, "b" * 40


@pytest.mark.parametrize(
    ("text", "ring"),
    [
        (A, {1: A}),
        (f"{A},{B}", {1: f"{A},{B}"}),  # as it has always been read
        (f"1:{A}", {1: A}),
        (f"1:{A},2:{B}", {1: A, 2: B}),
        (f" 2:{B} , 1:{A} ", {1: A, 2: B}),
        (f"7:{A}", {7: A}),
        (f"1:12:{A}", {1: f"12:{A}"}),  # a key that looks like a version, once it is named
    ],
)
def test_the_versions_of_the_audit_key(text: str, ring: dict[int, str]) -> None:
    assert audit_key_ring(SecretStr(text)) == {version: key.encode() for version, key in ring.items()}


@pytest.mark.parametrize(
    "text",
    [f"1:{A},{B}", f"{A},2:{B}", f"1:{A},1:{B}", f"1:{A},2:{A}", f"1:{A},2:", f"1:{A},", f"0:{B},1:{A}"],
    ids=["one unnamed", "the first unnamed", "one twice", "the same key", "no key", "nothing", "version 0"],
)
def test_a_slip_in_the_audit_key_never_makes_one_key_of_it(text: str) -> None:
    """A trail that has been written with a wrong key cannot be repaired."""
    with pytest.raises(ValueError, match="each is named once and is a key of its own"):
        audit_key_ring(SecretStr(text))
    for settings in (Settings, JobSettings):  # and no process starts with it, in development as well
        with pytest.raises(ValidationError, match="each is named once and is a key of its own"):
            settings(env="development", audit_hmac_key=text, database_owner_url=TEST_DB_OWNER_URL)


def test_every_version_of_the_audit_key_has_to_be_a_strong_one() -> None:
    weak = f"1:{A},2:short"
    for settings in (Settings, JobSettings):
        with pytest.raises(ValidationError, match="audit_hmac_key must be a unique secret of at least 32"):
            settings(env="production", audit_hmac_key=weak, database_owner_url=TEST_DB_OWNER_URL)
    fine = JobSettings(env="production", audit_hmac_key=f"1:{A},2:{B}", database_owner_url=TEST_DB_OWNER_URL)
    assert set(audit_key_ring(fine.audit_hmac_key)) == {1, 2}


@pytest.mark.parametrize("settings", [Settings, JobSettings])
def test_what_is_refused_is_not_repeated(
    settings: type[Settings] | type[JobSettings], monkeypatch: pytest.MonkeyPatch
) -> None:
    """This goes to a log. Pydantic would show the end of whatever is set last, which is one of the keys."""
    given = {
        name: secrets.token_urlsafe(48)
        for name in ("HONEYBEE_API_KEY_PEPPER", "HONEYBEE_HONEYTOKEN_HMAC_KEY", "HONEYBEE_AUDIT_HMAC_KEY",
                     "HONEYBEE_METRICS_TOKEN", "HONEYBEE_ENCRYPTION_KEYS", "HONEYBEE_RECEIPT_SIGNING_KEY")
    }  # fmt: skip
    password = secrets.token_urlsafe(24)
    given["HONEYBEE_DATABASE_OWNER_URL"] = f"postgresql+asyncpg://owner:{password}@db.example/x?ssl=require"
    monkeypatch.setenv("HONEYBEE_ENV", "production")
    for name, value in given.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError) as refused:
        settings()
    said = str(refused.value)
    assert "1 validation error" in said and "input_value" not in said
    for value in (password, *given.values()):
        assert not any(value[i : i + 8] in said for i in range(len(value) - 7))


@pytest.mark.parametrize("version", ["", "one:", ":", "-1:", "1.0:"])
def test_an_encryption_key_without_its_version_is_not_repeated(version: str) -> None:
    key = base64.b64encode(secrets.token_bytes(32)).decode()
    with pytest.raises(ValueError, match="each is given as <version>:<base64 of 32 bytes>") as refused:
        parse_key_ring(version + key)
    assert key[:8] not in str(refused.value) and refused.value.__context__ is None
    assert parse_key_ring(f"1:{key}") == {1: base64.b64decode(key)}


def test_what_an_older_version_makes_of_the_settings() -> None:
    def said(to: str, key: str = A, **more: bool) -> list[str]:
        return [f["effect"] for f in of_settings(Settings(env="test", audit_hmac_key=key, **more), to)]

    # It would take the versions for one key.
    assert said("0020") == [] and said("0021", f"1:{A},2:{B}") == []
    assert said("0020", f"1:{A},2:{B}") == said("0015", f"1:{A}") == ["breaks"]
    # It has never heard that a key alone is not enough here.
    assert said("0021", static_keys_allowed=False) == []
    assert said("0020", static_keys_allowed=False) == ["opens"]
