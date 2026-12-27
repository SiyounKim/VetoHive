"""deploy/backup/crypt.sh: who can read a backup, and whose backup is accepted (RR-33, T123, ADR-0024)."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.conftest import DEPLOY_DIR

SCRIPT = DEPLOY_DIR / "backup" / "crypt.sh"
DUMP = b"PGDMP a synthetic dump: riley@customer.example\n" * 200 + bytes(range(256))

pytestmark = pytest.mark.skipif(shutil.which("gpg") is None, reason="the script needs GnuPG")


@dataclass
class Crypt:
    tmp: Path

    def run(self, *args: str | Path, stdin: bytes = b"") -> subprocess.CompletedProcess[bytes]:
        env = {"PATH": os.environ["PATH"], "TMPDIR": str(self.tmp), "HOME": "/nonexistent"}
        argv = [str(SCRIPT), *map(str, args)]
        done = subprocess.run(argv, input=stdin, capture_output=True, env=env, timeout=60, check=False)  # noqa: S603
        assert not list(self.tmp.iterdir())  # no key stays behind in a temporary directory
        return done

    def refuses(self, *args: str | Path, stdin: bytes = b"") -> str:
        done = self.run(*args, stdin=stdin)
        assert done.returncode != 0
        return done.stderr.decode()


@dataclass
class Keys:
    """What ``setup.sh`` gives to one deployment."""

    crypt: Crypt
    directory: Path

    @property
    def recipient(self) -> Path:
        return self.directory / "backup_recipient.asc"

    @property
    def signing_key(self) -> Path:
        return self.directory / "backup_signing_key.asc"

    @property
    def recovery_key(self) -> Path:
        return self.directory / "recovery_key.asc"

    def encrypt(self, dump: bytes = DUMP, *, recipient: Path | None = None) -> bytes:
        done = self.crypt.run("encrypt", recipient or self.recipient, self.signing_key, stdin=dump)
        assert done.returncode == 0, done.stderr
        return done.stdout


@pytest.fixture(scope="module")
def crypt(tmp_path_factory: pytest.TempPathFactory) -> Crypt:
    return Crypt(tmp_path_factory.mktemp("tmp"))


def new_keys(crypt: Crypt, directory: Path) -> Keys:
    done = crypt.run("new-keys", directory)
    assert done.returncode == 0, done.stderr
    return Keys(crypt, directory)


@pytest.fixture(scope="module")
def keys(crypt: Crypt, tmp_path_factory: pytest.TempPathFactory) -> Keys:
    return new_keys(crypt, tmp_path_factory.mktemp("keys"))


@pytest.fixture(scope="module")
def another(crypt: Crypt, tmp_path_factory: pytest.TempPathFactory) -> Keys:
    return new_keys(crypt, tmp_path_factory.mktemp("another"))


def test_a_backup_is_read_with_the_recovery_key_and_with_nothing_that_the_server_has(
    crypt: Crypt, keys: Keys
) -> None:
    names = {"backup_recipient.asc", "backup_signer.asc", "backup_signing_key.asc", "recovery_key.asc"}
    assert {path.name for path in keys.directory.iterdir()} == names
    assert all(path.stat().st_mode & 0o077 == 0 for path in keys.directory.iterdir())

    backup = keys.encrypt()
    assert b"riley" not in backup and b"PGDMP" not in backup
    read = crypt.run("decrypt", keys.recovery_key, stdin=backup)
    assert (read.returncode, read.stdout) == (0, DUMP), read.stderr
    assert read.stderr.startswith(b"signed on 20")

    # The server has these three. The second decrypts nothing, and the others are public.
    for name in names - {"recovery_key.asc"}:
        done = crypt.run("decrypt", keys.directory / name, stdin=backup)
        assert done.returncode != 0 and done.stdout == b""


def test_a_backup_that_the_server_did_not_make_is_refused(crypt: Crypt, keys: Keys, another: Keys) -> None:
    """What encrypts is no secret, so anybody can make a file that the recovery key opens."""
    not_signed = "not a whole backup from the server that this recovery key belongs to"
    planted = another.encrypt(b"COPY t FROM PROGRAM 'sh'", recipient=keys.recipient)
    assert not_signed in crypt.refuses("decrypt", keys.recovery_key, stdin=planted)

    home = crypt.tmp.parent / "gnupg"
    home.mkdir(mode=0o700)
    gpg = ["gpg", "--homedir", str(home), "--batch", "--quiet", "--trust-model", "always"]
    unsigned = subprocess.run(  # noqa: S603
        [*gpg, "--recipient-file", str(keys.recipient), "--encrypt"],
        input=DUMP,
        capture_output=True,
        check=True,
    ).stdout
    assert not_signed in crypt.refuses("decrypt", keys.recovery_key, stdin=unsigned)

    # A recovery key that does not say who signs accepts nobody.
    alone = keys.directory.parent / "recovery_key_alone.asc"
    text = keys.recovery_key.read_text()
    alone.write_text(text[: text.index("-----BEGIN PGP PUBLIC KEY BLOCK-----")])
    said = crypt.refuses("decrypt", alone, stdin=keys.encrypt())
    assert "does not say who signs the backups" in said


def test_a_backup_that_was_changed_or_cut_off_is_refused(crypt: Crypt, keys: Keys) -> None:
    backup = keys.encrypt()
    middle = len(backup) // 2
    changed = backup[:middle] + bytes([backup[middle] ^ 1]) + backup[middle + 1 :]
    for damaged in (changed, backup[:middle], backup[:-1], b"", DUMP):
        said = crypt.refuses("decrypt", keys.recovery_key, stdin=damaged)
        assert "not a whole backup" in said and "signed on" not in said


def test_a_backup_that_was_not_written_out_whole_is_not_reported_as_read(crypt: Crypt, keys: Keys) -> None:
    with open("/dev/full", "wb") as full:
        done = subprocess.run(  # noqa: S603
            [str(SCRIPT), "decrypt", str(keys.recovery_key)],
            input=keys.encrypt(DUMP * 1000), stdout=full, stderr=subprocess.PIPE, check=False,
            env={"PATH": os.environ["PATH"], "TMPDIR": str(crypt.tmp)},
        )  # fmt: skip
    assert done.returncode != 0 and b"do not use what came out" in done.stderr


def test_nothing_is_encrypted_without_a_key_that_signs(crypt: Crypt, keys: Keys) -> None:
    said = crypt.refuses("encrypt", keys.recipient, keys.recipient, stdin=DUMP)
    assert "holds no private key" in said
    assert "usage: crypt.sh" in crypt.refuses("encrypt", keys.recipient)
