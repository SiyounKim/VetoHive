"""Argon2id password hashing for dashboard users, and the strength a new password needs.

A new password needs 12 characters and a zxcvbn score of 3 of 4 ("safely unguessable": an estimated
10^8 guesses or more). zxcvbn knows common passwords, words, names, dates, keyboard rows and the
usual substitutions, and works offline: no password, nor any part of its hash, leaves the process.
There are no rules on character classes, and a user's own password does not expire with age (NIST SP
800-63B).
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# OWASP-recommended Argon2id baseline (m=19 MiB, t=2, p=1) raised slightly.
_hasher = PasswordHasher(time_cost=3, memory_cost=19 * 1024, parallelism=1, hash_len=32, salt_len=16)

# Verified against unknown users so that "no such user" and "wrong password" take the same time.
_DUMMY_HASH = _hasher.hash("honeybee-timing-equalizer-not-a-real-password")

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024
MIN_SCORE = 3
# The estimate takes longer the longer the password, up to seconds for one written to be slow. A
# password whose first 32 characters are hard to guess is hard to guess.
ESTIMATED_LENGTH = 32
_estimating = threading.Lock()  # zxcvbn keeps the words of a call in a table of its module


class WeakPasswordError(ValueError):
    pass


def _words(context: Iterable[str]) -> list[str]:
    """From ``riley.rep@acme-retail.example``: riley.rep, acme-retail, and each word on its own."""
    words = {"honeybee"}
    for text in context:
        for separators in (r"[@\s]+", r"[@.\s]+", r"[\W_]+"):
            words.update(word for word in re.split(separators, text) if len(word) >= 3)
    return sorted(words)


def validate_password_strength(password: str, *, context: Iterable[str] = ()) -> None:
    """Refuses a new password that is too short or too easy to guess. ``context`` holds what someone
    guessing would try first: the user's name and e-mail address."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise WeakPasswordError(f"The password must have at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise WeakPasswordError("The password is too long")
    if len(set(password)) < 6:
        raise WeakPasswordError("The password repeats too few characters")
    with _estimating:
        from zxcvbn import zxcvbn  # on first use: its word lists take 14 MB, and the gateway needs none

        estimate = zxcvbn(password[:ESTIMATED_LENGTH], user_inputs=_words(context))
    if estimate["score"] < MIN_SCORE:
        parts = (
            "The password is too easy to guess.",
            estimate["feedback"]["warning"],  # one of zxcvbn's fixed sentences, or empty
            "Use a longer one, for example a few uncommon words.",
        )
        raise WeakPasswordError(" ".join(filter(None, parts)))


def hash_password(password: str, *, context: Iterable[str] = ()) -> str:
    """The hash of a new password. Raises :class:`WeakPasswordError` if it is too easy to guess."""
    validate_password_strength(password, context=context)
    return _hasher.hash(password)


def rehash_password(password: str) -> str:
    """The hash, with today's parameters, of a password that has just signed its owner in. Its
    strength is not checked: refusing it here would lock them out."""
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Constant-work verification; ``password_hash=None`` means unknown user."""
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
