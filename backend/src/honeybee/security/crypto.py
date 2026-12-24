"""Authenticated encryption for secrets stored in the database (AES-256-GCM).

Ciphertexts are versioned (``v<key_version>:<base64(nonce || ciphertext||tag)>``) so the
key-encryption key can be rotated: new writes use the highest version, old versions remain
decryptable until re-encrypted.

Every ciphertext is bound to an *associated data* context string (for example
``"webhook_secret:<tenant_id>:<webhook_id>"``). A ciphertext copied into another row or another
tenant fails authentication instead of decrypting.

The same ring authenticates what the gateway hands out in the clear and must recognise later
(:meth:`KeyRing.mac`), under a key derived for that one purpose.
"""

from __future__ import annotations

import base64
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class DecryptionError(Exception):
    pass


class KeyRing:
    def __init__(self, keys: dict[int, bytes]):
        if not keys:
            raise ValueError("empty key ring")
        for version, key in keys.items():
            if len(key) != 32:
                raise ValueError(f"key version {version} is not 32 bytes")
        self._keys = dict(keys)
        self._derived: dict[tuple[int, str], bytes] = {}
        self.active_version = max(keys)

    def encrypt(self, plaintext: str, *, context: str) -> str:
        nonce = os.urandom(12)
        ct = AESGCM(self._keys[self.active_version]).encrypt(nonce, plaintext.encode(), context.encode())
        return f"v{self.active_version}:" + base64.b64encode(nonce + ct).decode()

    def decrypt(self, token: str, *, context: str) -> str:
        try:
            version_s, _, payload = token.partition(":")
            if not version_s.startswith("v"):
                raise DecryptionError("malformed ciphertext")
            key = self._keys[int(version_s[1:])]
            raw = base64.b64decode(payload, validate=True)
            nonce, ct = raw[:12], raw[12:]
            return AESGCM(key).decrypt(nonce, ct, context.encode()).decode()
        except (KeyError, ValueError, InvalidTag) as exc:
            raise DecryptionError("cannot decrypt value") from exc

    def needs_reencryption(self, token: str) -> bool:
        return not token.startswith(f"v{self.active_version}:")

    def _purpose_key(self, version: int, purpose: str) -> bytes:
        if (version, purpose) not in self._derived:
            info = b"honeybee:mac:" + purpose.encode()
            key = HKDF(algorithm=SHA256(), length=32, salt=None, info=info).derive(self._keys[version])
            self._derived[version, purpose] = key
        return self._derived[version, purpose]

    def mac(self, message: bytes, *, purpose: str) -> tuple[int, str]:
        """The key version used, and the HMAC-SHA256 of ``message`` (hex)."""
        key = self._purpose_key(self.active_version, purpose)
        return self.active_version, hmac.digest(key, message, "sha256").hex()

    def verify_mac(self, message: bytes, version: int, mac: str, *, purpose: str) -> bool:
        """False, too, for a key version that is no longer in the ring."""
        if version not in self._keys:
            return False
        expected = hmac.digest(self._purpose_key(version, purpose), message, "sha256").hex()
        return hmac.compare_digest(expected.encode(), mac.encode())
