"""Authenticated encryption for secrets stored in the database (AES-256-GCM).

Ciphertexts are versioned (``v<key_version>:<base64(nonce || ciphertext||tag)>``) so the
key-encryption key can be rotated: new writes use the highest version, old versions remain
decryptable until re-encrypted.

Every ciphertext is bound to an *associated data* context string (for example
``"webhook_secret:<tenant_id>:<webhook_id>"``). A ciphertext copied into another row or another
tenant fails authentication instead of decrypting.
"""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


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
