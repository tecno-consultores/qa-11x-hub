# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""FIPS-aligned AES-256-GCM secret vault with key rotation and memory zeroization."""

from __future__ import annotations

import base64
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from qa_hub.config import Settings

_KEY_BYTES = 32
_NONCE_BYTES = 12


class VaultError(ValueError):
    """Raised on Vault configuration, integrity, or decryption errors."""


@dataclass(frozen=True, slots=True)
class EncryptedBlob:
    """Ciphertext, nonce, and key identifier persisted in PostgreSQL."""

    ciphertext_b64: str
    nonce_b64: str
    kid: str


@dataclass(frozen=True, slots=True)
class VaultAadContext:
    """Tenant-bound authenticated associated data (AAD)."""

    tenant_id: str
    purpose: str

    def to_bytes(self) -> bytes:
        """Encode tenant AAD deterministically."""
        return f"{self.tenant_id}:{self.purpose}".encode()


@contextmanager
def zeroize_buffer(raw: bytes | bytearray) -> Iterator[bytearray]:
    """Expose mutable bytearray and zeroize every byte on exit (APSC-DV-002590)."""
    buf = raw if isinstance(raw, bytearray) else bytearray(raw)
    try:
        yield buf
    finally:
        for idx in range(len(buf)):
            buf[idx] = 0


def _decode_b64_key(key_b64: str, kid: str) -> bytearray:
    try:
        decoded = base64.b64decode(key_b64.strip(), validate=True)
    except (ValueError, TypeError) as exc:
        raise VaultError(f"Vault key '{kid}' is not valid base64") from exc
    if len(decoded) != _KEY_BYTES:
        raise VaultError(f"Vault key '{kid}' must be exactly 32 bytes (256 bits)")
    return bytearray(decoded)


class VaultService:
    """AES-256-GCM secret vault supporting clean keyring rotation."""

    def __init__(self, active_kid: str, keyring_b64: dict[str, str]) -> None:
        if not active_kid or active_kid not in keyring_b64:
            raise VaultError("Fail-secure abort: active Vault key id missing")
        for kid, val in keyring_b64.items():
            with zeroize_buffer(_decode_b64_key(val, kid)):
                pass
        self._active_kid = active_kid
        self._keyring_b64 = dict(keyring_b64)

    @property
    def active_kid(self) -> str:
        """Return currently active encryption key identifier."""
        return self._active_kid

    @classmethod
    def from_settings(cls, settings: Settings) -> VaultService:
        """Build VaultService strictly from environment Settings (never hardcoded)."""
        if not settings.hub_vault_key.strip():
            raise VaultError("HUB_VAULT_KEY environment variable must be configured")
        keyring = settings.parse_previous_vault_keys()
        keyring[settings.hub_vault_key_id] = settings.hub_vault_key
        return cls(active_kid=settings.hub_vault_key_id, keyring_b64=keyring)

    def encrypt(
        self, plaintext: bytes | bytearray, aad: VaultAadContext
    ) -> EncryptedBlob:
        """Encrypt secret bytes with a fresh 96-bit CSPRNG nonce and tenant AAD."""
        nonce = secrets.token_bytes(_NONCE_BYTES)
        raw_key = _decode_b64_key(self._keyring_b64[self._active_kid], self._active_kid)
        with zeroize_buffer(raw_key) as key_buf:
            sealed = AESGCM(bytes(key_buf)).encrypt(
                nonce, bytes(plaintext), aad.to_bytes()
            )
        return EncryptedBlob(
            ciphertext_b64=base64.urlsafe_b64encode(sealed).decode("ascii"),
            nonce_b64=base64.urlsafe_b64encode(nonce).decode("ascii"),
            kid=self._active_kid,
        )

    def decrypt(self, blob: EncryptedBlob, aad: VaultAadContext) -> bytearray:
        """Decrypt blob into a caller-zeroizable bytearray verifying AAD & tag."""
        if blob.kid not in self._keyring_b64:
            raise VaultError(f"Unknown Vault key id: {blob.kid}")
        nonce = base64.urlsafe_b64decode(blob.nonce_b64.encode("ascii"))
        sealed = base64.urlsafe_b64decode(blob.ciphertext_b64.encode("ascii"))
        if len(nonce) != _NONCE_BYTES:
            raise VaultError("Invalid AES-GCM nonce length")
        raw_key = _decode_b64_key(self._keyring_b64[blob.kid], blob.kid)
        with zeroize_buffer(raw_key) as key_buf:
            try:
                plain = AESGCM(bytes(key_buf)).decrypt(nonce, sealed, aad.to_bytes())
            except InvalidTag as exc:
                raise VaultError(
                    "Vault authentication tag verification failed"
                ) from exc
        return bytearray(plain)

    def rotate(self, blob: EncryptedBlob, aad: VaultAadContext) -> EncryptedBlob:
        """Re-encrypt an existing secret under the currently active key id."""
        with zeroize_buffer(self.decrypt(blob, aad)) as plain_buf:
            return self.encrypt(plain_buf, aad)
