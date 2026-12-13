# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit tests for AES-256-GCM Vault cryptography, key rotation, and zeroization."""

from __future__ import annotations

import base64

import pytest
from conftest import make_vault_key_b64

from qa_hub.config import Settings
from qa_hub.security.vault import (
    EncryptedBlob,
    VaultAadContext,
    VaultError,
    VaultService,
    zeroize_buffer,
)


def test_vault_encrypt_decrypt_and_zeroize(vault_service: VaultService) -> None:
    aad = VaultAadContext(tenant_id="tenant-1", purpose="repo-hmac:123")
    blob = vault_service.encrypt(b"fake-hmac-signing-secret-11x", aad)
    assert blob.kid == "v1"
    assert vault_service.active_kid == "v1"

    decrypted = vault_service.decrypt(blob, aad)
    with zeroize_buffer(decrypted) as buf:
        assert bytes(buf) == b"fake-hmac-signing-secret-11x"
    assert all(byte == 0 for byte in decrypted)


def test_vault_rejects_wrong_aad_and_tampered_ciphertext(
    vault_service: VaultService,
) -> None:
    aad_a = VaultAadContext(tenant_id="tenant-a", purpose="repo-hmac:1")
    aad_b = VaultAadContext(tenant_id="tenant-b", purpose="repo-hmac:1")
    blob = vault_service.encrypt(b"fake-secret-value-1234", aad_a)

    with pytest.raises(VaultError, match="authentication tag"):
        vault_service.decrypt(blob, aad_b)

    bad_nonce = EncryptedBlob(
        ciphertext_b64=blob.ciphertext_b64,
        nonce_b64=base64.urlsafe_b64encode(b"short").decode("ascii"),
        kid=blob.kid,
    )
    with pytest.raises(VaultError, match="nonce length"):
        vault_service.decrypt(bad_nonce, aad_a)

    unknown_kid = EncryptedBlob(
        ciphertext_b64=blob.ciphertext_b64,
        nonce_b64=blob.nonce_b64,
        kid="v99",
    )
    with pytest.raises(VaultError, match="Unknown Vault key id"):
        vault_service.decrypt(unknown_kid, aad_a)


def test_vault_key_rotation_from_v0_to_v1() -> None:
    v0_key = make_vault_key_b64("x")
    v1_key = make_vault_key_b64("y")
    vault_v0 = VaultService(active_kid="v0", keyring_b64={"v0": v0_key})
    aad = VaultAadContext(tenant_id="tenant-1", purpose="repo-hmac:rotate")
    old_blob = vault_v0.encrypt(b"fake-rotating-hmac-key-001", aad)

    vault_v1 = VaultService(active_kid="v1", keyring_b64={"v0": v0_key, "v1": v1_key})
    new_blob = vault_v1.rotate(old_blob, aad)
    assert new_blob.kid == "v1"
    assert new_blob.nonce_b64 != old_blob.nonce_b64
    with zeroize_buffer(vault_v1.decrypt(new_blob, aad)) as plain:
        assert bytes(plain) == b"fake-rotating-hmac-key-001"


def test_vault_from_settings_and_fail_secure_errors() -> None:
    empty_settings = Settings(HUB_VAULT_KEY="")
    with pytest.raises(VaultError, match="HUB_VAULT_KEY"):
        VaultService.from_settings(empty_settings)

    ok_settings = Settings(
        HUB_VAULT_KEY=make_vault_key_b64("z"),
        HUB_VAULT_KEY_ID="v2",
        HUB_VAULT_PREVIOUS_KEYS='{"v1":"' + make_vault_key_b64("w") + '"}',
    )
    svc = VaultService.from_settings(ok_settings)
    assert svc.active_kid == "v2"

    with pytest.raises(VaultError, match="active Vault key id missing"):
        VaultService(active_kid="missing", keyring_b64={"v1": make_vault_key_b64("a")})

    with pytest.raises(VaultError, match="not valid base64"):
        VaultService(active_kid="v1", keyring_b64={"v1": "not-valid-b64!!!"})

    short_b64 = base64.b64encode(b"too-short").decode("ascii")
    with pytest.raises(VaultError, match="32 bytes"):
        VaultService(active_kid="v1", keyring_b64={"v1": short_b64})

    bad_prev = Settings(HUB_VAULT_PREVIOUS_KEYS="[1,2,3]")
    with pytest.raises(ValueError, match="JSON object"):
        bad_prev.parse_previous_vault_keys()

    blank_prev = Settings(HUB_VAULT_PREVIOUS_KEYS="   ")
    assert blank_prev.parse_previous_vault_keys() == {}
    assert Settings(APP_ENV="production").is_production is True
    assert Settings(APP_ENV="development").is_production is False
