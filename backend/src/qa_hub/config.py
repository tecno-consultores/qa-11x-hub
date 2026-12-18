# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Application settings loaded strictly from environment variables."""

from __future__ import annotations

import json
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_VAULT_KEYS = frozenset(
    {
        "",
        "cGxhY2Vob2xkZXItdmF1bHQta2V5LTMyLWJ5dGVzISE=",
    }
)
_PLACEHOLDER_DB_MARKERS = (
    "placeholder_migrator_password_change_me",
    "qa_migrator_password",
    ":app_password@",
)


class Settings(BaseSettings):
    """Typed runtime configuration for QA-11X Hub."""

    model_config = SettingsConfigDict(
        env_file=None,
        case_sensitive=False,
        extra="ignore",
    )

    app_env: str = Field(default="development", alias="APP_ENV")
    hub_log_level: str = Field(default="INFO", alias="HUB_LOG_LEVEL")
    database_url: str = Field(
        default="postgresql+asyncpg://app_runtime_user:app_password@postgres:5432/qa_hub_db",
        alias="DATABASE_URL",
    )
    migration_database_url: str = Field(default="", alias="MIGRATION_DATABASE_URL")
    postgres_password: str = Field(default="", alias="POSTGRES_PASSWORD")
    redis_url: str = Field(default="redis://keydb:6379/0", alias="REDIS_URL")
    hub_vault_key: str = Field(default="", alias="HUB_VAULT_KEY")
    hub_vault_key_id: str = Field(default="v1", alias="HUB_VAULT_KEY_ID")
    hub_vault_previous_keys: str = Field(default="{}", alias="HUB_VAULT_PREVIOUS_KEYS")
    fleet_signing_key: str = Field(default="", alias="FLEET_SIGNING_KEY")
    hub_latest_qa11x_version: str = Field(
        default="3.23.1", alias="HUB_LATEST_QA11X_VERSION"
    )
    hub_forwarded_allow_ips: str = Field(
        default="172.16.0.0/12,10.0.0.0/8,127.0.0.1",
        alias="HUB_FORWARDED_ALLOW_IPS",
    )
    hub_max_sarif_bytes: int = Field(default=2_097_152, alias="HUB_MAX_SARIF_BYTES")
    idempotency_ttl_seconds: int = Field(
        default=86_400, alias="IDEMPOTENCY_TTL_SECONDS"
    )
    idempotency_lock_seconds: int = Field(default=30, alias="IDEMPOTENCY_LOCK_SECONDS")
    hub_rate_limit_auth_fail_max: int = Field(
        default=20, ge=1, alias="HUB_RATE_LIMIT_AUTH_FAIL_MAX"
    )
    hub_rate_limit_auth_fail_window_seconds: int = Field(
        default=60, ge=1, alias="HUB_RATE_LIMIT_AUTH_FAIL_WINDOW_SECONDS"
    )
    hub_rate_limit_ingest_max: int = Field(
        default=120, ge=1, alias="HUB_RATE_LIMIT_INGEST_MAX"
    )
    hub_rate_limit_ingest_window_seconds: int = Field(
        default=60, ge=1, alias="HUB_RATE_LIMIT_INGEST_WINDOW_SECONDS"
    )

    @property
    def is_production(self) -> bool:
        """Return True when running in hardened production mode."""
        return self.app_env.lower() == "production"

    def parse_previous_vault_keys(self) -> dict[str, str]:
        """Parse optional JSON map of rotated historical Vault keys."""
        raw = self.hub_vault_previous_keys.strip()
        if not raw:
            return {}
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("HUB_VAULT_PREVIOUS_KEYS must be a JSON object")
        return {str(k): str(v) for k, v in parsed.items()}


def _has_placeholder_secret(value: str) -> bool:
    lowered = value.lower()
    return "placeholder" in lowered or any(
        marker in lowered for marker in _PLACEHOLDER_DB_MARKERS
    )


def _validate_vault_secret(vault_key: str) -> None:
    cleaned = vault_key.strip()
    if cleaned in _PLACEHOLDER_VAULT_KEYS or "placeholder" in cleaned.lower():
        raise ValueError(
            "APP_ENV=production forbids missing or placeholder HUB_VAULT_KEY"
        )


def _validate_db_secrets(settings: Settings) -> None:
    candidates = (
        settings.database_url,
        settings.postgres_password,
        settings.migration_database_url,
    )
    if any(_has_placeholder_secret(item) for item in candidates):
        raise ValueError(
            "APP_ENV=production forbids default or placeholder PostgreSQL credentials"
        )


def _validate_forwarded_allow_ips(raw_csv: str) -> None:
    tokens = [item.strip() for item in raw_csv.split(",") if item.strip()]
    if "*" in tokens:
        raise ValueError(
            "APP_ENV=production forbids wildcard '*' in HUB_FORWARDED_ALLOW_IPS"
        )


def validate_production_secrets(settings: Settings) -> None:
    """Fail closed in APP_ENV=production when Vault, DB, or proxy settings are unsafe."""
    if not settings.is_production:
        return
    _validate_vault_secret(settings.hub_vault_key)
    _validate_db_secrets(settings)
    _validate_forwarded_allow_ips(settings.hub_forwarded_allow_ips)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
