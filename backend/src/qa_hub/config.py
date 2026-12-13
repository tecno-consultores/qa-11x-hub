# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Application settings loaded strictly from environment variables."""

from __future__ import annotations

import json
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    redis_url: str = Field(default="redis://keydb:6379/0", alias="REDIS_URL")
    hub_vault_key: str = Field(default="", alias="HUB_VAULT_KEY")
    hub_vault_key_id: str = Field(default="v1", alias="HUB_VAULT_KEY_ID")
    hub_vault_previous_keys: str = Field(default="{}", alias="HUB_VAULT_PREVIOUS_KEYS")
    hub_latest_qa11x_version: str = Field(
        default="3.20.0", alias="HUB_LATEST_QA11X_VERSION"
    )
    hub_max_sarif_bytes: int = Field(default=2_097_152, alias="HUB_MAX_SARIF_BYTES")
    idempotency_ttl_seconds: int = Field(
        default=86_400, alias="IDEMPOTENCY_TTL_SECONDS"
    )
    idempotency_lock_seconds: int = Field(default=30, alias="IDEMPOTENCY_LOCK_SECONDS")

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


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
