"""Environment-backed configuration with no production secret defaults."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SMESH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = Field(min_length=1)
    # The worker and migration process do not need the API's collector secret.
    collector_token: str | None = Field(default=None, min_length=24)
    worker_id: str = "worker-1"
    worker_poll_seconds: float = Field(default=1.0, gt=0, le=60)
    worker_lease_seconds: int = Field(default=30, ge=5, le=3600)
    worker_metrics_port: int = Field(default=9101, ge=1024, le=65535)
    port_scan_threshold: int = Field(default=20, ge=2, le=65535)
    port_scan_window_seconds: int = Field(default=60, ge=5, le=3600)


@lru_cache
def get_settings() -> Settings:
    return Settings()
