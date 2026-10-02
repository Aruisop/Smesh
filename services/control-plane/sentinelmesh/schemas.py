"""Strict ingress and response contracts for the durable control plane."""

from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ConnectionObservationIn(BaseModel):
    """One measured connection record, initially compatible with Zeek conn.log."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["sentinel.connection-observation.v1"]
    source_type: Literal["zeek_conn", "replay"]
    source_record_id: str = Field(min_length=1, max_length=256)
    occurred_at: datetime
    src_ip: IPv4Address | IPv6Address
    dst_ip: IPv4Address | IPv6Address
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=32, pattern=r"\S")
    service: str | None = Field(default=None, max_length=64)
    duration_seconds: float | None = Field(default=None, ge=0)
    src_bytes: int = Field(default=0, ge=0)
    dst_bytes: int = Field(default=0, ge=0)
    src_packets: int = Field(default=0, ge=0)
    dst_packets: int = Field(default=0, ge=0)
    connection_state: str | None = Field(default=None, max_length=16)
    synthetic: bool = False
    raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value

    @field_validator("protocol", mode="before")
    @classmethod
    def normalize_protocol(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("protocol must contain a non-whitespace character")
        return normalized


class ObservationAccepted(BaseModel):
    observation_id: UUID
    duplicate: bool
    processing_status: Literal["queued", "processing", "completed", "retry", "failed"]
