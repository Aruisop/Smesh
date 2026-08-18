"""Versioned event construction for the Sentinel Mesh signal plane."""

from datetime import datetime, timezone
import uuid


SCHEMA_VERSION = "sentinel.network-event.v1"
PRODUCER = {"service": "log-generator", "version": "4.0.0"}
REQUIRED_PAYLOAD_FIELDS = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "packet_size",
    "src_port",
    "dst_port",
    "event_type",
)


def utc_now():
    """Return an RFC 3339-compatible UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def build_network_event(payload, scenario_id="baseline-simulation", event_id=None):
    """Add immutable identity and provenance to a generated network payload."""
    missing = [field for field in REQUIRED_PAYLOAD_FIELDS if field not in payload]
    if missing:
        raise ValueError(f"network event is missing required fields: {', '.join(missing)}")

    source_event_id = event_id or f"evt-{uuid.uuid4().hex}"
    occurred_at = payload["timestamp"]
    return {
        **payload,
        "schema_version": SCHEMA_VERSION,
        "event_id": source_event_id,
        "correlation_id": f"corr-{uuid.uuid4().hex}",
        "causation_id": None,
        "occurred_at": occurred_at,
        "ingested_at": utc_now(),
        "producer": dict(PRODUCER),
        "synthetic": True,
        "scenario_id": scenario_id,
    }
