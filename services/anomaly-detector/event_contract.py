"""Compatibility and lineage helpers for anomaly-result events."""

from datetime import datetime, timezone
import hashlib
import json


NETWORK_SCHEMA = "sentinel.network-event.v1"
ANOMALY_SCHEMA = "sentinel.anomaly-result.v1"
PRODUCER = {"service": "anomaly-detector", "version": "4.0.0"}
DEFAULT_MODEL_METADATA = {
    "name": "isolation-forest-nsl-kdd",
    "version": "iforest-nsl-kdd-v2",
    "feature_schema_version": "nsl-kdd-observable-v2",
    "score_semantics": "logistic transform of Isolation Forest decision margin; not a probability",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def _legacy_id(payload, stream_message_id):
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(f"{stream_message_id}:{canonical}".encode("utf-8")).hexdigest()
    return f"legacy-{digest[:24]}"


def normalize_network_event(payload, stream_message_id):
    """Normalize v1 and pre-contract events during a rolling deployment."""
    schema_version = payload.get("schema_version")
    if schema_version not in (None, NETWORK_SCHEMA):
        raise ValueError(f"unsupported network event schema: {schema_version}")

    normalized = dict(payload)
    event_id = normalized.get("event_id") or _legacy_id(payload, stream_message_id)
    timestamp = normalized.get("timestamp") or utc_now()
    normalized.update(
        {
            "schema_version": NETWORK_SCHEMA,
            "event_id": event_id,
            "correlation_id": normalized.get("correlation_id") or f"corr-{event_id}",
            "causation_id": normalized.get("causation_id"),
            "occurred_at": normalized.get("occurred_at") or timestamp,
            "ingested_at": normalized.get("ingested_at") or utc_now(),
            "producer": normalized.get("producer")
            or {"service": "legacy-log-generator", "version": "pre-contract"},
            "synthetic": normalized.get("synthetic", True),
            "scenario_id": normalized.get("scenario_id", "legacy-simulation"),
            "timestamp": timestamp,
        }
    )
    return normalized


def build_anomaly_result(
    source_event,
    anomaly_score,
    is_anomalous,
    analyzed_at=None,
    model_metadata=None,
):
    """Create a deterministic, traceable anomaly-result event."""
    source_event_id = source_event["event_id"]
    return {
        **source_event,
        "schema_version": ANOMALY_SCHEMA,
        "event_id": f"anomaly-{source_event_id}",
        "source_event_id": source_event_id,
        "correlation_id": source_event["correlation_id"],
        "causation_id": source_event_id,
        "analyzed_at": analyzed_at or utc_now(),
        "producer": dict(PRODUCER),
        "source_producer": source_event.get("producer"),
        "anomaly_score": anomaly_score,
        "is_anomalous": is_anomalous,
        "status": "anomalous" if is_anomalous else "normal",
        "model": dict(model_metadata or DEFAULT_MODEL_METADATA),
    }
