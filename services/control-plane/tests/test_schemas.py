from datetime import timezone

import pytest
from pydantic import ValidationError

from sentinelmesh.schemas import ConnectionObservationIn


def valid_observation(**overrides):
    payload = {
        "schema_version": "sentinel.connection-observation.v1",
        "source_type": "zeek_conn",
        "source_record_id": "zeek-C1",
        "occurred_at": "2026-10-02T12:00:00Z",
        "src_ip": "198.51.100.10",
        "dst_ip": "192.0.2.20",
        "src_port": 49152,
        "dst_port": 443,
        "protocol": " TCP ",
        "src_bytes": 120,
        "dst_bytes": 400,
    }
    payload.update(overrides)
    return payload


def test_schema_normalizes_protocol_and_preserves_timezone():
    observation = ConnectionObservationIn.model_validate(valid_observation())
    assert observation.protocol == "tcp"
    assert observation.occurred_at.tzinfo == timezone.utc


def test_schema_accepts_unrecognized_measured_protocol_names():
    observation = ConnectionObservationIn.model_validate(
        valid_observation(protocol=" UNKNOWN_TRANSPORT ")
    )
    assert observation.protocol == "unknown_transport"


@pytest.mark.parametrize(
    "overrides",
    [
        {"occurred_at": "2026-10-02T12:00:00"},
        {"dst_port": 70000},
        {"src_bytes": -1},
        {"protocol": "   "},
        {"unexpected": "field"},
    ],
)
def test_schema_rejects_ambiguous_or_invalid_input(overrides):
    with pytest.raises(ValidationError):
        ConnectionObservationIn.model_validate(valid_observation(**overrides))
