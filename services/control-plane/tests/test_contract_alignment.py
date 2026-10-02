import json
from pathlib import Path

from sentinelmesh.schemas import ConnectionObservationIn


def test_connection_contract_matches_runtime_model_fields():
    repository_root = Path(__file__).resolve().parents[3]
    contract_path = repository_root / "contracts" / "connection-observation.v1.schema.json"
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    runtime = ConnectionObservationIn.model_json_schema()

    assert set(contract["properties"]) == set(runtime["properties"])
    assert set(contract["required"]) == set(runtime["required"])
    assert contract["additionalProperties"] is False
    assert runtime["additionalProperties"] is False
    assert (
        contract["properties"]["protocol"]["maxLength"]
        == runtime["properties"]["protocol"]["maxLength"]
    )
    assert (
        contract["properties"]["protocol"]["pattern"]
        == runtime["properties"]["protocol"]["pattern"]
    )
