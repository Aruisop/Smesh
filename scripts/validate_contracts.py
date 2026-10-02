"""Validate Sentinel Mesh JSON Schemas using only the Python standard library."""

import json
from pathlib import Path
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_DIR = REPOSITORY_ROOT / "contracts"
EXPECTED_SCHEMAS = {
    "connection-observation.v1.schema.json": "https://sentinelmesh.dev/contracts/connection-observation.v1.schema.json",
    "network-event.v1.schema.json": "https://sentinelmesh.dev/contracts/network-event.v1.schema.json",
    "anomaly-result.v1.schema.json": "https://sentinelmesh.dev/contracts/anomaly-result.v1.schema.json",
    "threat-alert.v1.schema.json": "https://sentinelmesh.dev/contracts/threat-alert.v1.schema.json",
}


def validate_contracts():
    errors = []
    loaded = {}
    for filename, expected_id in EXPECTED_SCHEMAS.items():
        path = CONTRACT_DIR / filename
        if not path.is_file():
            errors.append(f"missing contract: {path.relative_to(REPOSITORY_ROOT)}")
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            errors.append(f"invalid JSON in {filename}: {error}")
            continue
        loaded[filename] = document
        if document.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            errors.append(f"{filename}: expected JSON Schema draft 2020-12")
        if document.get("$id") != expected_id:
            errors.append(f"{filename}: unexpected $id {document.get('$id')!r}")

    identifiers = [document.get("$id") for document in loaded.values()]
    if len(identifiers) != len(set(identifiers)):
        errors.append("contract $id values must be unique")

    for filename, document in loaded.items():
        for reference in _collect_references(document):
            local_reference = reference.split("#", 1)[0]
            if local_reference and "://" not in local_reference:
                referenced_path = CONTRACT_DIR / local_reference
                if not referenced_path.is_file():
                    errors.append(f"{filename}: unresolved local $ref {reference!r}")
    return errors


def _collect_references(value):
    if isinstance(value, dict):
        if "$ref" in value:
            yield value["$ref"]
        for child in value.values():
            yield from _collect_references(child)
    elif isinstance(value, list):
        for child in value:
            yield from _collect_references(child)


def main():
    errors = validate_contracts()
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"Validated {len(EXPECTED_SCHEMAS)} versioned event contracts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
