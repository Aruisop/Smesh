import unittest

from event_contract import (
    ANOMALY_SCHEMA,
    NETWORK_SCHEMA,
    build_anomaly_result,
    normalize_network_event,
)


class AnomalyEventContractTests(unittest.TestCase):
    def test_normalizes_legacy_event_deterministically(self):
        payload = {
            "timestamp": "2026-01-01T00:00:00+00:00",
            "src_ip": "192.0.2.1",
            "dst_ip": "10.0.0.1",
            "event_type": "normal",
        }

        first = normalize_network_event(payload, "100-0")
        second = normalize_network_event(payload, "100-0")

        self.assertEqual(first["schema_version"], NETWORK_SCHEMA)
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertEqual(first["correlation_id"], second["correlation_id"])

    def test_builds_anomaly_result_with_causal_lineage(self):
        source = normalize_network_event(
            {"timestamp": "2026-01-01T00:00:00+00:00"}, "101-0"
        )

        result = build_anomaly_result(source, 0.74, True, "2026-01-01T00:00:01+00:00")

        self.assertEqual(result["schema_version"], ANOMALY_SCHEMA)
        self.assertEqual(result["source_event_id"], source["event_id"])
        self.assertEqual(result["causation_id"], source["event_id"])
        self.assertEqual(result["correlation_id"], source["correlation_id"])
        self.assertEqual(result["model"]["version"], "iforest-nsl-kdd-v2")
        self.assertIn("not a probability", result["model"]["score_semantics"])

    def test_rejects_unknown_schema(self):
        with self.assertRaisesRegex(ValueError, "unsupported"):
            normalize_network_event({"schema_version": "future.v99"}, "102-0")


if __name__ == "__main__":
    unittest.main()
