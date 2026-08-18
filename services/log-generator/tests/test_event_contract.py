import unittest

from event_contract import SCHEMA_VERSION, build_network_event


class EventContractTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "timestamp": "2026-01-01T00:00:00+00:00",
            "src_ip": "192.0.2.10",
            "dst_ip": "10.0.0.5",
            "protocol": "TCP",
            "packet_size": 128,
            "src_port": 40000,
            "dst_port": 443,
            "failed_auth": 0,
            "request_rate": 1.5,
            "ip_entropy": 0.2,
            "event_type": "normal",
        }

    def test_builds_versioned_event_with_lineage(self):
        event = build_network_event(
            self.payload,
            scenario_id="interview-demo",
            event_id="evt-test-0001",
        )

        self.assertEqual(event["schema_version"], SCHEMA_VERSION)
        self.assertEqual(event["event_id"], "evt-test-0001")
        self.assertTrue(event["correlation_id"].startswith("corr-"))
        self.assertIsNone(event["causation_id"])
        self.assertEqual(event["occurred_at"], self.payload["timestamp"])
        self.assertEqual(event["scenario_id"], "interview-demo")
        self.assertTrue(event["synthetic"])
        self.assertEqual(event["producer"]["service"], "log-generator")

    def test_rejects_incomplete_payload(self):
        del self.payload["src_ip"]

        with self.assertRaisesRegex(ValueError, "src_ip"):
            build_network_event(self.payload)


if __name__ == "__main__":
    unittest.main()
