import unittest
from unittest.mock import Mock, patch

from stream_delivery import build_consumer_name, complete_message, record_failure


class StreamDeliveryTests(unittest.TestCase):
    def test_consumer_name_is_unique_per_process(self):
        with patch("stream_delivery.socket.gethostname", return_value="worker-a"), patch(
            "stream_delivery.os.getpid", return_value=42
        ):
            self.assertEqual(build_consumer_name("detector"), "detector-worker-a-42")

    def test_complete_message_uses_atomic_script_and_dedupe_key(self):
        client = Mock()
        complete_message(
            client,
            "network_logs",
            "anomaly_results",
            "detectors",
            "10-0",
            {"event_id": "anomaly-evt-1"},
        )

        args = client.eval.call_args.args
        self.assertEqual(args[1], 4)
        self.assertEqual(args[2:6], (
            "network_logs",
            "anomaly_results",
            "dedupe:detectors:anomaly-evt-1",
            "retries:network_logs:detectors",
        ))

    def test_failure_is_left_pending_before_retry_limit(self):
        client = Mock()
        client.hincrby.return_value = 2

        dead_lettered, attempts = record_failure(
            client,
            "network_logs",
            "network_logs:dlq",
            "detectors",
            "11-0",
            "bad-data",
            ValueError("bad event"),
            max_retries=3,
        )

        self.assertFalse(dead_lettered)
        self.assertEqual(attempts, 2)
        client.eval.assert_not_called()

    def test_failure_is_dead_lettered_at_retry_limit(self):
        client = Mock()
        client.hincrby.return_value = 3

        dead_lettered, attempts = record_failure(
            client,
            "network_logs",
            "network_logs:dlq",
            "detectors",
            "12-0",
            "bad-data",
            ValueError("bad event"),
            max_retries=3,
        )

        self.assertTrue(dead_lettered)
        self.assertEqual(attempts, 3)
        client.eval.assert_called_once()


if __name__ == "__main__":
    unittest.main()
