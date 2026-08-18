import unittest

import numpy as np

from main import extract_features


class ObservableFeatureTests(unittest.TestCase):
    def setUp(self):
        self.columns = [
            "src_bytes",
            "num_failed_logins",
            "serror_rate",
            "same_srv_rate",
            "num_compromised",
            "protocol_type_encoded",
            "service_encoded",
            "flag_encoded",
        ]
        self.maps = {
            "protocol_type": {"tcp": 1, "udp": 2, "icmp": 0},
            "service": {"http": 3, "ssh": 4},
            "flag": {"SF": 7},
        }
        self.event = {
            "packet_size": 100,
            "failed_auth": 2,
            "request_rate": 10,
            "protocol": "TCP",
            "dst_port": 80,
            "event_type": "normal",
        }

    def test_event_label_does_not_change_features(self):
        normal = extract_features(self.event, self.columns, self.maps)
        relabeled = extract_features(
            {**self.event, "event_type": "rogue_basestation"},
            self.columns,
            self.maps,
        )

        np.testing.assert_array_equal(normal, relabeled)

    def test_training_maps_drive_live_codes(self):
        features = extract_features(self.event, self.columns, self.maps)

        self.assertEqual(features[-3:].tolist(), [1.0, 3.0, 7.0])

    def test_unknown_sctp_and_service_are_explicit(self):
        features = extract_features(
            {**self.event, "protocol": "SCTP", "dst_port": 38412},
            self.columns,
            self.maps,
        )

        self.assertEqual(features[-3:].tolist(), [-1.0, -1.0, 7.0])


if __name__ == "__main__":
    unittest.main()
