import unittest
import tempfile
from pathlib import Path

import pandas as pd

from dataset import apply_category_maps, fit_category_maps, verify_sha256


class DatasetEncodingTests(unittest.TestCase):
    def test_training_maps_are_deterministic(self):
        first = pd.DataFrame({
            "protocol_type": ["udp", "tcp", "icmp"],
            "service": ["http", "ssh", "domain_u"],
            "flag": ["SF", "REJ", "S0"],
        })
        second = first.iloc[::-1]

        self.assertEqual(fit_category_maps(first), fit_category_maps(second))

    def test_unknown_categories_use_explicit_sentinel(self):
        training = pd.DataFrame({
            "protocol_type": ["tcp"],
            "service": ["http"],
            "flag": ["SF"],
        })
        live = pd.DataFrame({
            "protocol_type": ["sctp"],
            "service": ["ngap"],
            "flag": ["SF"],
        })

        encoded = apply_category_maps(live, fit_category_maps(training))

        self.assertEqual(encoded.loc[0, "protocol_type_encoded"], -1)
        self.assertEqual(encoded.loc[0, "service_encoded"], -1)
        self.assertEqual(encoded.loc[0, "flag_encoded"], 0)

    def test_dataset_checksum_rejects_modified_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "dataset.txt"
            path.write_bytes(b"unexpected")

            with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                verify_sha256(path, "0" * 64)


if __name__ == "__main__":
    unittest.main()
