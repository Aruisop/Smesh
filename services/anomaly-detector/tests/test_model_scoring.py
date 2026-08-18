import unittest

from model import decision_margin_to_score


class ModelScoreSemanticsTests(unittest.TestCase):
    def test_decision_boundary_maps_to_half(self):
        self.assertEqual(decision_margin_to_score(0.0, 0.1), 0.5)

    def test_more_anomalous_margin_has_higher_score(self):
        anomalous = decision_margin_to_score(-0.2, 0.1)
        normal = decision_margin_to_score(0.2, 0.1)

        self.assertGreater(anomalous, 0.5)
        self.assertLess(normal, 0.5)
        self.assertGreater(anomalous, normal)

    def test_scale_is_guarded_against_zero(self):
        score = decision_margin_to_score(-1.0, 0.0)
        self.assertGreaterEqual(score, 0.0)
        self.assertLessEqual(score, 1.0)


if __name__ == "__main__":
    unittest.main()
