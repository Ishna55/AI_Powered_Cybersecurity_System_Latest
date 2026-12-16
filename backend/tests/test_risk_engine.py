import unittest

from src.risk_engine import RiskEngine


class RiskEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = RiskEngine()

    def test_single_signal_risk_score_preserves_continuous_detector_score(self):
        for expected in (10, 35, 40, 50, 80):
            with self.subTest(expected=expected):
                result = self.engine.combine({
                    'message': {'risk_score': expected, 'reasons': []},
                })
                self.assertLessEqual(abs(result['risk_score'] - expected), 6)
                self.assertNotIn(result['risk_score'], (0, 100))

    def test_detector_scores_map_to_expected_risk_bands(self):
        cases = ((45, 'Medium'), (55, 'Medium'), (67, 'Medium'),
                 (89, 'High'), (38, 'Low'))
        for signal_score, expected_level in cases:
            with self.subTest(signal_score=signal_score):
                result = self.engine.combine({
                    'message': {'risk_score': signal_score, 'reasons': []},
                })
                self.assertEqual(result['risk_level'], expected_level)

    def test_multiple_signals_use_weighted_score_and_elevated_signal_bonus(self):
        result = self.engine.combine({
            'message': {'risk_score': 20, 'reasons': []},
            'url': {'risk_score': 50, 'reasons': []},
            'phone': {'risk_score': 80, 'reasons': []},
        })

        self.assertLessEqual(abs(result['risk_score'] - 79), 6)
        self.assertEqual(result['risk_level'], 'High')
        self.assertEqual(result['engine'], 'random_forest_regressor')


if __name__ == '__main__':
    unittest.main()
