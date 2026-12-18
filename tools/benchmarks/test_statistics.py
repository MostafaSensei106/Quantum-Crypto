import unittest
import numpy as np
from bench_stats import mean_interval, summarize


class StatisticsTests(unittest.TestCase):
    def test_constant_has_exact_interval_and_zero_spread(self):
        result = summarize([np.full(20, 123)] * 30)
        self.assertEqual(result['mean_ci95_ns'], [123, 123])
        self.assertEqual(result['sd_ns'], 0)
        self.assertEqual(result['samples_total'], 600)

    def test_known_distribution_and_units(self):
        data = np.arange(1, 7) * 1000
        result = summarize([data] * 30)
        self.assertEqual(result['mean_ns'] / 1000, 3.5)
        self.assertEqual(result['p50_ns'], 3500)
        self.assertEqual(result['iqr_ns'], 3000)
        self.assertAlmostEqual(result['variance_ns2'], np.tile(data, 30).var(ddof=1))
        self.assertLessEqual(result['p90_ns'], result['p95_ns'])
        self.assertLessEqual(result['p95_ns'], result['p99_ns'])

    def test_bootstrap_resamples_process_means_reproducibly(self):
        values = np.arange(1, 31)
        self.assertEqual(mean_interval(values), mean_interval(values))
        low, high = mean_interval(values)
        self.assertLess(low, values.mean())
        self.assertGreater(high, values.mean())

    def test_missing_runs_and_bad_samples_rejected(self):
        for runs in ([np.ones(20)] * 29, [np.zeros(20)] * 30,
                     [np.ones(20)] * 29 + [np.ones(21)]):
            with self.assertRaises(ValueError):
                summarize(runs)


if __name__ == '__main__':
    unittest.main()
