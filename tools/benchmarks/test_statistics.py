import unittest
import numpy as np
from bench_stats import mean_interval, median_interval, paired_ratio, summarize
from presentation import latency


class StatisticsTests(unittest.TestCase):
    def test_constant_has_exact_interval_and_zero_spread(self):
        result = summarize([np.full(20, 123)] * 30)
        self.assertEqual(result['mean_ci95_ns'], [123, 123])
        self.assertEqual(result['sd_ns'], 0)
        self.assertEqual(result['median_ci95_ns'], [123, 123])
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

    def test_cluster_median_matches_explicit_process_resampling(self):
        runs = [np.array([i+1, i+2, i+8]) for i in range(30)]
        indices = np.random.default_rng(106).integers(0,30,(79,30))
        expected = np.quantile([np.median(np.concatenate([runs[i] for i in draw])) for draw in indices], [.025,.975])
        np.testing.assert_array_equal(median_interval(runs,replicates=79,chunk=16),expected)
        self.assertEqual(median_interval(runs,replicates=79,chunk=16),median_interval(runs,replicates=79,chunk=79))

    def test_paired_ratio_preserves_fixed_scale(self):
        rust = np.arange(1,31,dtype=float)
        ratio = paired_ratio(rust,rust*3)
        self.assertEqual(ratio['dart_rust_mean_ratio'],3)
        np.testing.assert_allclose(ratio['dart_rust_mean_ratio_ci95'],[3,3])
        with self.assertRaises(ValueError): paired_ratio(rust[:-1],rust)

    def test_tail_display_requires_sufficient_samples(self):
        result = summarize([np.arange(1,21)]*30)
        self.assertTrue(result['p90_eligible'])
        self.assertTrue(result['p95_eligible'])
        self.assertFalse(result['p99_eligible'])
        self.assertEqual(latency(result,'p99_ns'),'—')


if __name__ == '__main__':
    unittest.main()
