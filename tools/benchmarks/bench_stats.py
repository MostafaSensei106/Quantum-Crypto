"""Statistics with independent process runs as the resampling unit."""
import numpy as np


def median_interval(runs, *, seed=106, replicates=10000, chunk=256):
    """Exact cluster bootstrap of the pooled median, without expanding draws.

    Each draw selects whole processes. Weighted empirical order statistics
    reproduce np.quantile(concatenated_selected_runs, .5, method='linear').
    """
    arrays = [np.sort(np.asarray(run, dtype=np.float64)) for run in runs]
    if len(arrays) != 30 or len({len(x) for x in arrays}) != 1 or not len(arrays[0]):
        raise ValueError('Expected 30 equally sampled processes')
    if any(np.any(x <= 0) or not np.all(np.isfinite(x)) for x in arrays):
        raise ValueError('Expected positive finite samples')
    values = np.unique(np.concatenate(arrays))
    rng = np.random.default_rng(seed)
    total = sum(map(len, arrays))
    ranks = ((total - 1) // 2, total // 2)
    medians = []
    for offset in range(0, replicates, chunk):
        count = min(chunk, replicates - offset)
        draws = rng.integers(0, 30, (count, 30))
        weights = np.array([np.bincount(draw, minlength=30) for draw in draws])
        endpoints = []
        for rank in ranks:
            low = np.zeros(count, dtype=np.int64)
            high = np.full(count, len(values) - 1, dtype=np.int64)
            while np.any(low < high):
                middle = (low + high) // 2
                cumulative = sum(weights[:, i] * np.searchsorted(run, values[middle], side='right')
                                 for i, run in enumerate(arrays))
                above = cumulative > rank
                high = np.where(above, middle, high)
                low = np.where(above, low, middle + 1)
            endpoints.append(values[low])
        medians.extend((endpoints[0] + endpoints[1]) / 2)
    return np.quantile(medians, [.025, .975], method='linear').tolist()


def paired_ratio(rust, dart, *, seed=106, replicates=10000):
    """Ratio of mean process latencies; resample the matched trial indices."""
    rust, dart = np.asarray(rust, dtype=float), np.asarray(dart, dtype=float)
    if rust.shape != (30,) or dart.shape != (30,) or any(
            np.any(x <= 0) or not np.all(np.isfinite(x)) for x in (rust, dart)):
        raise ValueError('Expected 30 matched positive process estimates')
    indices = np.random.default_rng(seed).integers(0, 30, (replicates, 30))
    ratios = dart[indices].mean(axis=1) / rust[indices].mean(axis=1)
    return dict(dart_rust_mean_ratio=float(dart.mean() / rust.mean()),
                dart_rust_mean_ratio_ci95=np.quantile(ratios, [.025, .975], method='linear').tolist())


def mean_interval(values, *, seed=106, replicates=10000):
    values = np.asarray(values, dtype=np.float64)
    if values.ndim != 1 or not len(values) or not np.all(np.isfinite(values)):
        raise ValueError('Expected a nonempty finite vector of run estimates')
    rng = np.random.default_rng(seed)
    means = values[rng.integers(0, len(values), (replicates, len(values)))].mean(axis=1)
    return np.quantile(means, [.025, .975], method='linear').tolist()


def summarize(runs):
    if len(runs) != 30:
        raise ValueError('Exactly 30 independent process runs are required')
    arrays = [np.asarray(x, dtype=np.float64) for x in runs]
    if any(x.ndim != 1 or len(x) < 2 or not np.all(np.isfinite(x)) or np.any(x <= 0) for x in arrays):
        raise ValueError('Each run requires at least two positive finite samples')
    if len({len(x) for x in arrays}) != 1:
        raise ValueError('Registered campaign requires equal sample counts')
    samples = np.concatenate(arrays)
    run_means = np.array([x.mean() for x in arrays])
    mean = float(run_means.mean())
    quantiles = dict(zip(('p25_ns', 'p50_ns', 'p75_ns', 'p90_ns', 'p95_ns', 'p99_ns'),
                        map(float, np.quantile(samples, [.25, .5, .75, .9, .95, .99], method='linear'))))
    sd = float(samples.std(ddof=1))
    return dict(process_runs=30, samples_per_run=len(arrays[0]), samples_total=len(samples),
                mean_ns=mean, sd_ns=sd, variance_ns2=float(samples.var(ddof=1)), cv=sd / mean,
                min_ns=float(samples.min()), max_ns=float(samples.max()), **quantiles,
                iqr_ns=quantiles['p75_ns'] - quantiles['p25_ns'],
                mad_ns=float(np.median(np.abs(samples - quantiles['p50_ns']))),
                run_mean_sd_ns=float(run_means.std(ddof=1)),
                mean_ci95_ns=mean_interval(run_means), median_ci95_ns=median_interval(arrays),
                p90_eligible=len(samples) >= 100, p95_eligible=len(samples) >= 200,
                p99_eligible=len(samples) >= 1000)
