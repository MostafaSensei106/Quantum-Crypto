"""Statistics with independent process runs as the resampling unit."""
import numpy as np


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
                mean_ci95_ns=mean_interval(run_means))
