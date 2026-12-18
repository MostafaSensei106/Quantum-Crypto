#!/usr/bin/env python3
"""Validate the complete campaign and generate reproducible research artifacts."""
import csv
from datetime import datetime
import gzip
import hashlib
import io
import json
import os
import platform
import tarfile
from pathlib import Path

import numpy as np

from bench_stats import mean_interval, summarize
from campaign import OUT, ROOT, LAYERS, fingerprint, write_json


def records(path):
    with gzip.open(path, 'rt') as source:
        yield from map(json.loads, source)


def load_campaign(manifest, counts):
    matrix = {case['id']: case for case in manifest['matrix']}
    grouped = {(layer, case): [] for layer in LAYERS for case in matrix}
    observations = []
    per_run = []
    process_identities = set()
    for layer in LAYERS:
        for trial in range(1, 31):
            path = OUT / 'raw' / f'{layer}-{trial:02d}.jsonl.gz'
            seen = set()
            headers = {}
            for row in records(path):
                if row.get('event') == 'worker_start':
                    headers[row['pid']] = row
                    observations.append(dict(layer=layer, trial=trial,
                                             timer_floor_ns=row['timer_floor_ns'],
                                             environment=row['environment_start']))
                    continue
                case = row['case_id']
                if (case not in matrix or case in seen or row['layer'] != layer or
                        row['trial'] != trial or row['phase'] != 'measure' or
                        row.get('validation') != 'passed' or row['pid'] not in headers):
                    raise ValueError(f'Invalid identity/validation in {path}: {case}')
                identity = (layer, case, row['pid'], headers[row['pid']]['environment_start']['utc'])
                if identity in process_identities:
                    raise ValueError(f'Reused process identity for independent case runs: {path}: {case}')
                process_identities.add(identity)
                if any(type(value) is not int or value <= 0 for value in row['samples_ns']):
                    raise ValueError(f'Nonpositive/noninteger latency: {path}: {case}')
                samples = np.asarray(row['samples_ns'], dtype=np.uint64)
                if (len(samples) != counts[case]['samples'] or np.any(samples == 0) or
                        row['warmups'] != counts[case]['warmups']):
                    raise ValueError(f'Wrong registered sampling plan: {path}: {case}')
                batches = row['batches']
                if len(batches) != 3 or any(b['operations'] <= 0 or b['elapsed_ns'] <= 0 for b in batches):
                    raise ValueError(f'Invalid throughput batches: {path}: {case}')
                rate = sum(b['operations'] for b in batches) * 1e9 / sum(b['elapsed_ns'] for b in batches)
                grouped[layer, case].append(dict(samples=samples, rate=rate,
                    signature_bytes=row.get('signature_bytes'), trial=trial))
                seen.add(case)
                per_run.append(dict(layer=layer, case_id=case, trial=trial, pid=row['pid'],
                    process_start_utc=headers[row['pid']]['environment_start']['utc'],
                    samples=len(samples), mean_ns=float(samples.mean()),
                    p50_ns=float(np.quantile(samples, .5)), p99_ns=float(np.quantile(samples, .99)),
                    ops_per_second=rate, warmups=row['warmups'], environment=row['environment']))
            if seen != set(matrix):
                raise ValueError(f'Incomplete matrix in {path}')
    return grouped, per_run, observations


def flatten(row):
    result = {}
    for key, value in row.items():
        if isinstance(value, list) and key.endswith('ci95_ns'):
            result[key + '_low'], result[key + '_high'] = value
        elif isinstance(value, list) and key.endswith('ci95'):
            result[key + '_low'], result[key + '_high'] = value
        elif not isinstance(value, (dict, list)):
            result[key] = value
    return result


def write_csv(path, rows):
    flat = [flatten(row) for row in rows]
    fields = list(dict.fromkeys(key for row in flat for key in row))
    with path.open('w', newline='') as target:
        writer = csv.DictWriter(target, fieldnames=fields)
        writer.writeheader()
        writer.writerows(flat)


def table(rows, layer, latex=False):
    selected = [row for row in rows if row['layer'] == layer]
    if latex:
        lines = [r'\begin{longtable}{llrrrrrr}', r'\caption{Quantum-Crypto 0.1.0: ' + layer.replace('_', r'\_') + r'. Latencies in $\mu$s; 30 process runs per case.}\\',
                 r'\toprule Algorithm / bytes & Operation & Mean & SD & p50 & p90 & p95 & p99 \\', r'\midrule\endhead']
    else:
        lines = ['All latency values are in **microseconds**. SD describes pooled call durations; CI resamples process means. See summary.csv for every statistic.', '',
                 '| Family | Algorithm | Operation | Bytes / chunk | Mean ± SD | Mean 95% CI | p50 | p90 | p95 | p99 | ops/s |',
                 '|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for r in selected:
        number = lambda key: f'{r[key] / 1000:.3f}'
        if latex:
            label = f"{r['algorithm']} / {r['size']}".replace('_', r'\_')
            if r['chunk']: label += f" (chunk {r['chunk']})"
            lines.append(f"{label} & {r['operation']} & " + ' & '.join(number(k) for k in ('mean_ns', 'sd_ns', 'p50_ns', 'p90_ns', 'p95_ns', 'p99_ns')) + r' \\')
        else:
            lo, hi = [v / 1000 for v in r['mean_ci95_ns']]
            lines.append(f"| {r['family']} | {r['algorithm']} | {r['operation']} | {r['size']} / {r['chunk']} | {number('mean_ns')} ± {number('sd_ns')} | [{lo:.3f}, {hi:.3f}] | " +
                         ' | '.join(number(k) for k in ('p50_ns', 'p90_ns', 'p95_ns', 'p99_ns')) + f" | {r['ops_per_second']:.1f} |")
    if latex: lines += [r'\bottomrule', r'\end{longtable}']
    return '\n'.join(lines) + '\n'


def source_archive(manifest):
    destination = OUT / 'sources' / 'measurement-source.tar.gz'
    destination.parent.mkdir(exist_ok=True)
    with destination.open('wb') as raw, gzip.GzipFile(fileobj=raw, mode='wb', mtime=0, filename='') as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for name, expected in sorted(manifest['measurement_fingerprint']['sources'].items()):
                data = (ROOT / name).read_bytes()
                if hashlib.sha256(data).hexdigest() != expected:
                    raise ValueError(f'Measured source changed: {name}')
                item = tarfile.TarInfo(name)
                item.size, item.mode, item.mtime = len(data), 0o644, 0
                archive.addfile(item, io.BytesIO(data))


def main():
    manifest = json.loads((OUT / 'manifest.json').read_text())
    counts = json.loads((OUT / 'counts.json').read_text())
    if manifest['measurement_fingerprint'] != fingerprint():
        raise ValueError('Measurement inputs changed; refusing to attribute these results to current sources')
    grouped, per_run, observations = load_campaign(manifest, counts)
    rows = []
    for layer in LAYERS:
        for case in manifest['matrix']:
            runs = grouped[layer, case['id']]
            stats = summarize([run['samples'] for run in runs])
            rates = np.array([run['rate'] for run in runs])
            sig_sizes = {run['signature_bytes'] for run in runs}
            if len(sig_sizes) != 1: raise ValueError('Inconsistent signature sizes')
            memory = [r for r in records(OUT / 'memory' / case['id'] / f'{layer}-00.jsonl.gz') if 'case_id' in r]
            if len(memory) != 1 or memory[0].get('validation') != 'passed' or memory[0]['peak_rss_bytes'] <= 0:
                raise ValueError('Missing/invalid separate RSS observation')
            row = dict(case, layer=layer, **stats, signature_bytes=sig_sizes.pop(),
                warmups_per_run=counts[case['id']]['warmups'],
                ops_per_second=float(rates.mean()), ops_per_second_sd=float(rates.std(ddof=1)),
                ops_per_second_ci95=mean_interval(rates), peak_rss_bytes=memory[0]['peak_rss_bytes'])
            if case['family'] in ('aead', 'stream', 'hash') or (case['family'] == 'native' and case['operation'] in ('Encrypt', 'Decrypt')):
                factor = case['size'] / 1048576
                row.update(mib_per_second=float(rates.mean() * factor),
                           mib_per_second_ci95=[v * factor for v in mean_interval(rates)])
            rows.append(row)
    write_json(OUT / 'summary.json', rows)
    write_csv(OUT / 'summary.csv', rows)
    write_json(OUT / 'per-run.json', per_run)
    write_csv(OUT / 'per-run.csv', per_run)
    write_json(OUT / 'timer-observations.json', observations)
    (OUT / 'tables').mkdir(exist_ok=True)
    for layer in LAYERS:
        for extension in ('md', 'tex'):
            (OUT / 'tables' / f'{layer}.{extension}').write_text(table(rows, layer, extension == 'tex'))
    source_archive(manifest)
    os.environ.setdefault('MPLCONFIGDIR', '/tmp/quantum-crypto-matplotlib')
    os.environ.setdefault('SOURCE_DATE_EPOCH', str(int(datetime.fromisoformat(manifest['registered_utc']).timestamp())))
    import matplotlib
    write_json(OUT / 'analysis-environment.json', dict(python=platform.python_version(),
        numpy=np.__version__, matplotlib=matplotlib.__version__, bootstrap='percentile; process run means; 10000 resamples; seed 106',
        quantile_method='linear', exclusions='none',
        analysis_sources={'tools/benchmarks/' + p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in Path(__file__).parent.glob('*.py')}))
    from plots import render
    render(rows, grouped)
    from report import write_report
    write_report(manifest, rows, observations, per_run)
    checksums = {str(p.relative_to(OUT)): hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(OUT.rglob('*')) if p.is_file() and p.name not in ('checksums.json', 'status.json', 'completion.json', '.gitignore')
                 and not p.name.endswith(('.log', '.tmp', '.partial.jsonl'))}
    write_json(OUT / 'checksums.json', checksums)
    print(f'Validated 30 runs × 2 layers × {len(manifest["matrix"])} cases; wrote {len(rows)} summary rows.')


if __name__ == '__main__':
    main()
