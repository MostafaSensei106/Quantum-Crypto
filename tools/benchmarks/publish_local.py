#!/usr/bin/env python3
"""Replace local benchmark documentation only after validating dataset checksums."""
import hashlib
import json
from campaign import OUT, ROOT

START = '<a id="performance-benchmarks"></a>'
END = '<a id="architecture"></a>'
PILOT_CHANGELOG = '- Add reproducible Rust release and Dart AOT/FFI benchmark tooling, preliminary 0.1.0 measurements for 182 workloads, complete pilot statistics and vector/300 DPI figures; the 30-process research campaign is in progress.'
FAMILIES = {'kem': 'ML-KEM', 'signature': 'ML-DSA & SLH-DSA', 'hybrid': 'Hybrid KEM',
            'aead': 'Authenticated Encryption', 'stream': 'Authenticated Streaming',
            'native': 'Native Key Handles', 'hkdf': 'HKDF', 'hash': 'Hashing & XOF',
            'messaging': 'Secure Messaging v3', 'seed': 'Seeds & Child Keys'}


def section(rows):
    from presentation import highlights, latency
    lines = [START, '', '## ⚡ Performance Benchmarks', '',
        '**0.1.0 · Ryzen 7 5800H · CachyOS Linux · Rust release and Dart AOT / FFI**', '',
        'Each workload completed **30 independent process runs per path**. This summary selects 12 workloads in advance; the complete matrix and call boundaries are in the [benchmark report](doc/benchmarks.md).', '',
        '![Mean latency and 95% confidence intervals](.github/benchmarks/0.1.0/figures/latency-overview.svg)', '',
        'Public Dart AOT latency in **µs**. Mean ± SD describes calls; median CI resamples whole processes. Dart/Rust is the ratio of mean process latencies with a paired 95% CI, including the stated orchestration boundaries.', '',
        '| Workload · bytes | Mean ± SD | p50 [95% CI] | p99 | Dart/Rust [95% CI] | Calls / processes |',
        '| :--- | ---: | ---: | ---: | ---: | ---: |']
    for row in highlights(rows):
        low, high = [v / 1000 for v in row['median_ci95_ns']]
        ratio_low, ratio_high = row['dart_rust_mean_ratio_ci95']
        lines.append(f"| {row['algorithm']} · {row['operation']} · {row['size']:,} | {latency(row,'mean_ns')} ± {latency(row,'sd_ns')} | {latency(row,'p50_ns')} [{low:,.3f}, {high:,.3f}] | {latency(row,'p99_ns')} | {row['dart_rust_mean_ratio']:.2f} [{ratio_low:.2f}, {ratio_high:.2f}] | {row['samples_total']:,} / {row['process_runs']} |")
    lines += ['', 'Tail quantiles are displayed only with enough observations: p90 ≥100, p95 ≥200, p99 ≥1000. Raw samples remain complete. Roundtrip measurements are retained in the detailed report.', '',
        '[Full tables and methods](doc/benchmarks.md) · [CSV](.github/benchmarks/0.1.0/summary.csv) · [JSON](.github/benchmarks/0.1.0/summary.json) · [Paper text](.github/benchmarks/0.1.0/paper-results.md) · [Vector / 300 DPI figures](.github/benchmarks/0.1.0/figures/) · [Boundary diagnostics](doc/benchmarks-boundary.md) · [Reproduce](tools/benchmarks/README.md)', '', '---', '', '']
    return '\n'.join(lines)


def main():
    expected = json.loads((OUT / 'checksums.json').read_text())
    for name, checksum in expected.items():
        if hashlib.sha256((OUT / name).read_bytes()).hexdigest() != checksum:
            raise ValueError(f'Dataset checksum mismatch: {name}')
    rows = json.loads((OUT / 'summary.json').read_text())
    if len(rows) != 364 or any(r['process_runs'] != 30 for r in rows):
        raise ValueError('Incomplete registered campaign')
    readme = ROOT / 'README.md'
    text = readme.read_text()
    if text.count(START) != 1 or text.count(END) != 1:
        raise ValueError('README section anchors changed; no documentation was overwritten')
    start, end = text.index(START), text.index(END)
    current_section = text[start:end]
    marker = ROOT / 'build/benchmarks/readme-section.sha256'
    generated = section(rows)
    if current_section != generated and (not marker.exists() or hashlib.sha256(current_section.encode()).hexdigest() != marker.read_text().strip()):
        raise ValueError('README benchmark section changed since registration; review generated artifacts before replacing it')
    readme.write_text(text[:start] + generated + text[end:])
    (ROOT / 'doc/benchmarks.md').write_text('''# Quantum-Crypto 0.1.0 benchmarks

The current campaign measures 182 workloads through Rust release and Dart AOT/FFI on an AMD Ryzen 7 5800H running CachyOS Linux. Each workload has 30 independent process runs per path. Earlier Flutter-test/JIT and 0.0.2 tables have been replaced by this versioned dataset.

- [Experimental methods](../.github/benchmarks/0.1.0/paper-methodology.md): host, compilers, call boundaries, fixtures, sampling, intervals and scope.
- [Results and figure captions](../.github/benchmarks/0.1.0/paper-results.md).
- [All statistics as CSV](../.github/benchmarks/0.1.0/summary.csv) and [JSON](../.github/benchmarks/0.1.0/summary.json).
- [Per-run data](../.github/benchmarks/0.1.0/per-run.csv), [raw samples](../.github/benchmarks/0.1.0/raw/) and [timer observations](../.github/benchmarks/0.1.0/timer-observations.json).
- [Rust tables](../.github/benchmarks/0.1.0/tables/rust.md) and [Dart AOT/FFI tables](../.github/benchmarks/0.1.0/tables/dart_aot.md); corresponding `.tex` files use booktabs and longtable.
- [Figures](../.github/benchmarks/0.1.0/figures/) in SVG, PDF and 300 DPI PNG.
- [Manifest](../.github/benchmarks/0.1.0/manifest.json), [dependency locks](../.github/benchmarks/0.1.0/dependencies/), [source archive](../.github/benchmarks/0.1.0/sources/measurement-source.tar.gz) and [checksums](../.github/benchmarks/0.1.0/checksums.json).
- [Build and reproduction guide](../tools/benchmarks/README.md).

Means and 95% confidence intervals use independent process runs as the statistical unit. Percentiles and SD describe the pooled call distribution; no samples are discarded. Throughput uses separate timed batches. Peak RSS is measured in fresh processes and includes runtime and fixtures. Quoted research results should retain these definitions and the recorded hardware/software conditions.
''')
    from analyze import table
    with (ROOT / 'doc/benchmarks.md').open('a') as guide:
        guide.write('\n## Rust release\n\n' + table(rows, 'rust') + '\n## Dart AOT / FFI\n\n' + table(rows, 'dart_aot'))
    (ROOT / 'doc/benchmarks-legacy.md').write_text('''# Benchmark history

The current performance dataset is [Quantum-Crypto 0.1.0](benchmarks.md). Its Rust release and Dart AOT/FFI measurements replace the earlier 0.0.2 and Flutter-test/JIT tables. Earlier documentation remains available in Git history.
''')
    verification = ROOT / 'doc/security-verification.md'
    evidence = '\n\n## 0.1.0 research benchmark dataset\n\nPerformance measurements are recorded in the [versioned research dataset](../.github/benchmarks/0.1.0/paper-methodology.md): 182 workloads, 30 independent Rust release and 30 Dart AOT/FFI process runs. The [dataset manifest](../.github/benchmarks/0.1.0/manifest.json) and [checksums](../.github/benchmarks/0.1.0/checksums.json) identify the measured sources, binaries and observations. Earlier engineering measurements in the release verification manifest remain historical records; the current performance tables use the research dataset.\n'
    if verification.exists() and '## 0.1.0 research benchmark dataset' not in verification.read_text():
        verification.write_text(verification.read_text().rstrip() + evidence)
    changelog = ROOT / 'CHANGELOG.md'
    text = changelog.read_text()
    text = text.replace(PILOT_CHANGELOG + '\n', '')
    bullet = '- Add a reproducible 182-workload benchmark campaign with 30 Rust release and 30 Dart AOT/FFI process runs, complete latency statistics, process-bootstrap confidence intervals, separate throughput/RSS measurements, raw datasets, LaTeX tables and publication figures.'
    if bullet not in text:
        changelog.write_text(text.replace('## 0.1.0\n', '## 0.1.0\n\n' + bullet + '\n', 1))
    print('Updated local README, benchmark guide and 0.1.0 changelog; no publishing performed.')


if __name__ == '__main__':
    main()
