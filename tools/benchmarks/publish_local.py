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
    lines = [START, '', '## ⚡ Performance Benchmarks', '',
        '**Quantum-Crypto 0.1.0 · AMD Ryzen 7 5800H · CachyOS Linux x86-64**', '',
        'The campaign measures **182 workloads**, with **30 independent process runs per workload and execution path**. '
        'Rust release and **Dart AOT / FFI** are measured separately. The tables below report the public Dart path; native results and raw observations accompany the dataset.', '',
        '![Native and Dart AOT latency](.github/benchmarks/0.1.0/figures/latency-overview.svg)', '',
        'Points show mean call latency; bars show **95% bootstrap confidence intervals over process means**. '
        'The Rust and Dart paths include different orchestration work; their difference describes the measured call paths.', '',
        '### 📊 Dart AOT / FFI Results', '',
        'Latency values are in **µs**. **SD** describes the pooled call distribution. '
        '**ops/s** comes from separate timed batches. Payload and chunk sizes are bytes (1 KiB = 1024 B; 1 MiB = 1048576 B).', '']
    for family, title in FAMILIES.items():
        lines += [f'<details>\n<summary><strong>{title}</strong></summary>', '',
                  '| Algorithm · input / chunk | Operation | Mean ± SD | Mean 95% CI | p50 | p90 | p95 | p99 | ops/s |',
                  '| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
        for r in rows:
            if r['layer'] != 'dart_aot' or r['family'] != family: continue
            name = r['algorithm']
            if r['size']: name += f" · {r['size']:,} B"
            if r['chunk']: name += f" / {r['chunk']:,} B"
            lo, hi = [v / 1000 for v in r['mean_ci95_ns']]
            values = ' | '.join(f"{r[k] / 1000:,.3f}" for k in ('p50_ns', 'p90_ns', 'p95_ns', 'p99_ns'))
            lines.append(f"| **{name}** | {r['operation']} | {r['mean_ns'] / 1000:,.3f} ± {r['sd_ns'] / 1000:,.3f} | [{lo:,.3f}, {hi:,.3f}] | {values} | {r['ops_per_second']:,.1f} |")
        lines += ['', '</details>', '']
    lines += ['### 📈 Throughput & Distributions', '',
        '![AEAD throughput by payload size](.github/benchmarks/0.1.0/figures/aead-throughput.svg)', '',
        'Three independent throughput batches per process include output consumption and cleanup. '
        'Shading shows 95% confidence intervals; solid lines denote encryption and dashed lines decryption.', '',
        '| Research artifacts | Files |', '| :--- | :--- |',
        '| Complete statistics | [CSV](.github/benchmarks/0.1.0/summary.csv) · [JSON](.github/benchmarks/0.1.0/summary.json) · [Per-run CSV](.github/benchmarks/0.1.0/per-run.csv) |',
        '| Full tables | [Rust release](.github/benchmarks/0.1.0/tables/rust.md) · [Dart AOT / FFI](.github/benchmarks/0.1.0/tables/dart_aot.md) |',
        '| Paper text | [Experimental methodology](.github/benchmarks/0.1.0/paper-methodology.md) · [Results & captions](.github/benchmarks/0.1.0/paper-results.md) |',
        '| LaTeX | [Rust](.github/benchmarks/0.1.0/tables/rust.tex) · [Dart AOT / FFI](.github/benchmarks/0.1.0/tables/dart_aot.tex) |',
        '| Figures | [Vector PDF / SVG and 300 DPI PNG](.github/benchmarks/0.1.0/figures/) |',
        '| Provenance | [Environment & source fingerprints](.github/benchmarks/0.1.0/manifest.json) · [Checksums](.github/benchmarks/0.1.0/checksums.json) · [Raw samples](.github/benchmarks/0.1.0/raw/) |', '',
        'The full dataset also includes minimum/maximum, variance, coefficient of variation, p25/p75, IQR, '
        'median absolute deviation, per-run sample counts, MiB/s for bulk workloads and separate absolute process peak RSS observations. '
        'All measured samples are retained. Cases with the smallest sampling budget contain 600 calls across 30 runs; the methods describe percentile resolution and host conditions.', '',
        '### 🔬 Reproduce the Campaign', '', '```bash',
        'python3 tools/benchmarks/build.py', 'python3 tools/benchmarks/campaign.py all',
        'python3 tools/benchmarks/analyze.py', 'python3 tools/benchmarks/publish_local.py', '```', '',
        'See the [benchmark guide](tools/benchmarks/README.md) and [methodology](doc/benchmarks.md) for build requirements, resume behavior and statistical definitions.', '', '---', '', '']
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
