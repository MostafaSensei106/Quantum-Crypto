#!/usr/bin/env python3
"""Export completed pilot observations without treating them as 30-run results."""
import gzip
import hashlib
import json
from pathlib import Path
from unittest.mock import patch
import numpy as np
from campaign import ROOT, OUT, write_json
from analyze import write_csv
import plots
from publish_local import START, END, FAMILIES, PILOT_CHANGELOG


def main():
    destination = OUT / 'preliminary'
    destination.mkdir(exist_ok=True)
    manifest = json.loads((OUT / 'manifest.json').read_text())
    cases = {c['id']: c for c in manifest['matrix']}
    rows, grouped = [], {}
    for layer in ('rust', 'dart_aot'):
        seen = set()
        with gzip.open(OUT / 'pilot' / f'{layer}-00.jsonl.gz', 'rt') as source:
            for r in map(json.loads, source):
                if 'case_id' not in r: continue
                if r['validation'] != 'passed' or r['case_id'] in seen:
                    raise ValueError('Invalid pilot result')
                seen.add(r['case_id'])
                values = np.asarray(r['samples_ns'], dtype=float)
                if len(values) != 5 or np.any(values <= 0): raise ValueError('Expected five positive pilot samples')
                q = np.quantile(values, [.25, .5, .75, .9, .95, .99])
                mean, sd = float(values.mean()), float(values.std(ddof=1))
                row = dict(cases[r['case_id']], layer=layer, process_runs=1, samples_total=5,
                    warmups=1, mean_ns=mean, sd_ns=sd, variance_ns2=float(values.var(ddof=1)),
                    cv=sd/mean, min_ns=float(values.min()), max_ns=float(values.max()),
                    **dict(zip(('p25_ns','p50_ns','p75_ns','p90_ns','p95_ns','p99_ns'),map(float,q))),
                    iqr_ns=float(q[2]-q[0]), signature_bytes=r.get('signature_bytes'), status='preliminary pilot')
                rows.append(row)
                grouped[layer, r['case_id']] = [{'samples':values}]
        if seen != set(cases): raise ValueError('Incomplete pilot matrix')
    write_json(destination/'summary.json', rows)
    write_csv(destination/'summary.csv', rows)
    # The common plotting path omits intervals and throughput for pilot data.
    with patch.object(plots, 'OUT', destination):
        plots.render([dict(r, mean_ci95_ns=[r['mean_ns'],r['mean_ns']]) for r in rows], grouped, pilot=True)
    intro = '''# Quantum-Crypto 0.1.0 preliminary benchmark observations

AMD Ryzen 7 5800H; CachyOS Linux x86-64. Rust release and standalone Dart AOT/FFI were measured separately. Each layer completed all 182 cases in one process, with one warmup and five individual timed calls per case. These are pilot observations, not the planned 30-process research results. No confidence intervals, independent throughput rates or RSS estimates are inferred from this pilot. The empirical p90/p95/p99 values interpolate only five calls and have limited tail resolution.

Times use monotonic timers. Fixture setup and correctness validation are outside the timed region. All case controls passed. The dataset manifest records the compiler versions, binary/source hashes, CPU affinity and environment. Native core and Dart public-facade call boundaries include different orchestration work. Full 30-run collection remains active; it will replace these preliminary tables after validation.

All latency values below are microseconds. SD is the sample standard deviation; quantiles use linear interpolation. Every measured call is retained. Complete unrounded statistics: [CSV](summary.csv), [JSON](summary.json). Raw observations: [Rust](../pilot/rust-00.jsonl.gz), [Dart AOT](../pilot/dart_aot-00.jsonl.gz). Provenance: [manifest](../manifest.json).

'''
    readme_lines = [START, '', '## ⚡ Performance Benchmarks', '',
        '**0.1.0 · AMD Ryzen 7 5800H · CachyOS Linux · Rust release + Dart AOT / FFI**', '',
        '**Preliminary pilot:** all 182 workloads completed through both paths. Each case has one warmup and five timed calls in one process per layer. The 30-process research campaign is still running; these pilot observations have no process-level confidence intervals. p90/p95/p99 interpolate five observations.', '',
        '![0.1.0 pilot latency](.github/benchmarks/0.1.0/preliminary/figures/latency-overview.svg)', '',
        'Times below are **µs** for the public **Dart AOT / FFI** path. SD describes five calls. Input and chunk sizes are bytes.', '']
    for layer in ('rust', 'dart_aot'):
        table = [intro, '| Family | Algorithm / input / chunk (bytes) | Operation | Mean ± SD | Min | Max | p50 | p90 | p95 | p99 |',
                 '|---|---|---|---:|---:|---:|---:|---:|---:|---:|']
        for r in rows:
            if r['layer'] != layer: continue
            table.append(f"| {r['family']} | {r['algorithm']} / {r['size']} / {r['chunk']} | {r['operation']} | {r['mean_ns']/1000:.3f} ± {r['sd_ns']/1000:.3f} | " + ' | '.join(f"{r[k]/1000:.3f}" for k in ('min_ns','max_ns','p50_ns','p90_ns','p95_ns','p99_ns')) + ' |')
        (destination/f'{layer}.md').write_text('\n'.join(table)+'\n')
    for family, title in FAMILIES.items():
        readme_lines += [f'<details>\n<summary><strong>{title}</strong></summary>', '',
            '| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |',
            '| :--- | :--- | ---: | ---: | ---: | ---: | ---: |']
        for r in rows:
            if r['layer'] != 'dart_aot' or r['family'] != family: continue
            name = r['algorithm'] + (f" · {r['size']:,} B" if r['size'] else '') + (f" / {r['chunk']:,} B" if r['chunk'] else '')
            readme_lines.append(f"| **{name}** | {r['operation']} | {r['mean_ns']/1000:,.3f} ± {r['sd_ns']/1000:,.3f} | " + ' | '.join(f"{r[k]/1000:,.3f}" for k in ('p50_ns','p90_ns','p95_ns','p99_ns')) + ' |')
        readme_lines += ['', '</details>', '']
    readme_lines += ['[Full Rust table](.github/benchmarks/0.1.0/preliminary/rust.md) · [Full Dart AOT table](.github/benchmarks/0.1.0/preliminary/dart_aot.md) · [CSV](.github/benchmarks/0.1.0/preliminary/summary.csv) · [JSON](.github/benchmarks/0.1.0/preliminary/summary.json) · [SVG / PDF / 300 DPI PNG](.github/benchmarks/0.1.0/preliminary/figures/) · [Reproduction guide](tools/benchmarks/README.md)', '', '---', '', '']
    readme = ROOT/'README.md'
    original = readme.read_text()
    replacement = '\n'.join(readme_lines)
    readme.write_text(original[:original.index(START)]+replacement+original[original.index(END):])
    (ROOT/'build/benchmarks/readme-section.sha256').write_text(hashlib.sha256(replacement.encode()).hexdigest()+'\n')
    (destination/'README.md').write_text(intro+'![Pilot latency](figures/latency-overview.svg)\n\n![Pilot distributions](figures/latency-ecdf.svg)\n')
    (ROOT/'doc/benchmarks.md').write_text('# Quantum-Crypto 0.1.0 benchmarks\n\n[Current preliminary observations](../.github/benchmarks/0.1.0/preliminary/README.md) replace the historical tables. All 182 workloads completed through Rust release and Dart AOT/FFI. Each case currently has five timed pilot calls in one process per layer; these are preliminary observations.\n\nThe 30-process research campaign is active. [Live measurement status](../.github/benchmarks/0.1.0/status.json), [completion state](../.github/benchmarks/0.1.0/completion.json), [manifest](../.github/benchmarks/0.1.0/manifest.json), and [reproduction guide](../tools/benchmarks/README.md). Final independent-process statistics, throughput and fresh-process memory results will replace the pilot tables after completion.\n')
    (ROOT/'doc/benchmarks-legacy.md').write_text('# Benchmark history\n\nThe [0.1.0 dataset](benchmarks.md) replaces earlier tables. Older documentation remains available in Git history.\n')
    changelog = ROOT/'CHANGELOG.md'
    content = changelog.read_text()
    if PILOT_CHANGELOG not in content:
        changelog.write_text(content.replace('## 0.1.0\n', '## 0.1.0\n\n'+PILOT_CHANGELOG+'\n', 1))
    checksums = {str(p.relative_to(destination)):hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(destination.rglob('*')) if p.is_file() and p.name != 'checksums.json'}
    for name in ('manifest.json', 'pilot/rust-00.jsonl.gz', 'pilot/dart_aot-00.jsonl.gz'):
        checksums['../'+name] = hashlib.sha256((OUT/name).read_bytes()).hexdigest()
    write_json(destination/'checksums.json', checksums)
    print('Exported 364 preliminary rows and six figure files; updated only benchmark documentation.')


if __name__ == '__main__': main()
