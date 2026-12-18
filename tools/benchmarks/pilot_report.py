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
                    iqr_ns=float(q[2]-q[0]), signature_bytes=r.get('signature_bytes'), status='preliminary pilot',
                    p90_eligible=False,p95_eligible=False,p99_eligible=False)
                rows.append(row)
                grouped[layer, r['case_id']] = [{'samples':values}]
        if seen != set(cases): raise ValueError('Incomplete pilot matrix')
    write_json(destination/'summary.json', rows)
    write_csv(destination/'summary.csv', rows)
    # The common plotting path omits intervals and throughput for pilot data.
    with patch.object(plots, 'OUT', destination):
        plots.render([dict(r, mean_ci95_ns=[r['mean_ns'],r['mean_ns']]) for r in rows], grouped, pilot=True)
    intro = '''# Quantum-Crypto 0.1.0 preliminary benchmark observations

AMD Ryzen 7 5800H; CachyOS Linux x86-64. Rust release and standalone Dart AOT/FFI were measured separately. Each layer completed all 182 cases in one process, with one warmup and five individual timed calls per case. These are pilot observations, not the planned 30-process research results. No confidence intervals, independent throughput rates or RSS estimates are inferred from this pilot. Tail quantiles are not displayed for this five-call pilot.

Times use monotonic timers. Fixture setup and correctness validation are outside the timed region. All case controls passed. The dataset manifest records the compiler versions, binary/source hashes, CPU affinity and environment. Native core and Dart public-facade call boundaries include different orchestration work. Full 30-run collection remains active; it will replace these preliminary tables after validation.

All latency values below are microseconds. SD is the sample standard deviation; quantiles use linear interpolation. Every measured call is retained. Complete unrounded statistics: [CSV](summary.csv), [JSON](summary.json). Raw observations: [Rust](../pilot/rust-00.jsonl.gz), [Dart AOT](../pilot/dart_aot-00.jsonl.gz). Provenance: [manifest](../manifest.json).

'''
    for layer in ('rust', 'dart_aot'):
        table = [intro, '| Family | Algorithm / input / chunk (bytes) | Operation | Mean ± SD | Min | Max | p50 | Calls / processes |',
                 '|---|---|---|---:|---:|---:|---:|---:|']
        for row in rows:
            if row['layer'] != layer: continue
            table.append(f"| {row['family']} | {row['algorithm']} / {row['size']} / {row['chunk']} | {row['operation']} | {row['mean_ns']/1000:.3f} ± {row['sd_ns']/1000:.3f} | " + ' | '.join(f"{row[key]/1000:.3f}" for key in ('min_ns','max_ns','p50_ns')) + ' | 5 / 1 |')
        (destination/f'{layer}.md').write_text('\n'.join(table)+'\n')
    (destination/'README.md').write_text(intro+'Archived tables: [Rust](rust.md), [Dart AOT](dart_aot.md). Tail percentiles are omitted because each case contains five calls. These files are excluded from the final campaign statistics.\n')
    checksums = {str(p.relative_to(destination)):hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(destination.rglob('*')) if p.is_file() and p.name != 'checksums.json'}
    for name in ('manifest.json', 'pilot/rust-00.jsonl.gz', 'pilot/dart_aot-00.jsonl.gz'):
        checksums['../'+name] = hashlib.sha256((OUT/name).read_bytes()).hexdigest()
    write_json(destination/'checksums.json', checksums)
    print('Archived 364 pilot rows; README and publication documents were not modified.')


if __name__ == '__main__': main()
