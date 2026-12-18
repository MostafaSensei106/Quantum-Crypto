#!/usr/bin/env python3
"""Publish descriptive results from fully paired completed main trials only."""
import gzip
import hashlib
import json
from unittest.mock import patch
import numpy as np
from analyze import write_csv
from campaign import ROOT, OUT, write_json
from presentation import highlights, latency, scope
from publish_local import START, END
import plots


def main():
    manifest = json.loads((OUT/'manifest.json').read_text())
    counts = json.loads((OUT/'counts.json').read_text())
    matrix = {case['id']:case for case in manifest['matrix']}
    trials = [trial for trial in range(1,31) if all((OUT/'raw'/f'{layer}-{trial:02d}.jsonl.gz').exists()
              for layer in ('rust','dart_aot'))]
    if not trials: raise ValueError('No complete paired main trials')
    grouped = {(layer,case):[] for layer in ('rust','dart_aot') for case in matrix}
    for layer in ('rust','dart_aot'):
        for trial in trials:
            seen = set()
            with gzip.open(OUT/'raw'/f'{layer}-{trial:02d}.jsonl.gz','rt') as source:
                for record in map(json.loads,source):
                    if record.get('event')=='worker_start': continue
                    case = record['case_id']
                    if (case not in matrix or case in seen or record['trial']!=trial or record['layer']!=layer
                        or record['phase']!='measure' or record['validation']!='passed'):
                        raise ValueError('Invalid completed main trial')
                    values = record['samples_ns']
                    if len(values)!=counts[case]['samples'] or any(type(x)is not int or x<=0 for x in values):
                        raise ValueError('Invalid registered sample count/duration')
                    grouped[layer,case].append({'samples':np.array(values,dtype=np.uint64)})
                    seen.add(case)
            if seen!=set(matrix): raise ValueError('Incomplete case matrix')
    rows = []
    for layer in ('rust','dart_aot'):
        for case in matrix.values():
            runs = grouped[layer,case['id']]
            values = np.concatenate([r['samples'] for r in runs])
            quantiles = dict(zip(('p50_ns','p90_ns','p95_ns','p99_ns'),map(float,np.quantile(values,[.5,.9,.95,.99]))))
            rows.append(dict(case,layer=layer,status='interim main campaign',completed_trial_ids=trials,
                process_runs=len(trials),samples_per_run=len(runs[0]['samples']),samples_total=len(values),
                mean_ns=float(np.mean([r['samples'].mean() for r in runs])),sd_ns=float(values.std(ddof=1)),
                min_ns=float(values.min()),max_ns=float(values.max()),**quantiles,
                p90_eligible=len(values)>=100,p95_eligible=len(values)>=200,p99_eligible=len(values)>=1000,
                call_scope=scope(case,layer)))
    destination = OUT/'interim'
    destination.mkdir(exist_ok=True)
    write_json(destination/'summary.json',rows)
    write_csv(destination/'summary.csv',rows)
    write_json(destination/'provenance.json',dict(status='interim',trial_ids=trials,planned_trials=30,
        source_manifest='../manifest.json',confidence_intervals='withheld pending complete registered campaign',
        raw_sha256={f'{layer}-{trial:02d}.jsonl.gz':hashlib.sha256((OUT/'raw'/f'{layer}-{trial:02d}.jsonl.gz').read_bytes()).hexdigest()
                    for layer in ('rust','dart_aot') for trial in trials}))
    with patch.object(plots,'OUT',destination): plots.render(rows,grouped,interim_runs=len(trials))
    lines = [START,'','## ⚡ Performance Benchmarks','',
        '**0.1.0 · AMD Ryzen 7 5800H · CachyOS Linux · Rust release + Dart AOT / FFI**','',
        f'**Interim main-campaign results: {len(trials)} completed process runs per path**, covering all 182 workloads. These are measured main runs, excluding pilot observations. The registered 30-run campaign continues; confidence intervals and final paired ratios will be published after completion.','',
        '![Measured native and Dart AOT latency](.github/benchmarks/0.1.0/interim/figures/latency-overview.svg)','',
        'Public **Dart AOT / FFI** latency in **µs**. SD describes pooled call variation. Tail quantiles are shown only at N ≥100 for p90, ≥200 for p95 and ≥1000 for p99. Each row states its total call count and independent process count.','',
        '| Workload · input bytes | Mean ± SD | p50 | p90 | p95 | p99 | Calls / processes |',
        '| :--- | ---: | ---: | ---: | ---: | ---: | ---: |']
    for row in highlights(rows):
        lines.append(f"| {row['algorithm']} · {row['operation']} · {row['size']:,} | {latency(row,'mean_ns')} ± {latency(row,'sd_ns')} | "+
            ' | '.join(latency(row,key) for key in ('p50_ns','p90_ns','p95_ns','p99_ns'))+
            f" | {row['samples_total']:,} / {row['process_runs']} |")
    lines += ['','![Observed latency distributions](.github/benchmarks/0.1.0/interim/figures/latency-ecdf.svg)','',
        'Rust core and public Dart timings include different call boundaries; per-case scopes accompany the full dataset. All observations are retained.','',
        '[Complete interim CSV](.github/benchmarks/0.1.0/interim/summary.csv) · [JSON](.github/benchmarks/0.1.0/interim/summary.json) · [SVG / PDF / 300 DPI PNG](.github/benchmarks/0.1.0/interim/figures/) · [Provenance](.github/benchmarks/0.1.0/interim/provenance.json) · [Methods](doc/benchmarks.md) · [Live status](.github/benchmarks/0.1.0/status.json)','','---','','']
    replacement = '\n'.join(lines)
    path = ROOT/'README.md'
    original = path.read_text()
    path.write_text(original[:original.index(START)]+replacement+original[original.index(END):])
    (ROOT/'build/benchmarks/readme-section.sha256').write_text(hashlib.sha256(replacement.encode()).hexdigest()+'\n')
    (destination/'README.md').write_text(f'# Interim main-campaign results\n\n{len(trials)} completed paired trials; planned total 30. Pilot data is excluded. No confidence intervals are inferred yet.\n\n[Statistics](summary.csv) · [Provenance](provenance.json) · [Figures](figures/)\n')
    write_json(destination/'checksums.json',{str(p.relative_to(destination)):hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(destination.rglob('*')) if p.is_file() and p.name!='checksums.json'})
    print(f'Published {len(rows)} interim summaries from {len(trials)} paired main trials and six figure files into README.')


if __name__=='__main__': main()
