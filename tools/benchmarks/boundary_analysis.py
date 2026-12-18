"""Analysis for the three-path boundary experiment, independent of crypto data."""
import hashlib
import gzip
import io
import json
import os
import platform
import tarfile
from datetime import datetime
import numpy as np
from analyze import table, write_csv
from bench_stats import mean_interval, paired_ratio, summarize
from boundary import BUILD, OUT, LAYERS, MATRIX, read_records, check_inputs
from campaign import ROOT, write_json
from artifacts import archive_analysis


def analyze(manifest):
    check_inputs(manifest)
    counts = json.loads((OUT/'counts.json').read_text())
    grouped = {(layer,c['id']):{} for layer in LAYERS for c in MATRIX}
    identities = set()
    per_run = []
    timers = []
    for layer in LAYERS:
        for trial in range(1,31):
            header = None
            seen = set()
            for row in read_records(OUT/'raw'/f'{layer}-{trial:02d}.jsonl.gz'):
                if row.get('event')=='worker_start':
                    if row['layer']!=layer: raise ValueError('Wrong boundary header layer')
                    header = row
                    timers.append(dict(layer=layer,trial=trial,timer_floor_ns=row['timer_floor_ns']))
                    continue
                case = row['case_id']
                if (header is None or case not in counts or case in seen or row['layer']!=layer or
                    row['trial']!=trial or row['phase']!='measure' or row['validation']!='passed' or row['pid']!=header['pid']):
                    raise ValueError('Invalid boundary process/case identity')
                identity = (layer,case,row['pid'],header['environment_start']['utc'])
                if identity in identities: raise ValueError('Reused process for independent trial')
                identities.add(identity)
                seen.add(case)
                values = row['samples_ns']
                if len(values)!=counts[case]['samples'] or any(type(x)is not int or x<=0 for x in values):
                    raise ValueError('Invalid boundary call observations')
                if row['warmups']!=100 or len(row['batches'])!=3: raise ValueError('Wrong registered batch/warmup count')
                for batch in row['batches']:
                    if not (0<batch['operations']<=1000000 and batch['elapsed_ns']>0):
                        raise ValueError('Invalid throughput batch')
                    if batch['target_met']!=(batch['elapsed_ns']>=100000000) or batch['cap_reached']!=(batch['operations']==1000000):
                        raise ValueError('Invalid throughput duration/cap annotation')
                samples = np.array(values,dtype=np.uint64)
                rate = sum(b['operations'] for b in row['batches'])*1e9/sum(b['elapsed_ns'] for b in row['batches'])
                grouped[layer,case][trial] = dict(samples=samples,rate=rate)
                per_run.append(dict(layer=layer,case_id=case,trial=trial,pid=row['pid'],
                    process_start_utc=header['environment_start']['utc'],mean_ns=float(samples.mean()),
                    samples=len(samples),ops_per_second=rate,batches=row['batches'],
                    environment_before=row['environment_before'],environment_after=row['environment_after']))
            if seen!={c['id'] for c in MATRIX}: raise ValueError('Incomplete boundary matrix')
    rows = []
    for layer in LAYERS:
        for case in MATRIX:
            runs = grouped[layer,case['id']]
            if set(runs)!=set(range(1,31)): raise ValueError('Missing paired trial')
            row = dict(case,layer=layer,**summarize([runs[t]['samples'] for t in range(1,31)]),
                ops_per_second=float(np.mean([runs[t]['rate'] for t in range(1,31)])),
                call_scope=manifest['configuration'][{'rust':'rust_scope','dart_aot_sync':'sync_scope','dart_aot_async':'async_scope'}[layer]])
            rates = np.array([runs[t]['rate'] for t in range(1,31)])
            batches = [batch for r in per_run if r['layer']==layer and r['case_id']==case['id'] for batch in r['batches']]
            row.update(ops_per_second_ci95=mean_interval(rates),ops_per_second_sd=float(rates.std(ddof=1)),
                throughput_batches_at_cap=sum(b['cap_reached'] for b in batches),
                throughput_batches_below_target=sum(not b['target_met'] for b in batches),
                throughput_batch_min_ns=min(b['elapsed_ns'] for b in batches),
                throughput_batch_max_ns=max(b['elapsed_ns'] for b in batches))
            snapshots = [r[key] for r in per_run if r['layer']==layer and r['case_id']==case['id']
                         for key in ('environment_before','environment_after')]
            frequencies = [int(e['frequency_khz']) for e in snapshots if str(e.get('frequency_khz','')).isdigit()]
            temperatures = [v for e in snapshots for v in e.get('cpu_temperature_c',{}).values()]
            row.update(frequency_khz_min=min(frequencies,default=None),frequency_khz_max=max(frequencies,default=None),
                temperature_c_min=min(temperatures,default=None),temperature_c_max=max(temperatures,default=None),
                environment_observation='Controller snapshots at receipt of start marker and result; no thermal exclusions')
            if case['size']:
                row.update(mib_per_second=float(rates.mean()*case['size']/1048576),
                    mib_per_second_ci95=[v*case['size']/1048576 for v in mean_interval(rates)])
            native = [float(grouped['rust',case['id']][t]['samples'].mean()) for t in range(1,31)]
            current = [float(runs[t]['samples'].mean()) for t in range(1,31)]
            reference_ratio = paired_ratio(native,current)
            row.update(path_rust_mean_ratio=reference_ratio['dart_rust_mean_ratio'],
                       path_rust_mean_ratio_ci95=reference_ratio['dart_rust_mean_ratio_ci95'])
            async_ratio = paired_ratio(
                [float(grouped['dart_aot_sync',case['id']][t]['samples'].mean()) for t in range(1,31)],
                [float(grouped['dart_aot_async',case['id']][t]['samples'].mean()) for t in range(1,31)])
            row.update(async_sync_mean_ratio=async_ratio['dart_rust_mean_ratio'],
                       async_sync_mean_ratio_ci95=async_ratio['dart_rust_mean_ratio_ci95'])
            rows.append(row)
    write_json(OUT/'summary.json',rows)
    write_csv(OUT/'summary.csv',rows)
    write_json(OUT/'per-run.json',per_run)
    write_json(OUT/'timer-observations.json',timers)
    write_csv(OUT/'per-run.csv',per_run)
    (OUT/'tables').mkdir(exist_ok=True)
    for layer in LAYERS:
        (OUT/'tables'/f'{layer}.md').write_text(table(rows,layer))
        (OUT/'tables'/f'{layer}.tex').write_text(table(rows,layer,latex=True))
    os.environ.setdefault('MPLCONFIGDIR','/tmp/quantum-crypto-matplotlib')
    os.environ['SOURCE_DATE_EPOCH'] = str(int(datetime.fromisoformat(manifest['registered_utc']).timestamp()))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import plots
    plt.rcParams.update({'pdf.fonttype':42,'svg.fonttype':'none','svg.hashsalt':'quantum-crypto-boundary-v1'})
    fig,ax = plt.subplots(figsize=(8,4.5),layout='constrained')
    for layer,color in zip(LAYERS,('#225ea8','#238b45','#d95f02')):
        series = [r for r in rows if r['layer']==layer and r['operation']=='Echo']
        x = [r['size'] for r in series]
        y = [r['mean_ns']/1000 for r in series]
        low,high = np.array([r['mean_ci95_ns'] for r in series]).T/1000
        label = {'rust':'Rust owned-input reference','dart_aot_sync':'Dart AOT · synchronous',
                 'dart_aot_async':'Dart AOT · asynchronous'}[layer]
        ax.plot(x,y,marker='o',label=label,color=color)
        ax.fill_between(x,low,high,color=color,alpha=.12)
    ax.set(xscale='symlog',yscale='log',xlabel='Echo input size (bytes; zero included)',ylabel='Mean completed-call latency (µs)',
           title='Rust / synchronous bridge / asynchronous bridge · 30 process runs')
    ax.legend()
    ax.grid(True,alpha=.2)
    ax.set_xticks([0,1024,65536,1048576],['0 B','1 KiB','64 KiB','1 MiB'])
    original_out = plots.OUT
    try:
        plots.OUT = OUT
        plots.save(fig,'boundary-echo')
    finally:
        plots.OUT = original_out
    archive = OUT/'measurement-source.tar.gz'
    with archive.open('wb') as raw, gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,filename='') as compressed:
        with tarfile.open(fileobj=compressed,mode='w') as target:
            for name in sorted(manifest['source_sha256']):
                data = (BUILD/'sources'/name).read_bytes()
                item = tarfile.TarInfo(name)
                item.size,item.mode,item.mtime = len(data),0o644,0
                target.addfile(item,io.BytesIO(data))
    text = '''# Boundary diagnostics: Quantum-Crypto 0.1.0

This independent experiment uses 30 paired trials for Rust, Dart AOT synchronous calls and Dart AOT asynchronous calls. Each trial starts a separate process for each path; layer order rotates and case order is shuffled with seed 106 + trial. No-op performs no cryptography; echo returns unchanged owned bytes at 0 B, 1 KiB, 64 KiB and 1 MiB. The measured shared library is copied byte-for-byte from a cargokit Linux release consumer bundle; compiler invocations and target/profile settings are retained in build-verification.json.

Rust echo includes construction of an owned input vector. Dart includes generated bridge conversion; only the asynchronous path awaits a Future. These are complete call paths, including harness dispatch and timer work. The ratios compare these paths, rather than attributing every difference to byte copying. Native no-op is near timer/dispatch resolution; timer-floor observations are retained without subtraction.

Pilot data selects common sample counts, targeting one second for the slowest path with 1000–20000 calls per process. Each case uses 100 warmups and three independent throughput batches, each targeting 100 ms with a one-million-call cap. Actual duration and cap/target flags are retained. Batch timing includes loop-clock checks and result consumption; Dart memory reclamation follows runtime GC. Before/after environmental observations are controller snapshots on receipt of case markers and results. No automatic exclusions or throttling claims are made.

Mean confidence intervals bootstrap 30 process means; median intervals resample whole process clusters and recompute the pooled median. Paired ratio intervals resample matched trial IDs. All intervals are percentile 95% intervals with 10000 replicates and seed 106. Tail display thresholds are p90 ≥100, p95 ≥200 and p99 ≥1000 observations. No samples are discarded. Raw calls, timer observations, per-run environmental observations and full statistics accompany this report. This experiment does not record GC events or isolate CPU-copy cost from scheduling and conversion.

![Echo call latency](figures/boundary-echo.svg)

'''
    comparison = ['## Paired asynchronous / synchronous ratios', '',
        '| Case / input bytes | Ratio of process means | Paired 95% CI |', '|---|---:|---:|']
    for row in rows:
        if row['layer']!='dart_aot_async': continue
        low,high = row['async_sync_mean_ratio_ci95']
        comparison.append(f"| {row['operation']} / {row['size']} | {row['async_sync_mean_ratio']:.3f} | [{low:.3f}, {high:.3f}] |")
    (OUT/'README.md').write_text(text+'\n'.join(comparison)+'\n\n'+
        '\n'.join('## '+layer+'\n\n'+table(rows,layer) for layer in LAYERS))
    (ROOT/'doc/benchmarks-boundary.md').write_text('# FFI boundary diagnostics\n\n[Methods, results and full tables](../.github/benchmarks/0.1.0-boundary-v1/README.md) · [Build verification](../.github/benchmarks/0.1.0-boundary-v1/build-verification.json) · [CSV](../.github/benchmarks/0.1.0-boundary-v1/summary.csv)\n')
    analysis_sources = archive_analysis(OUT/'analysis-source.tar.gz')
    write_json(OUT/'analysis-environment.json',dict(python=platform.python_version(),numpy=np.__version__,matplotlib=matplotlib.__version__,
        sources=analysis_sources))
    checksums = {str(p.relative_to(OUT)):hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(OUT.rglob('*')) if p.is_file() and p.name not in ('checksums.json','status.json','completion.json','.gitignore')
        and not p.name.endswith(('.log','.partial.jsonl','.tmp'))}
    write_json(OUT/'checksums.json',checksums)
    print('Boundary analysis complete: 15 summaries from 90 process runs.')
