#!/usr/bin/env python3
"""Independent 30-trial, three-path boundary campaign; never reuse crypto data."""
import argparse
import fcntl
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import random
import subprocess
import sys
import time
from campaign import ROOT, choose_cpus, environment, now, read, write_json

OUT = ROOT/'.github/benchmarks/0.1.0-boundary-v1'
BUILD = ROOT/'build/benchmarks/boundary-v1'
LAYERS = ('rust','dart_aot_sync','dart_aot_async')
MATRIX = [dict(id='boundary__Noop__0',family='boundary',algorithm='FFI diagnostic',operation='Noop',size=0,chunk=0)] + [
    dict(id=f'boundary__Echo__{size}',family='boundary',algorithm='FFI diagnostic',operation='Echo',size=size,chunk=0)
    for size in (0,1024,65536,1048576)]


def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def register():
    path = OUT/'manifest.json'
    if path.exists():
        manifest = json.loads(path.read_text())
        check_inputs(manifest)
        return manifest
    proof = json.loads((OUT/'build-verification.json').read_text())
    if proof['consumer_library_sha256'] != sha(BUILD/'libquantum_crypto.so'):
        raise ValueError('Consumer build identity mismatch')
    cpu,controller,siblings = choose_cpus()
    sources = []
    for folder in ('rust/src','lib'):
        sources.extend(p for p in (ROOT/folder).rglob('*') if p.suffix in ('.rs','.dart'))
    sources += [ROOT/p for p in ('rust/Cargo.toml','rust/Cargo.lock','pubspec.yaml','pubspec.lock',
        'tools/benchmarks/boundary.py','tools/benchmarks/campaign.py','tools/benchmarks/boundary_aot.dart',
        'tools/benchmarks/boundary_native/src/main.rs','tools/benchmarks/boundary_native/Cargo.toml',
        'tools/benchmarks/boundary_native/Cargo.lock')]
    expected = {}
    for source in sources:
        relative = source.relative_to(ROOT)
        target = BUILD/'sources'/relative
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(source.read_bytes())
        expected[str(relative)] = sha(target)
    manifest = dict(schema=1,campaign='0.1.0-boundary-v1',registered_utc=now(),trials_per_layer=30,
        layers=LAYERS,matrix=MATRIX,benchmark_cpu=cpu,controller_cpu=controller,smt_siblings=siblings,
        source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        source_sha256=expected,binary_sha256={name:sha(BUILD/name) for name in ('rust','dart_aot','libquantum_crypto.so')},
        environment=environment(cpu),kernel=subprocess.check_output(['uname','-srmo'],text=True).strip(),
        lscpu=subprocess.check_output(['lscpu','--json'],text=True),os_release=read('/etc/os-release'),
        meminfo=(read('/proc/meminfo') or '').splitlines()[:3],compiler_versions=proof['compiler_versions'],
        configuration=dict(bootstrap_seed=106,bootstrap_replicates=10000,warmups=100,
            pilot_samples=5,target_latency_ns=1000000000,min_samples=1000,max_samples=20000,
            throughput_target_ns=100000000,throughput_cap=1000000,throughput_batches=3,
            timer_subtraction=False,layer_order='rotate three paths by trial index',
            rust_scope='Non-inlined Rust function through black_box; echo input.to_vec ownership construction included; prior output drop after timestamp',
            sync_scope='Generated synchronous bridge API; no await in timed sync branch; input/output conversion included',
            async_scope='Generated Future API awaited directly through a non-async forwarding function; scheduling and conversion included',
            throughput_scope='Per-call loop timer checks and result consumption included; Dart output reclamation follows runtime GC',
            exclusions='none'))
    write_json(path,manifest)
    return manifest


def check_inputs(manifest):
    for name,expected in manifest['binary_sha256'].items():
        if sha(BUILD/name) != expected: raise ValueError(f'Frozen boundary binary changed: {name}')
    for name,expected in manifest['source_sha256'].items():
        if sha(BUILD/'sources'/name) != expected: raise ValueError(f'Frozen boundary source changed: {name}')
        if name.endswith('.py') and sha(ROOT/name)!=expected:
            raise ValueError(f'Running boundary controller differs from registration: {name}')


def read_records(path):
    with gzip.open(path,'rt') as stream: return [json.loads(line) for line in stream]


def worker(layer, phase, trial, cases, cpu):
    directory = OUT/('raw' if phase=='measure' else phase)
    directory.mkdir(parents=True,exist_ok=True)
    final = directory/f'{layer}-{trial:02d}.jsonl.gz'
    ids = {c['id'] for c in cases}
    if final.exists():
        records = read_records(final)
        if {r['case_id'] for r in records if 'samples_ns' in r} != ids: raise ValueError('Incomplete completed worker')
        return records
    journal = directory/f'{layer}-{trial:02d}.partial.jsonl'
    records = [json.loads(line) for line in journal.read_text().splitlines()] if journal.exists() else []
    done = {r['case_id'] for r in records if 'samples_ns' in r}
    remaining = [dict(c,mode='sync' if layer=='dart_aot_sync' else 'async') for c in cases if c['id'] not in done]
    if remaining:
        binary = BUILD/('rust' if layer=='rust' else 'dart_aot')
        env = dict(os.environ,QC_BOUNDARY_LIBRARY=str(BUILD/'libquantum_crypto.so'))
        with journal.open('a',buffering=1) as target, (directory/f'{layer}-{trial:02d}.stderr.log').open('a') as errors:
            process = subprocess.Popen([str(binary)],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=errors,text=True,env=env,preexec_fn=lambda:os.sched_setaffinity(0,{cpu}))
            process.stdin.write(json.dumps(dict(phase=phase,trial=trial,cases=remaining)))
            process.stdin.close()
            before = {}
            try:
                for line in process.stdout:
                    row = json.loads(line)
                    snapshot = environment(cpu)
                    if row.get('event')=='case_start':
                        before[row['case_id']] = snapshot
                        continue
                    row['environment'] = snapshot
                    if row.get('event')=='worker_start':
                        row['environment_start'] = snapshot
                    else:
                        case = next((c for c in remaining if c['id']==row.get('case_id')),None)
                        if case is None or case['id'] in done or row['layer']!=layer or row['trial']!=trial or row['phase']!=phase:
                            raise ValueError('Invalid boundary worker identity')
                        if len(row['samples_ns'])!=case['samples'] or any(type(x)is not int or x<=0 for x in row['samples_ns']):
                            raise ValueError('Invalid boundary samples')
                        row.update(validation='passed',environment_before=before.get(case['id']),environment_after=snapshot)
                        if row['environment_before'] is None: raise ValueError('Missing case-start environment')
                        done.add(case['id'])
                        write_json(OUT/'status.json',dict(phase=phase,trial=trial,layer=layer,completed_cases=len(done),updated_utc=now()))
                        print(f'{phase} {trial:02d} {layer} {len(done)}/5 {case["id"]}',flush=True)
                    target.write(json.dumps(row,separators=(',',':'))+'\n')
                    records.append(row)
                if process.wait()!=0 or done!=ids: raise RuntimeError(f'Boundary worker failed: {layer} {trial}')
            except BaseException:
                process.terminate()
                process.wait(timeout=30)
                raise
    temporary = final.with_suffix('.tmp')
    temporary.write_bytes(gzip.compress(journal.read_bytes(),mtime=0))
    temporary.replace(final)
    journal.unlink()
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase',choices=('validate','pilot','measure','analyze','all'))
    phase = parser.parse_args().phase
    lock = (BUILD/'campaign.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
    manifest = register()
    os.sched_setaffinity(0,{manifest['controller_cpu']})
    for step in ('validate','pilot','measure','analyze') if phase=='all' else (phase,):
        check_inputs(manifest)
        if step in ('validate','pilot'):
            cases = [dict(c,samples=1 if step=='validate' else 5,warmups=0 if step=='validate' else 1) for c in MATRIX]
            cpu = manifest['controller_cpu'] if step=='validate' else manifest['benchmark_cpu']
            results = [r for layer in LAYERS for r in worker(layer,step,0,cases,cpu) if 'samples_ns' in r]
            if step=='pilot':
                counts = {}
                for case in MATRIX:
                    slow = max(sorted(r['samples_ns'])[2] for r in results if r['case_id']==case['id'])
                    counts[case['id']] = dict(samples=min(20000,max(1000,math.ceil(1e9/slow))),warmups=100)
                write_json(OUT/'counts.json',counts)
        elif step=='measure':
            counts = json.loads((OUT/'counts.json').read_text())
            for trial in range(1,31):
                check_inputs(manifest)
                cases = [dict(c,**counts[c['id']]) for c in MATRIX]
                random.Random(106+trial).shuffle(cases)
                offset = (trial-1)%3
                for layer in LAYERS[offset:]+LAYERS[:offset]:
                    worker(layer,step,trial,cases,manifest['benchmark_cpu'])
        else:
            from boundary_analysis import analyze
            analyze(manifest)
    write_json(OUT/'completion.json',dict(stage='completed' if phase in ('all','analyze') else phase,updated_utc=now()))


if __name__=='__main__':
    try: main()
    except Exception as error:
        write_json(OUT/'completion.json',dict(stage='failed',error=str(error),updated_utc=now()))
        raise
