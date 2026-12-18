#!/usr/bin/env python3
"""Resumable, paired 30-process measurement campaign for Quantum-Crypto 0.1.0.

Builds are separate from measurements. No network, governor, boost or SMT changes
are performed. Every case emits raw latencies, independent throughput batches,
validation status and environmental observations.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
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
from matrix import build_matrix

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'.github/benchmarks/0.1.0'
BINARIES={'rust':ROOT/'tools/benchmarks/native/target/release/quantum-crypto-research-bench',
          'dart_aot':ROOT/'build/benchmarks/dart_aot'}
LIBRARY=ROOT/'rust/target/release/libquantum_crypto.so'
LAYERS=('rust','dart_aot')

def now(): return datetime.now(timezone.utc).isoformat()
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path):
    try: return Path(path).read_text().strip()
    except (OSError,ValueError): return None

def write_json(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_suffix(path.suffix+'.tmp')
    temporary.write_text(json.dumps(value,indent=2)+'\n');temporary.replace(path)

def environment(cpu):
    cpu_path=Path(f'/sys/devices/system/cpu/cpu{cpu}/cpufreq')
    temperatures={}
    for hw in Path('/sys/class/hwmon').glob('hwmon*'):
        name=read(hw/'name')
        if name not in ('k10temp','zenpower','coretemp'): continue
        for item in hw.glob('temp*_input'):
            value=read(item)
            if value and value.lstrip('-').isdigit(): temperatures[f'{name}:{read(item.with_name(item.stem.replace("_input","_label"))) or item.stem}']=int(value)/1000
    ac={str(p.parent.name):read(p) for p in Path('/sys/class/power_supply').glob('*/online')}
    return {'utc':now(),'frequency_khz':read(cpu_path/'scaling_cur_freq'),
            'governor':read(cpu_path/'scaling_governor'),'driver':read(cpu_path/'scaling_driver'),
            'energy_performance_preference':read(cpu_path/'energy_performance_preference'),
            'boost':read('/sys/devices/system/cpu/cpufreq/boost'),'smt':read('/sys/devices/system/cpu/smt/control'),
            'cpu_temperature_c':temperatures,'ac_online':ac,'loadavg':read('/proc/loadavg'),
            'cpu_stat':(read('/proc/stat') or '').splitlines()[:1],
            'cpu_pressure':read('/proc/pressure/cpu')}

def choose_cpus():
    groups={}
    for cpu in sorted(os.sched_getaffinity(0)):
        path=Path(f'/sys/devices/system/cpu/cpu{cpu}/topology')
        identity=(read(path/'physical_package_id'),read(path/'core_id'))
        groups.setdefault(identity,[]).append(cpu)
    ordered=sorted(groups.values(),key=lambda x:min(x))
    if len(ordered)<2: raise RuntimeError('Two physical cores are required to separate controller and benchmark')
    return min(ordered[-1]),min(ordered[0]),ordered[-1]

def fingerprint():
    paths=[]
    for folder in ('rust/src','lib','tools/benchmarks/native/src'):
        paths.extend(p for p in (ROOT/folder).rglob('*') if p.is_file() and p.suffix in ('.rs','.dart'))
    paths += [ROOT/p for p in ('rust/Cargo.toml','rust/Cargo.lock','pubspec.yaml','pubspec.lock','tools/benchmarks/aot.dart',
                               'tools/benchmarks/aot_workloads.dart','tools/benchmarks/campaign.py','tools/benchmarks/matrix.py',
                               'tools/benchmarks/native/Cargo.toml','tools/benchmarks/native/Cargo.lock')]
    sources={str(p.relative_to(ROOT)):sha(p) for p in sorted(paths)}
    binaries={name:sha(path) for name,path in BINARIES.items()}
    binaries['shared_library']=sha(LIBRARY)
    return {'sources':sources,'binaries':binaries}

def existing_records(journal):
    if not journal.exists(): return []
    records=[]
    for line in journal.read_text().splitlines():
        try: records.append(json.loads(line))
        except json.JSONDecodeError: raise RuntimeError(f'Incomplete journal line: {journal}; preserve it for investigation')
    return records

def run_worker(layer,phase,trial,cases,cpu,directory):
    directory.mkdir(parents=True,exist_ok=True)
    final=directory/f'{layer}-{trial:02d}.jsonl.gz'
    journal=directory/f'{layer}-{trial:02d}.partial.jsonl'
    if final.exists():
        with gzip.open(final,'rt') as f: records=[json.loads(line) for line in f]
        completed={r['case_id'] for r in records if 'case_id' in r}
        if completed!={c['id'] for c in cases}: raise RuntimeError(f'Wrong completed matrix: {final}')
        return records
    records=existing_records(journal)
    done={r['case_id'] for r in records if 'case_id' in r}
    remaining=[c for c in cases if c['id'] not in done]
    if remaining:
        error_file=directory/f'{layer}-{trial:02d}.stderr.log'
        with journal.open('a',buffering=1) as output,error_file.open('a') as errors:
            start=environment(cpu)
            process=subprocess.Popen([str(BINARIES[layer])],cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                     stderr=errors,text=True,bufsize=1,preexec_fn=lambda:os.sched_setaffinity(0,{cpu}))
            process.stdin.write(json.dumps({'phase':phase,'trial':trial,'cases':remaining}));process.stdin.close()
            try:
                for line in process.stdout:
                    if not line.strip(): continue
                    try: record=json.loads(line)
                    except json.JSONDecodeError:
                        errors.write(line);errors.flush();continue
                    record['environment']=environment(cpu)
                    if record.get('event')=='worker_start': record['environment_start']=start
                    else:
                        expected=next((c for c in remaining if c['id']==record.get('case_id')),None)
                        if expected is None or record['case_id'] in done: raise RuntimeError('Unexpected/duplicate case output')
                        if record.get('phase')!=phase or record.get('trial')!=trial or record.get('layer')!=layer: raise RuntimeError('Worker identity mismatch')
                        if phase!='memory' and (len(record['samples_ns'])!=expected['samples'] or any(n<=0 for n in record['samples_ns'])):
                            raise RuntimeError('Invalid or missing raw latency samples')
                        record['validation']='passed';done.add(record['case_id'])
                        write_json(OUT/'status.json',{'updated_utc':now(),'phase':phase,'trial':trial,'layer':layer,
                            'completed_cases_in_worker':len(done),'cases_in_worker':len(cases),'last_case':record['case_id']})
                        print(f'{phase} trial {trial:02d} {layer}: {len(done)}/{len(cases)} {record["case_id"]}',flush=True)
                    output.write(json.dumps(record,separators=(',',':'))+'\n');output.flush();records.append(record)
                code=process.wait()
                if code: raise RuntimeError(f'{layer} exited {code}; see {error_file}')
                if done!={c['id'] for c in cases}: raise RuntimeError(f'Incomplete case outputs: {layer} {trial}')
            except BaseException:
                process.terminate()
                process.wait(timeout=30)
                raise
    with final.with_suffix('.tmp').open('wb') as target:
        target.write(gzip.compress(journal.read_bytes(),mtime=0))
    final.with_suffix('.tmp').replace(final)
    journal.unlink()
    return records

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase',choices=('validate','pilot','measure','memory','all'))
    parser.add_argument('--trials',type=int,default=30)
    args=parser.parse_args()
    if args.trials!=30: raise RuntimeError('The registered research campaign requires 30 independent trials')
    OUT.mkdir(parents=True,exist_ok=True)
    cpu,controller,siblings=choose_cpus()
    os.sched_setaffinity(0,{controller})
    matrix=build_matrix()
    current=fingerprint()
    manifest_path=OUT/'manifest.json'
    if manifest_path.exists():
        manifest=json.loads(manifest_path.read_text())
        if manifest['measurement_fingerprint']!=current: raise RuntimeError('Source or binary changed; preserve the prior campaign and register a new one')
        cpu=manifest['benchmark_cpu'];controller=manifest['controller_cpu']
    else:
        manifest={'schema':1,'version':'0.1.0','registered_utc':now(),'trials_per_layer':30,
            'benchmark_cpu':cpu,'controller_cpu':controller,'smt_siblings':siblings,
            'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
            'working_tree_dirty':bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True)),
            'measurement_fingerprint':current,'matrix':matrix,'environment':environment(cpu),
            'os_release':read('/etc/os-release'),'kernel':subprocess.check_output(['uname','-srmo'],text=True).strip(),
            'lscpu':subprocess.check_output(['lscpu','--json'],text=True),
            'meminfo':(read('/proc/meminfo') or '').splitlines()[:3],
            'rustc':subprocess.check_output(['rustc','-vV'],text=True).strip(),
            'dart':subprocess.check_output(['dart','--version'],stderr=subprocess.STDOUT,text=True).strip(),
            'configuration':{'profile':'opt-level=3; thin LTO; codegen-units=1; generic x86_64 target; no target-cpu=native override',
                'fixture_pattern':'byte[i]=(131*i+17) mod 256','signature_payload_bytes':1024,
                'context_bytes':'32 bytes of 0x43 for prehash/deterministic; empty for ordinary signatures',
                'prehash':'SHA-512 prepared outside timing','aad':'32 bytes of 0x43',
                'minimum_fast_samples_per_process':1000,'minimum_expensive_samples_per_process':20,
                'sample_cap_per_process':20000,'target_slow_layer_time_seconds':1,
                'warmup_fast':100,'warmup_expensive':5,'throughput_batches':3,'throughput_batch_cap':5000,
                'bootstrap_replicates':10000,'bootstrap_seed':106,'confidence_level':0.95,
                'latency':'individual call duration; output validation and handle cleanup outside timestamp interval',
                'throughput':'separate timed batches including output consumption/cleanup',
                'memory':'separate fresh process per case; ten invocations; absolute peak RSS including runtime and fixture setup',
                'scope':'Rust cached core strategies; public Rust orchestration for HKDF, native handles and messaging; Dart public facade with full FFI/DTO path'}}
        write_json(manifest_path,manifest)
    phases=('validate','pilot','measure','memory') if args.phase=='all' else (args.phase,)
    for phase in phases:
        if fingerprint()!=manifest['measurement_fingerprint']: raise RuntimeError('Measured inputs changed during campaign')
        if phase in ('validate','pilot'):
            cases=[dict(c,samples=1 if phase=='validate' else 5,warmups=0 if phase=='validate' else 1) for c in matrix]
            for layer in LAYERS: run_worker(layer,phase,0,cases,cpu,OUT/phase)
            if phase=='pilot':
                pilot={}
                for layer in LAYERS:
                    with gzip.open(OUT/'pilot'/f'{layer}-00.jsonl.gz','rt') as f:
                        for row in map(json.loads,f):
                            if 'case_id' in row: pilot.setdefault(row['case_id'],{})[layer]=sorted(row['samples_ns'])[len(row['samples_ns'])//2]
                counts={}
                for case in matrix:
                    slower=max(pilot[case['id']].values())
                    counts[case['id']]={'samples':min(20000,max(20 if case['expensive'] else 1000,math.ceil(1e9/slower))),
                                         'warmups':5 if case['expensive'] else 100,'pilot_median_ns':pilot[case['id']]}
                write_json(OUT/'counts.json',counts)
                estimate=sum(sum(v['pilot_median_ns'].values())*(v['samples']+v['warmups']) for v in counts.values())*30/1e9
                print(f'Estimated timed latency+warmup campaign duration: {estimate/3600:.2f} hours, excluding setup/throughput/memory.',flush=True)
        elif phase=='measure':
            counts=json.loads((OUT/'counts.json').read_text())
            for trial in range(1,31):
                if fingerprint()!=manifest['measurement_fingerprint']: raise RuntimeError('Measured source or binaries changed')
                cases=[dict(c,**{k:v for k,v in counts[c['id']].items() if k!='pilot_median_ns'}) for c in matrix]
                random.Random(106+trial).shuffle(cases)
                for layer in LAYERS if trial%2 else tuple(reversed(LAYERS)):
                    run_worker(layer,phase,trial,cases,cpu,OUT/'raw')
        else:
            for case in matrix:
                for layer in LAYERS:
                    run_worker(layer,phase,0,[dict(case,samples=0,warmups=0)],cpu,OUT/'memory'/case['id'])
    write_json(OUT/'status.json',{'updated_utc':now(),'phase':args.phase,'status':'completed'})
    print(f'{args.phase}: completed',flush=True)

if __name__=='__main__': main()
