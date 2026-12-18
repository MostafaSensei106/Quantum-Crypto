#!/usr/bin/env python3
"""Collect three measured runs plus the hardware/toolchain context."""
import json
import os
from pathlib import Path
import platform
import subprocess

root = Path(__file__).resolve().parents[1]
out = root / 'build/release-verification'
out.mkdir(parents=True, exist_ok=True)
metadata = {'os': platform.platform(), 'architecture': platform.machine(),
            'cpu_count': os.cpu_count(), 'revision': subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
            'rust': subprocess.check_output(['rustc','--version'],text=True).strip(),
            'flutter': subprocess.check_output(['flutter','--version'],text=True).strip(),
            'rust_profile':'release, opt-level=3, thin LTO, codegen-units=1',
            'flutter_mode':'flutter_test JIT host; not device release throughput'}
for filename in ('cpuinfo','meminfo'):
    path = Path('/proc') / filename
    if path.exists():
        metadata[filename] = path.read_text()
reports=[]
for run in range(3):
    result=subprocess.run(['flutter','test','--no-pub','tools/release_metrics_test.dart'],cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    (out/f'metrics-{run+1}.log').write_text(result.stdout)
    result.check_returncode()
    lines=[line.split('RELEASE_METRICS ',1)[1] for line in result.stdout.splitlines() if 'RELEASE_METRICS ' in line]
    if len(lines)!=1: raise RuntimeError('Missing or ambiguous measurement result')
    reports.append(json.loads(lines[0]))
(out/'metrics.json').write_text(json.dumps({'environment':metadata,'runs':reports},indent=2)+'\n')
print(out/'metrics.json')
