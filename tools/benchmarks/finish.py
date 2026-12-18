#!/usr/bin/env python3
"""Wait for the active measurement controller, then finish local research outputs."""
from datetime import datetime, timezone
import fcntl
import json
import os
import subprocess
import sys
import time
import traceback
from campaign import OUT, ROOT, write_json


def state(stage, **values):
    payload = dict(stage=stage, updated_utc=datetime.now(timezone.utc).isoformat(), **values)
    write_json(OUT / 'completion.json', payload)
    print(payload, flush=True)


def main():
    (ROOT / 'build/benchmarks').mkdir(parents=True, exist_ok=True)
    lock = (ROOT / 'build/benchmarks/finish.lock').open('w')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    manifest = json.loads((OUT / 'manifest.json').read_text())
    worker_cpus = {manifest['controller_cpu'], manifest['benchmark_cpu'], *manifest['smt_siblings']}
    os.sched_setaffinity(0, {0})
    start = time.monotonic()
    last_report = None
    try:
        while True:
            files = [OUT / 'raw' / f'{layer}-{trial:02d}.jsonl.gz'
                     for layer in ('rust', 'dart_aot') for trial in range(1, 31)]
            completed = sum(path.exists() for path in files)
            if completed == 60: break
            if completed != last_report:
                state('waiting_for_measurements', completed_process_trials=completed,
                      required_process_trials=60)
                last_report = completed
            if time.monotonic() - start > 48 * 3600:
                raise RuntimeError('48-hour measurement wait elapsed; inspect the measurement log and resume the controller before restarting this finisher')
            time.sleep(30)
        for stage, script, args in (
            ('memory', 'isolated.py', ['memory']),
            ('analysis', 'isolated.py', ['analyze']),
            ('documentation', 'publish_local.py', []),
            ('boundary', 'boundary.py', ['all']),
        ):
            state(stage)
            subprocess.run([sys.executable, str(ROOT / 'tools/benchmarks' / script), *args], cwd=ROOT, check=True,
                           preexec_fn=(lambda: os.sched_setaffinity(0, worker_cpus)) if stage in ('memory','boundary') else None)
        subprocess.run(['git', 'diff', '--check'], cwd=ROOT, check=True)
        state('completed', completed_process_trials=60, summary_rows=364,
              results='.github/benchmarks/0.1.0/paper-results.md',boundary_results='.github/benchmarks/0.1.0-boundary-v1/README.md')
    except BaseException as error:
        state('failed', error=str(error), traceback=traceback.format_exc())
        raise


if __name__ == '__main__':
    main()
