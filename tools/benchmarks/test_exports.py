"""Synthetic fixtures live only in temporary directories, never in campaign output."""
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np
import analyze
from bench_stats import summarize
from matrix import build_matrix
import plots
import report
import publish_local


class ExportTests(unittest.TestCase):
    def test_full_process_matrix_is_required(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'raw').mkdir()
            case = {'id': 'synthetic-case'}
            for layer in ('rust', 'dart_aot'):
                for trial in range(1, 31):
                    header = dict(event='worker_start', pid=trial, timer_floor_ns=[1, 2],
                                  environment_start={'utc': '2026-01-01T00:00:00+00:00'})
                    row = dict(case_id=case['id'], pid=trial, layer=layer, trial=trial, phase='measure',
                               validation='passed', samples_ns=[1000, 2000], warmups=1,
                               batches=[dict(operations=2, elapsed_ns=3000)] * 3,
                               environment={'utc': '2026-01-01T00:00:01+00:00'})
                    with gzip.open(root / 'raw' / f'{layer}-{trial:02d}.jsonl.gz', 'wt') as target:
                        target.write(json.dumps(header) + '\n' + json.dumps(row) + '\n')
            with patch.object(analyze, 'OUT', root):
                grouped, per_run, observations = analyze.load_campaign({'matrix': [case]},
                    {case['id']: {'samples': 2, 'warmups': 1}})
                self.assertEqual(len(per_run), 60)
                self.assertEqual(len(observations), 60)
                self.assertEqual(len(grouped['rust', case['id']]), 30)
                last_file = root / 'raw/dart_aot-30.jsonl.gz'
                original = last_file.read_bytes()
                with gzip.open(last_file, 'at') as target:
                    target.write(json.dumps(row) + '\n')
                with self.assertRaises(ValueError):
                    analyze.load_campaign({'matrix': [case]}, {case['id']: {'samples': 2, 'warmups': 1}})
                last_file.write_bytes(original)
                (root / 'raw/dart_aot-30.jsonl.gz').unlink()
                with self.assertRaises(FileNotFoundError):
                    analyze.load_campaign({'matrix': [case]}, {case['id']: {'samples': 2, 'warmups': 1}})

    def test_tables_figures_and_paper_export(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stats = summarize([np.array([1000, 2000])] * 30)
            rows, grouped = [], {}
            for layer in ('rust', 'dart_aot'):
                for case in build_matrix():
                    row = dict(case, layer=layer, **stats, signature_bytes=17088,
                               ops_per_second=1000, dart_rust_mean_ratio=1, dart_rust_mean_ratio_ci95=[1,1], mib_per_second=1,
                               mib_per_second_ci95=[.9, 1.1])
                    rows.append(row)
                    grouped[layer, case['id']] = [{'samples': np.array([1000, 2000])}] * 30
            analyze.write_csv(root / 'synthetic.csv', rows)
            self.assertEqual(len((root / 'synthetic.csv').read_text().splitlines()), 365)
            self.assertIn('\\begin{longtable}', analyze.table(rows, 'rust', latex=True))
            manifest = dict(matrix=build_matrix(), lscpu=json.dumps({'lscpu': []}),
                            kernel='synthetic-test', rustc='synthetic-test', dart='synthetic-test',
                            source_commit='synthetic-test', benchmark_cpu=14, controller_cpu=0,
                            smt_siblings=[14, 15], environment={'governor':'performance', 'driver':'test'})
            run = {'process_start_utc':'2026-01-01T00:00:00+00:00',
                   'environment':{'utc':'2026-01-01T01:00:00+00:00', 'cpu_temperature_c':{'sensor':50}}}
            with patch.object(plots, 'OUT', root), patch.object(report, 'OUT', root):
                plots.render(rows, grouped)
                report.write_report(manifest, rows,
                    [{'layer':layer, 'timer_floor_ns':[1, 2]} for layer in ('rust', 'dart_aot')], [run])
            self.assertEqual(len(list((root / 'figures').glob('*'))), 12)
            for name in ('latency-overview', 'latency-ecdf', 'aead-throughput', 'slh-size-latency'):
                self.assertTrue((root / 'figures' / f'{name}.pdf').read_bytes().startswith(b'%PDF'))
                self.assertTrue((root / 'figures' / f'{name}.png').read_bytes().startswith(b'\x89PNG'))
            self.assertIn('30 process means', (root / 'paper-methodology.md').read_text())

    def test_documentation_update_preserves_surrounding_readme(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dataset = root / 'dataset'
            dataset.mkdir()
            (root / 'doc').mkdir()
            (root / 'build/benchmarks').mkdir(parents=True)
            old_section = publish_local.START + '\nold results\n'
            (root / 'README.md').write_text('original banner\n' + old_section + publish_local.END + '\noriginal architecture\n')
            (root / 'CHANGELOG.md').write_text('## 0.1.0\n\nexisting changes\n')
            stats = summarize([np.array([1000, 2000])] * 30)
            rows = [dict(case, layer=layer, **stats, ops_per_second=1000, dart_rust_mean_ratio=1, dart_rust_mean_ratio_ci95=[1,1])
                    for layer in ('rust', 'dart_aot') for case in build_matrix()]
            summary = dataset / 'summary.json'
            summary.write_text(json.dumps(rows))
            (dataset / 'checksums.json').write_text(json.dumps({'summary.json': hashlib.sha256(summary.read_bytes()).hexdigest()}))
            with patch.object(publish_local, 'ROOT', root), patch.object(publish_local, 'OUT', dataset):
                with self.assertRaises(ValueError):
                    publish_local.main()
                (root / 'build/benchmarks/readme-section.sha256').write_text(hashlib.sha256(old_section.encode()).hexdigest())
                publish_local.main()
            current = (root / 'README.md').read_text()
            self.assertTrue(current.startswith('original banner\n'))
            self.assertTrue(current.endswith(publish_local.END + '\noriginal architecture\n'))
            self.assertNotIn('old results', current)
            self.assertEqual(sum(line.startswith('| ') for line in current.splitlines()),14)
            self.assertNotIn('Roundtrip', '\n'.join(line for line in current.splitlines() if line.startswith('| ')))


if __name__ == '__main__':
    unittest.main()
