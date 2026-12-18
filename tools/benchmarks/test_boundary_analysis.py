"""Synthetic boundary data only; exports are confined to a temporary tree."""
import gzip
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import boundary_analysis
from boundary import LAYERS, MATRIX


class BoundaryAnalysisTests(unittest.TestCase):
    def test_complete_paired_export_and_missing_pair_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out = root/'dataset'
            (out/'raw').mkdir(parents=True)
            (root/'doc').mkdir()
            (root/'tools/benchmarks').mkdir(parents=True)
            counts = {case['id']:{'samples':2,'warmups':100} for case in MATRIX}
            (out/'counts.json').write_text(json.dumps(counts))
            for layer,factor in zip(LAYERS,(1,2,4)):
                for trial in range(1,31):
                    rows = [dict(event='worker_start',pid=trial,layer=layer,timer_floor_ns=[1,2],
                        environment_start={'utc':f'2026-01-01T00:00:{trial:02d}+00:00'})]
                    for case in MATRIX:
                        rows.append(dict(case_id=case['id'],layer=layer,trial=trial,phase='measure',pid=trial,
                            validation='passed',samples_ns=[trial*1000*factor,(trial+1)*1000*factor],warmups=100,
                            batches=[dict(operations=10,elapsed_ns=100000000,cap_reached=False,target_met=True)]*3,
                            environment_before={},environment_after={}))
                    with gzip.open(out/'raw'/f'{layer}-{trial:02d}.jsonl.gz','wt') as target:
                        target.write('\n'.join(map(json.dumps,rows))+'\n')
            manifest = dict(registered_utc='2026-01-01T00:00:00+00:00',source_sha256={},
                configuration=dict(rust_scope='synthetic owned reference',sync_scope='synthetic sync',async_scope='synthetic async'))
            with patch.object(boundary_analysis,'OUT',out), patch.object(boundary_analysis,'ROOT',root), \
                 patch.object(boundary_analysis,'BUILD',root/'build'), patch.object(boundary_analysis,'check_inputs'):
                boundary_analysis.analyze(manifest)
                rows = json.loads((out/'summary.json').read_text())
                self.assertEqual(len(rows),15)
                self.assertTrue(all(r['process_runs']==30 for r in rows))
                self.assertTrue(all(r['async_sync_mean_ratio']==2 for r in rows))
                self.assertEqual(next(r for r in rows if r['layer']=='dart_aot_async')['path_rust_mean_ratio'],4)
                self.assertEqual(next(r for r in rows if r['layer']=='rust')['path_rust_mean_ratio'],1)
                self.assertIn('Path/Rust', (out/'tables/rust.md').read_text())
                (out/'raw/dart_aot_async-30.jsonl.gz').unlink()
                with self.assertRaises(FileNotFoundError): boundary_analysis.analyze(manifest)


if __name__=='__main__': unittest.main()
