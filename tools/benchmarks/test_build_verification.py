import json
from pathlib import Path
import tempfile
import unittest
from verify_build import dependency_configuration


class BuildVerificationTests(unittest.TestCase):
    def test_captured_features_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = {'argv':['rustc','--crate-name','example',
                '/registry/src/index/example-1.0/src/lib.rs','--cfg','feature="std"']}
            for name in ('cargokit','native'):
                (root/f'{name}-rustc.jsonl').write_text(json.dumps(record)+'\n')
            self.assertTrue(dependency_configuration(root)['dependency_features_match'])
            record['argv'][-1] = 'feature="different"'
            (root/'native-rustc.jsonl').write_text(json.dumps(record)+'\n')
            with self.assertRaises(ValueError): dependency_configuration(root)
            (root/'native-rustc.jsonl').write_text('')
            with self.assertRaises(ValueError): dependency_configuration(root)


if __name__=='__main__': unittest.main()
