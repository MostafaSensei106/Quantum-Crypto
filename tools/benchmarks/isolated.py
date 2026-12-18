#!/usr/bin/env python3
"""Resume the registered binary build using an exact, isolated source snapshot."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import campaign

REPOSITORY = campaign.ROOT
DATASET = campaign.OUT
SNAPSHOT = REPOSITORY / 'build/benchmarks/registered-source'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare():
    manifest = json.loads((DATASET/'manifest.json').read_text())
    expected = manifest['measurement_fingerprint']
    revisions = [manifest['source_commit'], *subprocess.check_output(
        ['git','log','-20','--format=%H'], cwd=REPOSITORY, text=True).splitlines()]
    for name, checksum in expected['sources'].items():
        target = SNAPSHOT/name
        if target.exists() and digest(target.read_bytes()) == checksum: continue
        data = (REPOSITORY/name).read_bytes()
        if digest(data) != checksum:
            for revision in revisions:
                result = subprocess.run(['git','show',f'{revision}:{name}'],cwd=REPOSITORY,capture_output=True)
                if result.returncode == 0 and digest(result.stdout) == checksum:
                    data = result.stdout
                    break
            else:
                raise RuntimeError(f'Cannot recover registered source {name}; no measurements resumed')
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(data)
    paths = {**campaign.BINARIES, 'shared_library':campaign.LIBRARY}
    for name, source in paths.items():
        target = SNAPSHOT/source.relative_to(REPOSITORY)
        if target.exists() and digest(target.read_bytes()) == expected['binaries'][name]:
            continue
        if digest(source.read_bytes()) != expected['binaries'][name]:
            raise RuntimeError(f'Registered binary changed: {name}')
        target.parent.mkdir(parents=True,exist_ok=True)
        if not target.exists() or digest(target.read_bytes()) != expected['binaries'][name]:
            shutil.copy2(source,target)
    campaign.ROOT = SNAPSHOT
    campaign.BINARIES = {key:SNAPSHOT/path.relative_to(REPOSITORY) for key,path in campaign.BINARIES.items()}
    campaign.LIBRARY = SNAPSHOT/campaign.LIBRARY.relative_to(REPOSITORY)
    if campaign.fingerprint() != expected:
        raise RuntimeError('Isolated snapshot does not match the registered measurement fingerprint')


def main():
    phase = sys.argv[1]
    prepare()
    if phase == 'analyze':
        import analyze
        analyze.main()
    else:
        sys.argv = ['campaign.py', phase]
        campaign.main()


if __name__ == '__main__': main()
