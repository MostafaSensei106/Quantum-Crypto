#!/usr/bin/env python3
"""Run complete upstream conformance targets at the exact published backend commits.

Downloads are pinned by commit and SHA-256. Test-only ACVP hooks remain outside
our runtime dependency graph. Logs and upstream locks are retained in the cache.
"""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

BACKENDS = {
    'fips203': ('5564559d13accac0a428adc496186d072aa61c58', 'c52e03d3b33b9a95f7ac0b3187a978b2bffbbcc4867e9ecc4752cbd50be4c40d', ['nist_vectors', 'wycheproof']),
    'fips204': ('b7d86472455be1cd6209fc4f403f8690e1c38225', '7d33c0b9684f66d79bb167de86aedac01cfb820d7a2eb329418e1792e1cb499c', ['nist_vectors', 'wycheproof']),
    'fips205': ('9199add82e2b647c908e416c4c7ece2c92112ae2', 'e9a970e8d51b72ce916f32469e639a65f33da87b0f1fc452b33ef5afcd01823c', ['nist_vectors', 'sloth_kat']),
}


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=root / 'rust/target/conformance')
    parser.add_argument('--backend', choices=BACKENDS)
    args = parser.parse_args()
    cache = args.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    for name, (commit, checksum, targets) in BACKENDS.items():
        if args.backend and name != args.backend:
            continue
        archive = cache / f'{name}.tar.gz'
        if not archive.exists():
            urllib.request.urlretrieve(f'https://codeload.github.com/integritychain/{name}/tar.gz/{commit}', archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
            raise RuntimeError(f'Archive checksum mismatch: {name}')
        with tarfile.open(archive) as tar:
            tar.extractall(cache, filter='data')
        source = cache / f'{name}-{commit}'
        locked = root / 'tools/conformance-locks' / f'{name}.lock'
        if locked.exists():
            shutil.copyfile(locked, source / 'Cargo.lock')
        command = ['cargo', 'test', '--release', '--manifest-path', str(source / 'Cargo.toml')]
        if locked.exists():
            command += ['--locked']
        if name == 'fips205':
            command += ['--no-default-features', '--features', 'default-rng,slh-dsa-sha2-128f,slh-dsa-sha2-192f,slh-dsa-sha2-256f']
        for target in targets:
            command += ['--test', target]
        command += ['--', '--nocapture']
        print(f'{name}: {commit}; archive SHA256 {checksum}', flush=True)
        with (cache / f'{name}.log').open('w') as log:
            result = subprocess.run(command, cwd=source, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise RuntimeError(f'{name} conformance failed; see {cache / (name + ".log")}')
        print(f'{name}: passed (full selected targets; no smoke mode)', flush=True)


if __name__ == '__main__':
    main()
