#!/usr/bin/env python3
"""Fail on legacy PQ backends, missing locks, or mismatched bridge versions."""
from pathlib import Path
import tomllib

root = Path(__file__).resolve().parents[1]
expected = {'fips203': '0.5.0', 'fips204': '0.5.1', 'fips205': '0.5.0', 'flutter_rust_bridge': '2.13.0', 'x25519-dalek': '3.0.0', 'curve25519-dalek': '5.1.0'}
for relative in ('rust/Cargo.lock', 'rust/fuzz/Cargo.lock'):
    lock = tomllib.loads((root / relative).read_text())
    packages = {p['name']: p['version'] for p in lock['package']}
    legacy = [name for name in packages if name.startswith('pqcrypto') or name == 'paste']
    assert not legacy, f'{relative}: legacy dependencies: {legacy}'
    for name, version in expected.items():
        assert packages.get(name) == version, f'{relative}: unexpected {name} version'
manifest = tomllib.loads((root / 'rust/Cargo.toml').read_text())
assert manifest['dependencies']['flutter_rust_bridge'] == '=2.13.0'
assert 'flutter_rust_bridge: 2.13.0' in (root / 'pubspec.yaml').read_text()
print('Dependency policy passed (both lockfiles and bridge version).')
