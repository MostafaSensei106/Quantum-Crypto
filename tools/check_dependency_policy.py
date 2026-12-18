#!/usr/bin/env python3
"""Check both lockfiles and production backend features without advisory exceptions."""
import json
from pathlib import Path
import subprocess
import tomllib

EXPECTED = {'fips203': '0.5.0', 'fips204': '0.5.1', 'fips205': '0.5.0',
            'flutter_rust_bridge': '2.13.0', 'x25519-dalek': '3.0.0', 'curve25519-dalek': '5.1.0'}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    root = Path(__file__).resolve().parents[1]
    for relative in ('rust/Cargo.lock', 'rust/fuzz/Cargo.lock'):
        packages = tomllib.loads((root / relative).read_text())['package']
        legacy = [p['name'] for p in packages if p['name'].startswith('pqcrypto') or p['name'] == 'paste']
        require(not legacy, f'{relative}: legacy dependencies: {legacy}')
        for name, version in EXPECTED.items():
            matches = [p for p in packages if p['name'] == name]
            require(len(matches) == 1 and matches[0]['version'] == version,
                    f'{relative}: unexpected or duplicate {name} versions')
            require(matches[0].get('source') == 'registry+https://github.com/rust-lang/crates.io-index',
                    f'{relative}: unexpected {name} source')
    manifest = tomllib.loads((root / 'rust/Cargo.toml').read_text())
    require(manifest['dependencies']['flutter_rust_bridge'] == '=2.13.0', 'Rust bridge must match codegen')
    require('flutter_rust_bridge: 2.13.0' in (root / 'pubspec.yaml').read_text(), 'Dart bridge must match codegen')
    metadata = json.loads(subprocess.check_output(['cargo','metadata','--locked','--offline','--format-version','1',
                                                  '--manifest-path',str(root/'rust/Cargo.toml')],cwd=root))
    package_names = {p['id']:p['name'] for p in metadata['packages']}
    for node in metadata['resolve']['nodes']:
        if package_names[node['id']] in ('fips203','fips204','fips205'):
            require('acvp-internal' not in node['features'], 'ACVP test hooks must stay out of runtime features')
    print('Dependency policy passed: both lockfiles, registry sources, bridge version and backend features.')


if __name__ == '__main__':
    main()
