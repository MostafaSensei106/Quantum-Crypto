#!/usr/bin/env python3
"""Validate the pub file manifest and optionally build a clean consumer; never publish."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REQUIRED = {
    'rust/Cargo.toml', 'rust/Cargo.lock', 'rust/src/lib.rs', 'rust/src/frb_generated.rs',
    'lib/quantum_crypto.dart', 'lib/src/rust/frb_generated.dart',
    'cargokit/run_build_tool.sh', 'cargokit/run_build_tool.cmd',
    'cargokit/build_tool/bin/build_tool.dart', 'cargokit/build_tool/pubspec.yaml',
    'linux/CMakeLists.txt', 'windows/CMakeLists.txt',
    'android/build.gradle', 'ios/quantum_crypto.podspec', 'macos/quantum_crypto.podspec',
}
FORBIDDEN_PREFIXES = ('build/', '.dart_tool/', 'rust/target/', 'rust/fuzz/', 'rust/web/', 'web/', 'doc/api/')


def pub_manifest(root, output):
    env = dict(os.environ, NO_COLOR='1')
    # Explicit dry-run plus warning inspection: no publish command without --dry-run exists here.
    result = subprocess.run(['flutter', 'pub', 'publish', '--dry-run', '--ignore-warnings'],
                            cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output.write_text(result.stdout)
    if result.returncode:
        raise RuntimeError(f'Package validation failed; see {output}')
    # Tight FRB pin is required by its runtime/codegen version equality check.
    warnings = re.findall(r'^\* (.+)', result.stdout, re.MULTILINE)
    for warning in warnings:
        if 'checked-in files are modified in git' in warning:
            continue
        if warning.startswith('Your dependency on "flutter_rust_bridge" should allow more than one version.'):
            continue
        raise RuntimeError(f'Unexpected package warning: {warning}')
    expected_count = re.search(r'Package has (\d+) warnings', result.stdout)
    if expected_count and int(expected_count[1]) != len(warnings):
        raise RuntimeError('Unrecognized package warning layout')
    paths, stack = [], []
    for line in result.stdout.splitlines():
        match = re.match(r'^([│ ]*)(?:├──|└──) (.+)$', line)
        if not match:
            continue
        depth = len(match[1]) // 4
        name = re.sub(r' \([^)]*\)$', '', match[2])
        stack = stack[:depth] + [name]
        path = '/'.join(stack)
        if (root / path).is_file():
            if not (root / path).resolve().is_relative_to(root.resolve()):
                raise RuntimeError(f'Package file escapes source root: {path}')
            paths.append(path)
    if not REQUIRED.issubset(paths):
        raise RuntimeError(f'Missing consumer build inputs: {sorted(REQUIRED-set(paths))}')
    for path in paths:
        if path.startswith(FORBIDDEN_PREFIXES) or Path(path).suffix in ('.so', '.a', '.dll', '.dylib', '.wasm', '.dill', '.jks'):
            raise RuntimeError(f'Unexpected package artifact: {path}')
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-consumer', action='store_true')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    evidence = root / 'build/release-verification'
    evidence.mkdir(parents=True, exist_ok=True)
    paths = pub_manifest(root, evidence / 'pub-dry-run.log')
    (evidence / 'package-files.txt').write_text('\n'.join(paths)+'\n')
    if args.build_consumer:
        with tempfile.TemporaryDirectory(prefix='quantum-crypto-package-') as temp:
            package = Path(temp) / 'package'
            for path in paths:
                target = package / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(root / path, target)
            # This copy contains exactly the file manifest reported by pub, without .git.
            pub_manifest(package, evidence / 'clean-package-dry-run.log')
            app = Path(temp) / 'consumer'
            with (evidence / 'consumer.log').open('w') as log:
                subprocess.run(['flutter','create','--platforms','linux','--project-name','package_smoke',str(app)],check=True,stdout=log,stderr=subprocess.STDOUT)
                manifest = app / 'pubspec.yaml'
                manifest.write_text(manifest.read_text().replace('dependencies:\n',f'dependencies:\n  quantum_crypto:\n    path: {package}\n',1))
                (app/'lib/main.dart').write_text("""import 'package:flutter/widgets.dart';
import 'package:quantum_crypto/quantum_crypto.dart';
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await QuantumCrypto.init();
  final key = await QuantumCrypto.nativeKeys.generateDsa(algorithm: DsaAlgorithm.mlDsa65);
  await key.sign(await key.publicKey());
  await key.dispose();
  runApp(const Directionality(textDirection: TextDirection.ltr, child: Text('Native package loaded')));
}
""")
                subprocess.run(['flutter','pub','get'],cwd=app,check=True,stdout=log,stderr=subprocess.STDOUT)
                subprocess.run(['flutter','build','linux','--debug'],cwd=app,check=True,stdout=log,stderr=subprocess.STDOUT)
    print(f'Package validated: {len(paths)} source files; build inputs present; no binary/cache payloads.')


if __name__ == '__main__':
    main()
