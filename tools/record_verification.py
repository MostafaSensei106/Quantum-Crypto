#!/usr/bin/env python3
"""Fingerprint the tested code and retain local verification evidence."""
import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LOGS = {
    'rust_tests': ('/tmp/qc-rust-release-tests.log', 'test result: ok.'),
    'clippy': ('/tmp/qc-clippy.log', 'Finished'),
    'flutter_analysis': ('/tmp/qc-analyze.log', 'No issues found!'),
    'flutter_tests': ('/tmp/qc-flutter-tests.log', 'All tests passed!'),
    'dependency_audit': ('/tmp/qc-audit.log', 'Scanning rust/Cargo.lock'),
    'fuzz_dependency_audit': ('/tmp/qc-audit-fuzz.log', 'Scanning rust/fuzz/Cargo.lock'),
    'package_consumer': ('/tmp/qc-package-check.log', 'Package validated:'),
    'fips203': ('/tmp/qc-conformance/fips203.log', 'test result: ok.'),
    'fips204': ('/tmp/qc-conformance/fips204.log', 'test result: ok.'),
    'fips205': ('/tmp/qc-conformance/fips205.log', 'test result: ok.'),
    'parser_fuzz': ('/tmp/qc-fuzz-parsers.log', 'Done '),
    'authenticated_fuzz': ('/tmp/qc-fuzz-authenticated.log', 'Done '),
    'signature_fuzz': ('/tmp/qc-fuzz-signatures.log', 'Done '),
    'final_parser_fuzz': ('/tmp/qc-fuzz-final-parsers.log', 'Done '),
    'final_authenticated_fuzz': ('/tmp/qc-fuzz-final-authenticated.log', 'Done '),
    'final_signature_fuzz': ('/tmp/qc-fuzz-final-signatures.log', 'Done '),
    'android_profile': ('/tmp/qc-android-profile.log', 'All tests passed.'),
    'android_arm64': ('/tmp/qc-android-arm64.log', 'Built build/app/outputs/flutter-apk/app-release.apk'),
    'bindings_reproducibility': ('/tmp/qc-bindings-repro.log', 'Bindings reproducible'),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    out = ROOT / 'build/release-verification'
    out.mkdir(parents=True, exist_ok=True)
    results = {}
    for name, (path, marker) in LOGS.items():
        source = Path(path)
        raw = source.read_bytes()
        text = raw.decode(errors='replace')
        if marker not in text or any(bad in text for bad in ('test result: FAILED', 'error: ', 'error: aborting', 'ERROR: AddressSanitizer', 'ERROR: libFuzzer', 'vulnerability found!', 'allowed warning found')):
            raise RuntimeError(f'Incomplete or failed check: {name}')
        shutil.copyfile(source, out / f'{name}.log')
        entry = {'status':'passed','log_sha256':sha(raw)}
        if name == 'rust_tests':
            entry['passed'] = sum(map(int, re.findall(r'test result: ok\. (\d+) passed',text)))
        if name == 'flutter_tests':
            entry['passed'] = max(map(int,re.findall(r'\+(\d+)',text)))
        if name.endswith('_fuzz'):
            runs, seconds = re.search(r'Done (\d+) runs in (\d+) second',text).groups()
            entry.update(executions=int(runs),duration_seconds=int(seconds))
        if name == 'android_profile':
            entry['measurement'] = json.loads(re.search(r'RELEASE_METRICS (\{[^\n]+\})',text)[1])
        results[name] = entry
    sources = {}
    for folder in ('lib','rust/src','rust/tests','test','tools','example/integration_test'):
        for path in sorted((ROOT/folder).rglob('*')):
            if path.is_file() and path.suffix in ('.rs','.dart','.py','.txt','.lock'):
                sources[str(path.relative_to(ROOT))] = sha(path.read_bytes())
    for filename in ('rust/Cargo.toml','rust/Cargo.lock','rust/fuzz/Cargo.toml','rust/fuzz/Cargo.lock','pubspec.yaml','.pubignore','flutter_rust_bridge.yaml','.github/workflows/security.yml','android/build.gradle','ios/quantum_crypto.podspec','macos/quantum_crypto.podspec','example/android/settings.gradle.kts','example/android/gradle/wrapper/gradle-wrapper.properties'):
        sources[filename] = sha((ROOT/filename).read_bytes())
    result = {'version':'0.1.0','recorded_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'base_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
              'working_tree_has_changes':bool(subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True)),
              'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),
              'checks':results,'source_sha256':sources,
              'host_metrics':json.loads((out/'metrics.json').read_text()),
              'remote_platform_gates':'pending final candidate runner results',
              'published':False}
    target = ROOT / 'doc/verification-0.1.0.json'
    target.write_text(json.dumps(result,indent=2)+'\n')
    print(target)


if __name__ == '__main__':
    main()
