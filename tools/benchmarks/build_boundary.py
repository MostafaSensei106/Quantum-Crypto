#!/usr/bin/env python3
"""Capture a real cargokit release artifact and build separate boundary workers."""
import hashlib
import argparse
import json
import os
import shutil
import subprocess
import tomllib
from campaign import ROOT, write_json
from verify_build import dependency_configuration

BUILD = ROOT/'build/benchmarks/boundary-v1'
OUT = ROOT/'.github/benchmarks/0.1.0-boundary-v1'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reuse-consumer',action='store_true',help='Use previously captured unchanged consumer artifact')
    args = parser.parse_args()
    if (OUT/'manifest.json').exists():
        raise RuntimeError('Boundary campaign already registered; preserve its build')
    BUILD.mkdir(parents=True,exist_ok=True)
    inputs = [*(ROOT/'rust/src').rglob('*.rs'),ROOT/'rust/Cargo.toml',ROOT/'rust/Cargo.lock']
    sources = {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    source_record = BUILD/'consumer-sources.json'
    if args.reuse_consumer and (not source_record.exists() or json.loads(source_record.read_text())!=sources):
        raise RuntimeError('Cannot reuse consumer: missing or changed captured build inputs')
    wrapper = ROOT/'tools/benchmarks/rustc_capture.py'
    wrapper.chmod(0o755)
    env = dict(os.environ, RUSTC_WRAPPER=str(wrapper))
    for name, command, cwd in (
        ('cargokit', ['flutter','build','linux','--release','--no-pub','-v'], ROOT/'example'),
        ('native', ['cargo','build','--release','--offline','--locked','--manifest-path','tools/benchmarks/boundary_native/Cargo.toml','-vv'], ROOT),
        ('aot', ['dart','compile','exe','tools/benchmarks/boundary_aot.dart','-o',str(BUILD/'dart_aot')], ROOT),
    ):
        if name=='cargokit' and args.reuse_consumer:
            continue
        env['QC_RUSTC_LOG'] = str(BUILD/f'{name}-rustc.jsonl')
        with (BUILD/f'{name}.log').open('w') as log:
            subprocess.run(command,cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
        if name=='cargokit':
            after = {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
            if after!=sources: raise RuntimeError('Consumer sources changed during build')
            write_json(source_record,sources)
    library = ROOT/'example/build/linux/x64/release/bundle/lib/libquantum_crypto.so'
    if not library.exists(): raise RuntimeError('Cargokit consumer did not bundle the library')
    shutil.copy2(library,BUILD/'libquantum_crypto.so')
    shutil.copy2(ROOT/'tools/benchmarks/boundary_native/target/release/quantum-crypto-boundary-bench',BUILD/'rust')
    capture = {}
    for name in ('cargokit','native'):
        records = [json.loads(line) for line in (BUILD/f'{name}-rustc.jsonl').read_text().splitlines()]
        capture[name] = [r for r in records if '--crate-name' in r['argv'] and
            r['argv'][r['argv'].index('--crate-name')+1] in ('quantum_crypto','quantum_crypto_boundary_bench')]
        if not capture[name]: raise RuntimeError(f'No actual crate compiler invocation captured: {name}; use a clean consumer build')
    profile = tomllib.loads((ROOT/'rust/Cargo.toml').read_text())['profile']['release']
    native_profile = tomllib.loads((ROOT/'tools/benchmarks/boundary_native/Cargo.toml').read_text())['profile']['release']
    if any(profile[key]!=native_profile[key] for key in ('opt-level','codegen-units','panic','strip')):
        raise RuntimeError('Native benchmark optimization settings differ from library release profile')
    def codegen(record):
        arguments = record['argv']
        return dict(arguments[i+1].split('=',1) for i in range(len(arguments)-1)
                    if arguments[i]=='-C' and '=' in arguments[i+1])
    shipped_flags = codegen(capture['cargokit'][-1])
    native_flags = codegen(next(r for r in reversed(capture['native'])
        if r['argv'][r['argv'].index('--crate-name')+1]=='quantum_crypto_boundary_bench'))
    if any(shipped_flags.get(key)!=native_flags.get(key) for key in ('opt-level','codegen-units','target-cpu','target-feature')):
        raise RuntimeError('Effective optimization/CPU settings differ')
    def lto_enabled(flags):
        return flags.get('lto','off') not in ('off','false','no') or flags.get('linker-plugin-lto')=='yes'
    if lto_enabled(shipped_flags)!=lto_enabled(native_flags):
        raise RuntimeError('Effective LTO differs between shipped library and native reference')
    OUT.mkdir(parents=True,exist_ok=True)
    cfg = subprocess.check_output(['rustc','--print','cfg','--target','x86_64-unknown-linux-gnu'],text=True)
    verification = dict(schema=1,profile=profile,native_profile=native_profile,
        effective_shipped_codegen=shipped_flags,effective_native_codegen=native_flags,
        effective_settings_match=True,
        lto_observation='Library profile requests thin LTO, but actual mixed-crate library invocation omits it. With one codegen unit this disables LTO. Native reference explicitly disables LTO to match.',
        compiler_reference='https://doc.rust-lang.org/rustc/codegen-options/index.html#lto',
        target='x86_64-unknown-linux-gnu',default_target_cfg=cfg,
        compiler_invocations=capture,consumer_library=str(library.relative_to(ROOT)),
        consumer_library_sha256=hashlib.sha256(library.read_bytes()).hexdigest(),
        measured_library_sha256=hashlib.sha256((BUILD/'libquantum_crypto.so').read_bytes()).hexdigest(),
        note='Measured library copied byte-for-byte from cargokit Linux release bundle. Rust executable is a separate static reference; compiler invocations record both code-generation boundaries.')
    verification.update(dependency_configuration(BUILD))
    verification['compiler_versions'] = dict(
        rustc=subprocess.check_output(['rustc','-vV'],text=True).strip(),
        dart=subprocess.check_output(['dart','--version'],stderr=subprocess.STDOUT,text=True).strip(),
        flutter=json.loads(subprocess.check_output(['flutter','--version','--machine'],text=True)))
    write_json(OUT/'build-verification.json',verification)
    shutil.copy2(BUILD/'libquantum_crypto.so',ROOT/'rust/target/release/libquantum_crypto.so')
    print('Captured cargokit release library, compiler flags and boundary executables.')


if __name__ == '__main__': main()
