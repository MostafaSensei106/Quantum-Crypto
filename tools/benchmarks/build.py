#!/usr/bin/env python3
"""Build both benchmark paths before registering a fresh measurement campaign."""
import hashlib
import subprocess
from campaign import ROOT, OUT
from publish_local import START, END


def main():
    if (OUT / 'manifest.json').exists():
        raise RuntimeError('A campaign is already registered. Preserve its sources and binaries; rebuild in a fresh checkout for a new campaign.')
    (ROOT / 'build/benchmarks').mkdir(parents=True, exist_ok=True)
    for command in (
        ['cargo', 'build', '--release', '--locked', '--manifest-path', 'rust/Cargo.toml'],
        ['cargo', 'build', '--release', '--locked', '--manifest-path', 'tools/benchmarks/native/Cargo.toml'],
        ['dart', 'compile', 'exe', 'tools/benchmarks/aot.dart', '-o', 'build/benchmarks/dart_aot'],
    ):
        subprocess.run(command, cwd=ROOT, check=True)
    readme = (ROOT / 'README.md').read_text()
    if readme.count(START) != 1 or readme.count(END) != 1:
        raise ValueError('Expected benchmark and architecture anchors in README')
    current_section = readme[readme.index(START):readme.index(END)]
    (ROOT / 'build/benchmarks/readme-section.sha256').write_text(
        hashlib.sha256(current_section.encode()).hexdigest() + '\n')
    print('Built Rust release, shared library and standalone Dart AOT workers.')


if __name__ == '__main__':
    main()
