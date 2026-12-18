"""Compare the actual resolved dependency versions and enabled compiler features."""
import json
import re


def dependency_configuration(directory):
    paths = {}
    for layer in ('cargokit','native'):
        records = {}
        for line in (directory/f'{layer}-rustc.jsonl').read_text().splitlines():
            args = json.loads(line)['argv']
            if '--crate-name' not in args: continue
            crate = args[args.index('--crate-name')+1]
            matches = [re.search(r'/registry/src/[^/]+/([^/]+)/',value) for value in args]
            package = next((match.group(1) for match in matches if match),None)
            if package is None: continue
            records[f'{crate}:{package}'] = sorted(args[i+1] for i in range(len(args)-1)
                if args[i]=='--cfg' and args[i+1].startswith('feature='))
        paths[layer] = records
    common = paths['cargokit'].keys() & paths['native'].keys()
    if not paths['cargokit'] or not paths['native']:
        raise ValueError('No dependency compiler invocations captured; a fresh consumer/reference build is required')
    differences = [name for name in sorted(common) if paths['cargokit'][name]!=paths['native'][name]]
    missing = sorted(paths['cargokit'].keys()-paths['native'].keys())
    if differences or missing:
        raise ValueError(f'Consumer dependency configuration differs: features={differences}, missing={missing}')
    return dict(common_dependency_builds=len(common),dependency_features_match=True,
                dependency_feature_configuration=paths)
