"""Publication export of observed distributions and process-level intervals."""
import os
os.environ.setdefault('MPLCONFIGDIR', '/tmp/quantum-crypto-matplotlib')
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
from campaign import OUT

COLORS = {'rust': '#225ea8', 'dart_aot': '#d95f02'}
LABELS = {'rust': 'Rust release', 'dart_aot': 'Dart AOT / FFI'}


def save(fig, name):
    directory = OUT / 'figures'
    directory.mkdir(exist_ok=True)
    for extension in ('svg', 'pdf', 'png'):
        fig.savefig(directory / f'{name}.{extension}', dpi=300, bbox_inches='tight',
                    metadata={'Creator': 'Quantum-Crypto benchmark analysis'})
        if extension == 'svg':
            path = directory / f'{name}.{extension}'
            path.write_text('\n'.join(line.rstrip() for line in path.read_text().splitlines()) + '\n')
    plt.close(fig)


def render(rows, grouped, *, pilot=False, interim_runs=None):
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10,
        'pdf.fonttype': 42, 'ps.fonttype': 42, 'svg.fonttype': 'none', 'svg.hashsalt': 'quantum-crypto-0.1.0',
        'axes.spines.top': False, 'axes.spines.right': False,
        'axes.grid': True, 'grid.alpha': .2, 'axes.axisbelow': True})
    selected = [r for r in rows if r['layer'] == 'rust' and
                ((r['family'] == 'kem' and r['operation'] == 'Encapsulate') or
                 (r['family'] == 'signature' and r['operation'] == 'Sign'))]
    index = {(r['layer'], r['id']): r for r in rows}
    fig, ax = plt.subplots(figsize=(9, 8), layout='constrained')
    y = np.arange(len(selected))
    for layer, offset in (('rust', -.13), ('dart_aot', .13)):
        series = [index[layer, r['id']] for r in selected]
        means = np.array([r['mean_ns'] / 1e6 for r in series])
        if not pilot and interim_runs is None:
            intervals = np.array([r['mean_ci95_ns'] for r in series]).T / 1e6
        # Percentile bootstrap intervals need not contain the point estimate.
        if not pilot and interim_runs is None:
            ax.hlines(y + offset, intervals[0], intervals[1], color=COLORS[layer], linewidth=1.8)
        ax.scatter(means, y + offset, color=COLORS[layer], s=22, label=LABELS[layer], zorder=3)
    ax.set(yticks=y, yticklabels=[r['algorithm'] + ' · ' + r['operation'] for r in selected],
           xscale='log', xlabel='Mean call latency (ms, log scale)',
           title='Quantum-Crypto 0.1.0 · KEM encapsulation and signature generation')
    ax.invert_yaxis()
    ax.legend(loc='lower left')
    note = ('PILOT · one process per layer · five timed calls per case · no confidence intervals' if pilot else
            'Ryzen 7 5800H · CachyOS Linux · 30 process runs per layer · bars: bootstrap 95% CI of mean')
    if interim_runs is not None:
        note = f'INTERIM · {interim_runs} completed process runs per layer · Ryzen 7 5800H / CachyOS · confidence intervals withheld'
    fig.text(.5, -.015, note, ha='center', fontsize=8)
    save(fig, 'latency-overview')

    fig, axes = plt.subplots(1, 3, figsize=(12, 3.5), layout='constrained')
    examples = [('kem', 'ML-KEM-768', 'Encapsulate'), ('signature', 'ML-DSA-65', 'Sign'),
                ('signature', 'SLH-DSA-SHAKE-128f', 'Sign')]
    for ax, (family, algorithm, operation) in zip(axes, examples):
        for layer in COLORS:
            case = next(r for r in rows if r['layer'] == layer and r['family'] == family and r['algorithm'] == algorithm and r['operation'] == operation)
            samples = np.sort(np.concatenate([r['samples'] for r in grouped[layer, case['id']]])) / 1000
            positions = np.unique(np.linspace(0, len(samples) - 1, min(2000, len(samples))).astype(int))
            ax.step(samples[positions], (positions + 1) / len(samples), where='post', color=COLORS[layer], label=LABELS[layer])
        ax.set(xscale='log', xlabel='Call latency (µs, log scale)', ylabel='Empirical cumulative probability',
               title=f'{algorithm}\n{operation}', ylim=(0, 1.01))
    axes[0].legend(fontsize=8)
    fig.suptitle('Observed latency distributions · all samples retained; curves use ≤2000 plotting points')
    save(fig, 'latency-ecdf')
    if pilot or interim_runs is not None:
        return

    fig, axes = plt.subplots(1, 3, figsize=(12, 3.8), layout='constrained', sharey=True)
    for ax, algorithm in zip(axes, ('AES-256-GCM', 'ChaCha20-Poly1305', 'XChaCha20-Poly1305')):
        for layer in COLORS:
            for operation, style in (('Encrypt', '-'), ('Decrypt', '--')):
                series = sorted([r for r in rows if r['family'] == 'aead' and r['layer'] == layer and r['algorithm'] == algorithm and r['operation'] == operation], key=lambda r:r['size'])
                x = [r['size'] for r in series]
                means = [r['mib_per_second'] for r in series]
                limits = np.array([r['mib_per_second_ci95'] for r in series]).T
                ax.plot(x, means, style, marker='o', markersize=3, color=COLORS[layer], label=f'{LABELS[layer]} · {operation}')
                ax.fill_between(x, limits[0], limits[1], color=COLORS[layer], alpha=.12)
        ax.set(xscale='log', yscale='log', xticks=[64, 1024, 65536, 1048576],
               xticklabels=['64 B', '1 KiB', '64 KiB', '1 MiB'], title=algorithm, xlabel='Plaintext payload')
        ax.tick_params(axis='x', labelsize=8)
    axes[0].set_ylabel('Throughput (MiB/s, log scale)')
    axes[-1].legend(fontsize=7)
    fig.suptitle('AEAD throughput · separate timed batches; shading: process-bootstrap 95% CI')
    save(fig, 'aead-throughput')

    fig, axes = plt.subplots(1, 2, figsize=(10, 4.5), layout='constrained', sharex=True, sharey=True)
    for ax, layer in zip(axes, COLORS):
        for hash_name, color in (('SHA2', '#225ea8'), ('SHAKE', '#d95f02')):
            for suffix, marker in (('f', 'o'), ('s', '^')):
                series = [r for r in rows if r['family'] == 'signature' and r['layer'] == layer and
                          r['operation'] == 'Sign' and r['algorithm'].startswith(f'SLH-DSA-{hash_name}-') and r['algorithm'].endswith(suffix)]
                ax.scatter([r['signature_bytes'] / 1024 for r in series], [r['mean_ns'] / 1e6 for r in series],
                           color=color, marker=marker, label=f'{hash_name} · {suffix}')
                for r in series:
                    low, high = [v / 1e6 for v in r['mean_ci95_ns']]
                    ax.vlines(r['signature_bytes'] / 1024, low, high, color=color)
                    ax.annotate(r['algorithm'].split('-')[-1], (r['signature_bytes'] / 1024, r['mean_ns'] / 1e6),
                                xytext=(4, 3), textcoords='offset points', fontsize=8)
        ax.set(yscale='log', xlabel='Signature size (KiB)', title=LABELS[layer])
    axes[0].set_ylabel('Mean signing latency (ms, log scale)')
    axes[-1].legend(fontsize=8)
    fig.suptitle('SLH-DSA signature size and signing latency · 1 KiB payload · bars: 95% CI')
    save(fig, 'slh-size-latency')
