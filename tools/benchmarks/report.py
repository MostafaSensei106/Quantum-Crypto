"""Generate English methods and results directly from validated observations."""
import json
import numpy as np
from campaign import OUT
from presentation import latency, highlights


def write_report(manifest, rows, observations, per_run):
    info = {r['field'].rstrip(':'): r['data'] for r in json.loads(manifest['lscpu'])['lscpu']}
    starts = [r['process_start_utc'] for r in per_run]
    ends = [r['environment']['utc'] for r in per_run]
    temps = [v for r in per_run for v in r['environment']['cpu_temperature_c'].values()]
    mean_ns = lambda r: f"{r['mean_ns'] / 1000:,.3f}"
    total = sum(r['samples_total'] for r in rows)
    methods = f"""# Experimental methodology: Quantum-Crypto 0.1.0

The experiment evaluated {len(manifest['matrix'])} cryptographic workloads through two separately compiled execution paths on one {info.get('Model name', 'AMD Ryzen 7 5800H')} host. The operating system was CachyOS Linux; the recorded kernel was `{manifest['kernel']}`. Installed memory and the complete CPU topology/features are retained in [manifest.json](manifest.json). Measurement started at {min(starts)} and the last latency/throughput observation was recorded at {max(ends)} (UTC).

## Software and execution paths

The Rust executable used an optimized release build (optimization level 3, thin link-time optimization, one code-generation unit). The Dart executable was compiled with `dart compile exe`; it used ahead-of-time compilation and loaded the optimized native shared library. Flutter test/JIT timings were excluded from this dataset. Compiler versions were:

```text
{manifest['rustc']}
{manifest['dart']}
```

The measured base revision was `{manifest['source_commit']}`. The working tree contained the benchmark harness; SHA-256 fingerprints of all registered measurement sources, resolved dependency locks, both executables and the native shared library identify the actual measured inputs. The source archive contains the registered sources. Dependency versions are retained under [dependencies/](dependencies/).

This cryptographic campaign measures its registered cargo-release artifacts. Its declared release-profile settings do not establish byte identity with a later consumer bundle or prove effective LTO in every artifact. The separate [boundary build verification](../0.1.0-boundary-v1/build-verification.json) captures actual compiler invocations and measures an exact copy of a cargokit Linux release consumer library; it does not retroactively change this campaign's binaries.

Rust timings generally used cached core strategies. HKDF, native handles and messaging used public Rust orchestration. Dart timings used the public facade, including bridge scheduling, data conversion, result construction and wrapper work. Each path measures its stated call boundary. Their difference includes these execution choices and is not an isolated estimate of the FFI instruction cost.

## Experimental design

Each execution path was measured in **30 independently started process runs**. Within each trial the same shuffled case order was used for both paths; the shuffle seed was 106 plus the trial index. Layer order alternated between trials. Workers were pinned to logical CPU {manifest['benchmark_cpu']}; the controller was pinned to logical CPU {manifest['controller_cpu']}. The worker core's SMT siblings were {manifest['smt_siblings']}. SMT, boost, ASLR and the operating system scheduler remained enabled. No cores were reserved exclusively from other host applications. The configured CPU governor was `{manifest['environment']['governor']}` with driver `{manifest['environment']['driver']}`. AC status, frequency observations, CPU temperature, load and CPU pressure were recorded alongside each completed case. Frequency observations are snapshots, not a hardware frequency trace.

Before the main experiment, each case was functionally validated through both paths. A separate five-sample pilot with one warmup per case selected the main sample counts. The slower path's pilot median determined the common count for both layers: `min(20000, max(minimum, ceil(1 second / median)))`. The minimum was 1000 calls for ordinary cases and 20 calls for SLH-DSA cases. Ordinary cases used 100 warmup calls per process; SLH-DSA cases used five. Pilot observations were excluded from all reported results. Exact counts and pilot medians are recorded in [counts.json](counts.json).

Each latency observation measured one completed call using a monotonic timer. Rust used `Instant`; Dart used `Stopwatch` and its reported tick frequency. Fixture generation, key preparation and control validation occurred outside the measured interval. Ordinary signing remained randomized; deterministic and prehashed modes were separate cases. The native harness consumed callable results through `black_box`. Returned native handles were disposed after the latency timestamp. Consequently the latency and throughput experiments have explicitly different cleanup boundaries. Timer-floor observations (10,000 empty timer measurements per process) were recorded; no timer-floor subtraction was applied.

Throughput was measured separately in three timed batches per process. A batch targeted 100 ms based on the observed call mean, subject to a minimum of one and maximum of 5000 calls. Throughput batch timing included output consumption and cleanup. For each process, operations per second equaled total completed operations divided by total batch duration; the reported throughput is the arithmetic mean of the 30 process rates. MiB/s uses plaintext/input bytes divided by 2^20 and is reported for bulk encryption, streaming and hashing. It excludes nonce/tag/header expansion from the byte numerator. KEM, signature and key-derivation results use operations per second.

## Workloads and correctness controls

The matrix includes ML-KEM-512/768/1024; ML-DSA-44/65/87; all 12 SLH-DSA SHA2/SHAKE parameter sets; three ML-KEM+X25519 hybrids; AES-256-GCM, ChaCha20-Poly1305 and XChaCha20-Poly1305; authenticated streaming; three HKDF digests; twelve hash/XOF choices; native key handles; seeded derivation; and both version-3 messaging compositions. Signature payloads were 1024 bytes. Bulk payloads were 64, 1024, 65536 and 1048576 bytes where listed; streaming used 1048576-byte inputs and chunks of 4096 or 65536 bytes. Input byte `i` was `(131*i+17) mod 256`.

Ordinary signature calls used an empty context. Deterministic and prehashed modes used a 32-byte context of 0x43; SHA-512 prehash preparation was outside timing. AEAD used 32-byte associated data of 0x43. Fresh random AEAD keys were prepared for each workload instance. HKDF used a 32-byte secret of 0x52, salt of 0x53, info of 0x49 and 32-byte output. Seeded key generation used 0x35 repeated to the required seed length. Prepared signatures, ciphertexts and key pairs were validated outside timing. First and final latency results were checked; validation failures terminated the worker and were not accepted as measurements. These controls establish the validity of the timed workloads; they are separate from the library's security verification suite.

## Statistical analysis

For each case, latency observations from all 30 runs were retained, yielding {total:,} individual timed calls across both paths and all cases. The mean is the equally weighted arithmetic mean of the 30 process means; all runs for a given case have the same registered sample count. Pooled call durations provide the sample standard deviation (denominator N−1), variance, coefficient of variation, minimum, maximum, p25, p50, p75, p90, p95, p99, interquartile range and median absolute deviation. Quantiles use linear interpolation. Between-process standard deviation of means is also reported.

The 95% confidence interval for a mean was obtained using a percentile bootstrap over the **30 process means**, with 10,000 resamples and NumPy's default random generator seeded with 106. Throughput intervals similarly resampled the 30 process throughput rates. Individual calls within one process were not treated as independent experimental replications. Intervals are pointwise; no multiple-comparison correction or significance ranking was applied. The median 95% interval uses a cluster bootstrap of all 30 processes, recomputing the pooled median for each draw. Weighted empirical order statistics exactly reproduce the linear median of the selected process samples without expanding repeated arrays. Dart/Rust ratios divide mean process latencies and bootstrap the matched trial IDs together. These ratios include the declared call scopes. Tables show p90 only at N ≥100, p95 at N ≥200, and p99 at N ≥1000; the raw observations remain complete. Per-case frequency and temperature ranges summarize case-end snapshots. These do not establish throttling, and no automatic thermal exclusion is applied. No observations were removed as outliers and no winsorization or minimum-only selection was used.

Peak resident memory was measured in a separate fresh process for each case and layer after fixture construction, correctness controls and ten calls. It is an **absolute process high-water mark**, including runtime, shared-library pages and fixtures. One RSS observation per case was collected; it is not a confidence interval, allocation count, per-call increment or leak estimate.

## Scope and reproducibility

These results describe warm, sequential calls on this specific laptop under the recorded operating conditions. They do not measure cold initialization, concurrent client scaling, mobile UI frames or other processors. SMT sibling activity, dynamic boost, thermal state and background system work can affect observed distributions. Randomized keys and signatures were intentionally not fixed; exact timings are not expected to reproduce bit for bit. Resampling intervals quantify observed process variation on this host, not variation across machines.

The raw JSONL gzip records, per-run summaries, analysis sources, CSV/JSON summaries, LaTeX tables, figures and checksums accompany the report. See [reproduction instructions](../../../tools/benchmarks/README.md) in the repository and [summary.csv](summary.csv) for unrounded nanosecond-domain statistics. SVG and PDF figures preserve vector graphics; PNG exports use 300 DPI.
"""
    # This report is three directories under .github; repository root is ../../.. .
    (OUT / 'paper-methodology.md').write_text(methods)
    lines = ['# Experimental results: Quantum-Crypto 0.1.0', '',
             f'The complete dataset comprises {len(rows)} case/layer summaries, 30 process runs per summary and {total:,} timed calls. All registered cases completed with workload validation. No latency samples were excluded.', '',
             'The table reports 12 preselected public Dart AOT/FFI paths. Latency units are microseconds. SD describes call variation; intervals resample independent processes, preserving trial pairing for ratios.', '',
             '| Workload | Mean ± SD | Mean 95% CI | p50 [95% CI] | p90 | p95 | p99 | Dart/Rust [95% CI] | Calls / processes |',
             '|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for r in highlights(rows):
        low, high = [v / 1000 for v in r['mean_ci95_ns']]
        median_low, median_high = [v / 1000 for v in r['median_ci95_ns']]
        ratio_low, ratio_high = r['dart_rust_mean_ratio_ci95']
        lines.append(f"| {r['algorithm']} · {r['operation']} · {r['size']} B | {mean_ns(r)} ± {r['sd_ns'] / 1000:,.3f} | [{low:,.3f}, {high:,.3f}] | {latency(r,'p50_ns')} [{median_low:,.3f}, {median_high:,.3f}] | " +
                     ' | '.join(latency(r,k) for k in ('p90_ns', 'p95_ns', 'p99_ns')) + f" | {r['dart_rust_mean_ratio']:.3f} [{ratio_low:.3f}, {ratio_high:.3f}] | {r['samples_total']} / {r['process_runs']} |")
    lines += ['', 'Complete results: [Rust release](tables/rust.md), [Dart AOT/FFI](tables/dart_aot.md), [CSV](summary.csv), [JSON](summary.json), [per-run CSV](per-run.csv).', '',
              '![Mean latency and confidence intervals](figures/latency-overview.svg)', '',
              'Figure 1. Mean latency for KEM encapsulation and signature generation. Horizontal bars show process-bootstrap 95% confidence intervals. The x-axis is logarithmic; both compiled execution paths are shown separately.', '',
              '![Empirical latency distributions](figures/latency-ecdf.svg)', '',
              'Figure 2. Empirical cumulative latency distributions for three representative workloads. All observations contribute to statistics; at most 2000 positions are drawn per curve, including the extrema.', '',
              '![AEAD throughput](figures/aead-throughput.svg)', '',
              'Figure 3. Separately measured AEAD throughput as a function of plaintext size. Solid lines denote encryption and dashed lines decryption. Shaded areas show 95% confidence intervals over process throughput rates.', '',
              '![SLH-DSA size and latency](figures/slh-size-latency.svg)', '',
              'Figure 4. Signature byte length and observed mean signing latency for all SLH-DSA parameter sets. Marker shape distinguishes f and s parameter sets; color distinguishes SHA2 and SHAKE. Vertical bars show process-bootstrap 95% confidence intervals.', '']
    if temps:
        lines += [f'Across recorded case-end CPU sensor observations, the reported temperature range was {min(temps):.1f}–{max(temps):.1f} °C. These snapshots summarize the available sensor readings and do not establish continuous thermal control.', '']
    for layer in ('rust', 'dart_aot'):
        floors = [value for r in observations if r['layer'] == layer for value in r['timer_floor_ns']]
        lines += [f'For {layer}, the pooled empty-timer p50 was {np.quantile(floors, .5):.1f} ns and p99 was {np.quantile(floors, .99):.1f} ns. Timer observations were not subtracted from call durations.', '']
    lines += [
              'The mean, tail latency and throughput answer different questions. Throughput includes batched result cleanup and is measured independently; it is not computed as the reciprocal of a pooled latency percentile. Absolute RSS observations are available in the full CSV; they include runtime and fixture overhead.', '',
              'For reuse in a research paper, include the experimental methods, dataset identity and host conditions alongside the quoted results. The accompanying LaTeX tables use booktabs and longtable.', '']
    (OUT / 'paper-results.md').write_text('\n'.join(lines))
