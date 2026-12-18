# Quantum-Crypto 0.1.0 research benchmarks

This harness measures 182 workloads through Rust release and standalone Dart AOT/FFI. Each case is sampled in 30 independent process runs per layer. It writes raw observations and research artifacts under `.github/benchmarks/0.1.0/`. It never publishes to pub.dev or creates a GitHub release.

## Build and run

Use a fresh checkout with no registered campaign output. Install the toolchains recorded in the dataset manifest, resolve the committed Dart lock using Flutter, and install the Python analysis requirements in your chosen environment:

```sh
flutter pub get --enforce-lockfile
python3 -m pip install -r tools/benchmarks/requirements.txt
python3 tools/benchmarks/build.py
python3 tools/benchmarks/campaign.py all
python3 tools/benchmarks/analyze.py
python3 tools/benchmarks/publish_local.py
```

Run from the repository root. The standalone AOT worker loads `rust/target/release/libquantum_crypto.so`. The manifest pins source and binary SHA-256 hashes before the experiment; workers refuse source/binary changes. Rebuilding a registered campaign is rejected. Preserve that dataset and use a fresh checkout for a different build. The source archive and dependency locks identify the measured tree even when its harness had not yet been committed.

`all` performs correctness validation, a pilot, 30 measurement trials and separate memory observations, sequentially. For explicit staging:

```sh
python3 tools/benchmarks/campaign.py validate
python3 tools/benchmarks/campaign.py pilot
python3 tools/benchmarks/campaign.py measure
python3 tools/benchmarks/campaign.py memory
```

Only one campaign controller may run at a time. Do not run another copy while a controller is active. Keep the laptop on AC and awake for the full experiment. The harness does not change governor, boost, SMT, thermal policy or suspend settings. It pins workers to one logical CPU and records environmental observations; other host applications can still use that physical core or its SMT sibling.

The active campaign resumes through `python3 tools/benchmarks/isolated.py measure`. This restores the exact registered sources from Git objects into `build/benchmarks/registered-source`, verifies their SHA-256 hashes, and copies the unchanged registered binaries. Later formatting edits in the working tree therefore do not change the measured build. The finisher also uses this snapshot for memory collection and final analysis. Never start a second controller while the active one is running.

Avoid recursive formatting/code generation over the registered build snapshot. If an external formatter modifies those source copies, the next trial stops; resume through `isolated.py` to restore their recorded bytes. Verified frozen binaries are retained even when the working-tree library is rebuilt.

## Resume and progress

The controller checkpoints each completed case in an incremental JSONL journal. Completed process trials become gzip files. To resume after interruption, run the same phase using unchanged measured sources and binaries. Completed cases are preserved; the remaining cases execute in a new process. Their worker-start records retain separate process identities. Resume does not combine partial call samples: a case interrupted mid-measurement runs again in full, and its unaccepted partial output is not included. For a given case and layer, each of the 30 trial observations comes from an independently started worker process.

```sh
cat .github/benchmarks/0.1.0/status.json
tail -n 10 /tmp/qc-research-measure.log
```

The current long-running campaign uses a finishing process, `finish.py`, which waits for all 60 measurement files, collects memory, validates the full dataset, creates the tables/figures, and replaces the local benchmark documentation. It reports its state in `.github/benchmarks/0.1.0/completion.json`. Restarting it after an interruption is safe once the measurement controller is running or has completed:

```sh
python3 tools/benchmarks/finish.py
```

## Statistical definitions

- Latency: one completed call; fixture setup, correctness checks and previous output cleanup are outside timing. Results are consumed and checked outside timing. Native handles returned by derivation are disposed outside individual latency intervals.
- Sampling: a five-call pilot selects a common count for both layers, targeting one second for the slower layer, bounded at 20,000 calls. Minimum 1000 calls for ordinary cases or 20 for SLH-DSA cases. Warmups are 100 or five, respectively. All 30 runs use the registered count. Pilot data is excluded.
- Mean: arithmetic mean of the 30 run means. SD, variance, CV, p25/p50/p75/p90/p95/p99, IQR, MAD and extrema describe all pooled call observations. No outliers are deleted. Quantiles use linear interpolation; variance/SD use N−1.
- Mean 95% CI: percentile bootstrap of 30 **process means**, 10,000 resamples, fixed NumPy RNG seed 106. Median CI resamples whole process clusters and recomputes the pooled median using exact weighted order statistics; it does not bootstrap 30 process medians as a substitute. Throughput intervals use independent process rates. These are pointwise intervals, without simultaneous-comparison adjustments.
- Dart/Rust ratio: ratio of the two mean process latencies, bootstrapping matched trial indices together. Pairing is checked explicitly by trial ID. Call scopes accompany every row; the ratio is not a subtraction-based estimate of pure FFI instruction cost.
- Tail display: p90 requires at least 100 calls, p95 at least 200 and p99 at least 1000. Below those thresholds tables show a dash. Raw computed statistics and observations are retained with eligibility flags. The README publishes no pilot numbers, then shows 12 preselected final results; detailed tables include Roundtrip as a measured composed path.
- Throughput: three additional timed batches per process, each aiming for 100 ms with a 5000-call cap. Output consumption and cleanup occur inside throughput timing. Compute each process rate as total operations divided by total batch time, then average its 30 process rates. MiB/s uses input bytes / 2^20 for bulk operations. No reciprocal-percentile throughput estimates are used.
- RSS: one separate fresh process for each case/layer, with fixture construction, validation and ten operations. Absolute high-water RSS includes runtime and fixtures; it does not measure per-call allocated bytes or leaks.
- Timer observations: 10,000 empty monotonic-timer intervals per worker. Recorded raw and summarized without subtracting them from measurements.

The Rust core and Dart public facade include different orchestration, conversion and scheduling boundaries. Label them separately; their difference is not an isolated measurement of FFI instruction overhead. See each workload's setup in `native/src/workloads.rs` and `aot_workloads.dart`.

Per-case CSV scopes identify borrowed core calls, owned Rust API inputs, native handles and messaging clones, and seeded signature input construction. Frequency/temperature ranges summarize the available case-end snapshots; the analysis retains every sample and does not infer throttling from a frequency drop. RSS remains an absolute process high-water mark, not an allocation or leak estimate.

## Independent boundary campaign

```sh
python3 tools/benchmarks/build_boundary.py
python3 tools/benchmarks/boundary.py validate
python3 tools/benchmarks/boundary.py all
```

Build once before registration; rebuilding a registered campaign is rejected. The builder creates a Linux release consumer using cargokit, captures actual compiler invocations with a Rust compiler wrapper, and copies the bundled `.so` byte-for-byte into the boundary build. It verifies effective opt-level, codegen-unit, target-CPU/feature and LTO settings against the native reference. With the current mixed cdylib/staticlib/rlib crate, the actual library invocation omits LTO despite the manifest requesting it; the reference explicitly disables LTO to match. Declared profiles and actual compiler flags are both recorded. `--reuse-consumer` requires a matching captured consumer source manifest.

The boundary dataset is separate at `.github/benchmarks/0.1.0-boundary-v1/`. Five cases (no-op and echo at 0, 1024, 65536 and 1048576 bytes) run in Rust, Dart AOT sync and Dart AOT async. Each of 30 trials starts three independent processes, rotates layer order, and uses a shared shuffled case order. Direct synchronous calls do not await in the timed branch; the async forwarder returns the generated Future without adding another async wrapper. Echo controls verify the entire output outside timing. The benchmark facade interfaces remain unchanged.

The pilot selects common sample counts from the slowest path; throughput batches run until 100 ms or one million calls, retaining actual duration, cap and target flags. Before/after environment observations are captured by the controller on receipt of worker markers/results; they are not continuous hardware traces. Native echo includes input ownership construction. No-op remains subject to timer and harness dispatch overhead; no timer-floor subtraction is applied.

The active finisher queues boundary measurement **after** the cryptographic campaign and its memory/analysis stages. Do not manually start its measurement phase concurrently. Validation uses the controller CPU and is excluded from results. All three paths must complete 30 trials before the boundary summary, paired Dart/Rust and async/sync ratios, tables and SVG/PDF/PNG figure are exported. Full mobile, fixed-frequency, external-baseline and GC experiments are separate work.

## Outputs

`manifest.json` records environment, toolchains, source revision, source/binary fingerprints and workload matrix. `counts.json` fixes sampling decisions. `raw/` holds the 60 measurement JSONL gzip files; `memory/` holds fresh-process RSS measurements. `summary.csv` and `summary.json` contain all metrics in raw nanosecond units, with MiB/s and ops/s columns. `per-run.csv` and `.json` retain the independent process estimates and environmental snapshots.

`paper-methodology.md` and `paper-results.md` provide English text and captions grounded in the actual campaign. `tables/` includes Markdown and LaTeX; use `\usepackage{booktabs,longtable}`. `figures/` contains SVG, PDF and 300 DPI PNG versions of latency confidence intervals, ECDFs, AEAD throughput and SLH-DSA signature-size/latency plots. `sources/measurement-source.tar.gz` preserves the registered measurement sources. `checksums.json` identifies the complete exported artifact set.

`analysis-source.tar.gz` accompanies each final dataset (under `sources/` for the cryptographic campaign) and preserves the exact Python analysis, tests, requirements and guide. `analysis-environment.json` records their hashes and Python/NumPy/Matplotlib versions. The plain Python statistics functions can be used with the archived raw observations for independent recalculation; the full campaign exporter also enforces its registered-build provenance guard.

`publish_local.py` updates only the README performance section, benchmark documentation, a benchmark evidence reference in the security verification document and a changelog entry after validating dataset checksums. It preserves other README sections and detects edits to the registered benchmark section. `build.py` registers its initial hash in `build/benchmarks/readme-section.sha256`. Generating results alone never writes the README.

## Verify the analysis code

```sh
python3 -m unittest discover -s tools/benchmarks -p 'test_*.py'
dart analyze tools/benchmarks
cargo clippy --locked --manifest-path tools/benchmarks/native/Cargo.toml
```

The statistics tests cover known distributions, units, resampling reproducibility, exact constant intervals and invalid/incomplete runs. Artifact tests use explicitly synthetic data in temporary directories; synthetic fixtures never enter the campaign dataset.
