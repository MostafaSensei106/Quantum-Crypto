# Benchmark methodology

The harness remains at `test/benchmark_test.dart`; run it explicitly with
`flutter test test/benchmark_test.dart`. Correctness CI excludes this timing suite.
Default counts are 100 warmups and 1000 timed iterations per operation. Optional
`--dart-define=BENCHMARK_WARMUP=3 --dart-define=BENCHMARK_ITERATIONS=5` provides a
smoke run, not publishable performance data.

Record CPU model/features, RAM, device model, OS/version, architecture, power and
thermal state, compiler versions, Rust profile/flags, Flutter mode, commit,
parameter set, message sizes and iteration counts with every published result.
The Rust release profile has LTO; Flutter test timings are not release-mode
mobile UI measurements. Dart measurements include bridge and wrapper work;
Rust benchmark API measurements time native operations separately. Do not
subtract unrelated measurements to claim precise FFI overhead.

Report distributions over repeated runs, peak RSS, allocations, and warmup
policy. A debug/profile Flutter application on physical Android/iOS devices is
needed to assess frame timing and UI responsiveness; release native throughput
alone cannot establish that. Include a semantically equivalent Dart baseline
with matching algorithms, parameters, input sizes and execution strategy before
claiming a comparative advantage. NTT optimizations come from dependencies.

Parameter-set timing need not be monotonic in one noisy run. CPU dispatch,
cache, build configuration and measurement variance can affect results; investigate
and repeat unexpected orderings rather than inventing an explanation. Keep
ML-KEM key generation separate from HKDF seed-byte derivation and label the
Encrypt-then-Sign pipeline correctly.

[Historical numbers](benchmarks-legacy.md) lack environment details. They are
retained as historical observations, not measurements for 0.0.3 or a Dart baseline.

## Recorded 0.1.0 engineering measurements

Linux x64 host: AMD Ryzen 7 5800H, 15,695,160 KiB reported RAM, CachyOS Linux
7.3.9, Flutter 3.50.3 / Dart 3.14.3, Rust 1.100.1. Native Rust uses the release
profile (opt-level 3, thin LTO, one codegen unit). The host harness runs under
`flutter_test` JIT. Three repetitions each use ten warmups, 1000 metadata calls,
and 100 calls per cryptographic operation. Payload comparison happens outside
the timed region. Host peak process RSS was 189.7–193.8 MiB across the runs.
Power/thermal state was not controlled; these are recorded local observations.

| Workload | p50 range over 3 runs (µs) | p95 range over 3 runs (µs) |
| --- | ---: | ---: |
| Metadata FFI + DTO round trip | 93–94 | 115–123 |
| ML-DSA-65 native-handle sign, 1 KiB | 702–836 | 1804–2138 |
| XChaCha20-Poly1305 encrypt + decrypt, 1 KiB | 227–234 | 319–322 |
| XChaCha20-Poly1305 encrypt + decrypt, 1 MiB | 9919–10472 | 11868–12838 |

The metadata path measures a small complete bridge/DTO call. It is not a
zero-work FFI benchmark and is not subtracted from cryptographic measurements.
Native-only ML-DSA benchmark averages and raw repetitions are retained alongside
the distributions in `build/release-verification/metrics.json` and the
[verification manifest](verification-0.1.0.json).

An Android x64 Medium_Phone_API_36.1 emulator run used profile mode with a
Rust release library, headless software rendering and a 2 GiB emulator memory
configuration. A live rotation animation ran during 50 timed 1 MiB XChaCha20-
Poly1305 encrypt/decrypt iterations after five warmups. Results: round-trip
p50 **47,509 µs**, p95 **61,784 µs**; **266 captured frames**, frame-total p50
**34,044 µs**, p95 **218,545 µs**; peak process RSS **222.1 MiB**. Host fuzzing
was still active during this emulator observation. These frame results describe
that virtualized workload; physical-device frame budgets require device runs.

Reproduce the host distribution collection after building the native release:

```sh
python3 tools/collect_metrics.py
```

Device/profile measurement commands are in the [example guide](../example/README.md).
