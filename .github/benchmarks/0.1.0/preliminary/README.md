# Quantum-Crypto 0.1.0 preliminary benchmark observations

AMD Ryzen 7 5800H; CachyOS Linux x86-64. Rust release and standalone Dart AOT/FFI were measured separately. Each layer completed all 182 cases in one process, with one warmup and five individual timed calls per case. These are pilot observations, not the planned 30-process research results. No confidence intervals, independent throughput rates or RSS estimates are inferred from this pilot. Tail quantiles are not displayed for this five-call pilot.

Times use monotonic timers. Fixture setup and correctness validation are outside the timed region. All case controls passed. The dataset manifest records the compiler versions, binary/source hashes, CPU affinity and environment. Native core and Dart public-facade call boundaries include different orchestration work. Full 30-run collection remains active; it will replace these preliminary tables after validation.

All latency values below are microseconds. SD is the sample standard deviation; quantiles use linear interpolation. Every measured call is retained. Complete unrounded statistics: [CSV](summary.csv), [JSON](summary.json). Raw observations: [Rust](../pilot/rust-00.jsonl.gz), [Dart AOT](../pilot/dart_aot-00.jsonl.gz). Provenance: [manifest](../manifest.json).

Archived tables: [Rust](rust.md), [Dart AOT](dart_aot.md). Tail percentiles are omitted because each case contains five calls. These files are excluded from the final campaign statistics.
