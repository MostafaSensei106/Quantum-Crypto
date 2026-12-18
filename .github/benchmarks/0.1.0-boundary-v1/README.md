# Quantum-Crypto 0.1.0 boundary campaign

Status: **validation passed; 30-trial measurement queued after the cryptographic campaign**. No performance summary is published yet.

The five cases are no-op and unchanged-byte echo at 0 B, 1 KiB, 64 KiB and 1 MiB. Rust, synchronous Dart AOT/FFI and asynchronous Dart AOT/FFI each require 30 independently started process runs. Each trial rotates the path order and uses the same shuffled case order across paths.

[Manifest](manifest.json) records the frozen source and binary hashes, toolchains and host. [Build verification](build-verification.json) confirms the measured shared library is an exact copy of the cargokit Linux release bundle, with matching effective optimization settings and 97 shared dependency version/feature configurations in this build. The native reference explicitly disables LTO to match the actual mixed-crate library invocation; both declared profiles and actual flags are retained.

Validation data is excluded from statistics. The final exporter requires all 90 process trials, adds process-level mean intervals, cluster-bootstrap median intervals, paired Dart/Rust and async/sync ratio intervals, sample-qualified percentiles, raw records, per-run environment observations, tables and SVG/PDF/PNG figures.

[Methods and scope](../../../doc/benchmarks-boundary.md) · [Reproduce](../../../tools/benchmarks/README.md).
