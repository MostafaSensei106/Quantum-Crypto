# Quantum-Crypto 0.1.0 benchmarks

The 182-workload cryptographic campaign is running on an AMD Ryzen 7 5800H with CachyOS Linux. Each workload requires 30 independent process runs through Rust release and Dart AOT/FFI. Final tables and figures are withheld until that dataset passes validation.

[Live status](../.github/benchmarks/0.1.0/status.json) · [Completion state](../.github/benchmarks/0.1.0/completion.json) · [Registered provenance](../.github/benchmarks/0.1.0/manifest.json) · [Reproduction](../tools/benchmarks/README.md) · [Separate boundary diagnostics](benchmarks-boundary.md).

The final README will show one figure and 12 preselected workloads; this report will contain complete native and Dart tables. Roundtrip remains a separately measured composed path in those tables. Every row declares its call scope: borrowed native core inputs, owned Rust API preparation/cloning, or the public Dart facade including scheduling and conversion.

Mean intervals bootstrap process means; median intervals resample whole process clusters and recompute the pooled median. Ratios bootstrap matched trial IDs. All use 10000 draws and seed 106. Tail display requires at least 100 calls for p90, 200 for p95 and 1000 for p99; raw observations and eligibility flags remain available. Environmental summaries report observed frequency/temperature ranges without automatically deleting samples or inferring throttling. Peak RSS is an absolute high-water observation including runtime and fixtures.

[Pilot archive](../.github/benchmarks/0.1.0/preliminary/README.md) is retained for provenance and excluded from final research statistics. Its five-call tables omit tail percentiles and confidence intervals.
