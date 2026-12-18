# FFI boundary diagnostics

The independent boundary campaign measures no-op and unchanged-byte echo calls through Rust, synchronous Dart AOT/FFI and asynchronous Dart AOT/FFI. Echo sizes are 0 B, 1 KiB, 64 KiB and 1 MiB. The 30-trial measurement phase is queued after the cryptographic campaign to avoid simultaneous benchmark workers.

The measured shared library comes directly from a `cargokit` Linux release consumer bundle. [Build verification](../.github/benchmarks/0.1.0-boundary-v1/build-verification.json) records its SHA-256, actual compiler invocations and effective optimization settings. The shipped mixed-crate library invocation omits LTO; the separate native reference disables it explicitly to match. See the [rustc LTO documentation](https://doc.rust-lang.org/rustc/codegen-options/index.html#lto).

The Rust echo reference includes owned input construction. Dart includes generated bridge conversion; asynchronous calls additionally include scheduling and awaiting completion. Ratios describe these complete call boundaries. Timer-floor observations remain unadjusted. No numbers are published before all 30 paired trials pass validation.

[Reproduction guide](../tools/benchmarks/README.md).
