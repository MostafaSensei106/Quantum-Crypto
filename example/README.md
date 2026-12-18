# Quantum-Crypto example

`lib/main.dart` demonstrates the public Dart facade, native keys, encapsulation,
signatures, AEAD, streaming, derivation, both message compositions and ten
security rejection checks. Logs contain public operation results rather than
private key or shared-secret bytes.

```sh
flutter pub get
flutter run -d linux
```

For headless repository checks, build the release library and run the tour test:

```sh
cargo build --locked --release --manifest-path rust/Cargo.toml
flutter test test/example_security_tour_test.dart
```

Run those commands from the repository root. The ML-DSA-65 output is a detached
3309-byte signature, regardless of message length. Hash-based signatures use
final SLH-DSA. Hybrid/STREAM formats remain v2; message packages use v3.

## Device integration and measurements

From this directory, with a booted emulator/simulator or connected device:

```sh
flutter test integration_test/release_test.dart -d DEVICE_ID
flutter drive --driver test_driver/integration_test.dart --target integration_test/release_test.dart --profile -d DEVICE_ID
```

The integration test runs the tour and records distributions for a 1 MiB native
XChaCha20-Poly1305 round trip while an animation renders. It requires at least
20 captured frames. Its `RELEASE_METRICS` record includes mode/environment,
iterations, timing percentiles and peak process RSS. The driver saves the report
under `build/`. Describe emulator versus physical hardware explicitly when
reporting measurements.

Examples for contexts, prehash signatures, all SLH-DSA variants and native child
keys are in the [package README](../README.md). The complete test matrix and
results are in the [verification record](../doc/security-verification.md).
