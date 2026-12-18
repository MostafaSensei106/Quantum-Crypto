<h1 align="center">Quantum-Crypto</h1>
<p align="center">
  <img src="https://socialify.git.ci/MostafaSensei106/Quantum-Crypto/image?custom_language=Rust&font=KoHo&language=1&logo=https%3A%2F%2Favatars.githubusercontent.com%2Fu%2F138288138%3Fv%3D4&name=1&owner=1&pattern=Floating+Cogs&theme=Light" alt="Banner">
</p>

<p align="center">
  <strong>Post-quantum cryptography for Flutter, powered by Rust.</strong><br>
  Native FFI integration for <i>ML-KEM and ML-DSA</i>, <i>native key management</i>, and <i>authenticated encryption</i>.
</p>


<p align="center">
  <a href="https://pub.dev/packages/quantum_crypto"><img src="https://img.shields.io/pub/v/quantum_crypto.svg" alt="pub version"></a>
  <a href="https://pub.dev/packages/quantum_crypto/score"><img src="https://img.shields.io/pub/points/quantum_crypto.svg" alt="pub points"></a>
  <img src="https://img.shields.io/badge/version-0.1.0-blue" alt="Version: 0.1.0">
  <img src="https://img.shields.io/badge/platforms-android%20%7C%20ios%20%7C%20linux%20%7C%20macos%20%7C%20windows-blue" alt="Platforms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="License: GPL-3.0"></a>
</p>

**0.1.0** brings all **12 SLH-DSA parameter sets**, **context-aware and prehashed signatures**,
**reproducible PQC keys**, and **native child-key derivation**, alongside ML-KEM,
ML-DSA, hybrid exchange, AEAD and authenticated streaming.
See [what changed](CHANGELOG.md) and the [migration guide](doc/migration-0.1.0.md).

## Table of Contents

- [The Quantum Threat & The Solution](#quantum-threat)
- [Why Choose Quantum-Crypto?](#why-choose-quantum-crypto)
- [Tech Stack](#tech-stack)
- [Prerequisites](#prerequisites)
- [Getting Started (Installation)](#getting-started)
- [Basic Usage](#basic-usage)
- [Advanced Usage](#advanced-usage)
- [Performance Benchmarks](#performance-benchmarks)
- [Architecture](#architecture)
- [Testing](#testing)
- [Security & Migration](#security-and-migration)
- [Contributing](#contributing)
- [License](#license)


---

<a id="quantum-threat"></a>

## 🛡️ The Quantum Threat & The Solution

Classical public-key schemes such as RSA and elliptic-curve cryptography face a
threat from sufficiently capable quantum computers. ML-KEM and ML-DSA provide
post-quantum alternatives for key encapsulation and digital signatures.

Quantum-Crypto brings these operations into Flutter through a Rust, alongside
authenticated symmetric encryption and native key management. Choosing an algorithm
is one part of building a secure application: key authentication, protocol design,
storage and operational limits complete the application’s security design.

---

<a id="why-choose-quantum-crypto"></a>

## 🤔 Why Choose Quantum-Crypto?

Use a Dart facade for post-quantum operations while keeping cryptographic computation
in native implementations. Native key handles let application code generate a key,
sign or decrypt with it, read its public key, and dispose it without transporting
the generated private key into Dart.

**The FFI Advantage:**
The Rust dependencies provide the mathematical implementations and optimizations,
including NTT operations. `flutter_rust_bridge` connects them to the Dart API.
Buffer transfers, wrapper work and copies still involve Dart, and linking may be
static or dynamic depending on the platform. Performance and UI responsiveness
must be measured for the intended workload and device.

### 🔬 Technical Implementation Comparison

| Vector | Dart Cryptography | Pure Dart PQC | **Quantum-Crypto (Rust/FFI)** |
| :--- | :--- | :--- | :--- |
| **Mathematical Core** | Depends on the package and algorithms | Depends on the implementation | **Pure Rust PQC and RustCrypto implementations** |
| **Algorithm Standards** | Must be checked per implementation | Must be checked per implementation | **Final FIPS 203/204/205 algorithm implementations** |
| **Secret Memory** | Depends on package and runtime behavior | Secrets may reside in Dart memory | **Optional native handles; byte APIs/import/export still involve Dart** |
| **Thread Isolation** | Synchronous work can occupy its isolate; isolates are available | Can use isolates for CPU work | **Async bridge calls for native operations; measure end-to-end responsiveness** |
| **Forward Secrecy** | A property of the protocol | A property of the protocol | **Not provided by the current static-recipient hybrid/message constructions** |

Implementation language alone does not establish standards compliance, security,
responsiveness or a speed advantage. Comparative performance requires equivalent
algorithms, parameters and execution conditions.

---

<a id="tech-stack"></a>

## 🛠 Tech Stack

- **Language**: Dart (public API), Rust, pinned `fips203` / `fips204` / `fips205` backends.
- **Framework**: Flutter / Dart.
- **FFI Bridge**: `flutter_rust_bridge` **2.13.0**, with matching generated bindings.
- **Key Management**: opaque native handles, fixed usage/export policies, synchronized disposal.
- **Algorithms Supported**:
  - Key Encapsulation (KEM): **ML-KEM-512, ML-KEM-768, ML-KEM-1024**.
  - Digital Signatures (DSA): **ML-DSA-44, ML-DSA-65, ML-DSA-87**.
  - Hash-Based Signatures: **SLH-DSA SHA2 and SHAKE**, with **128/192/256** security parameter sets and both **fast (`f`) / small (`s`)** variants  all **12** final FIPS 205 schemes.
  - Hybrid KEM v2: **X25519 + ML-KEM**, with context-bound HKDF and non-contributory X25519 rejection.
  - AEAD Encryption: **AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305**, with optional AAD.
  - Hashing: **SHA-224/256/384/512**, **SHA-512/224 and /256**, **SHA3-224/256/384/512**, **SHAKE128/256**.
  - Data Processing: **STREAM-based in-memory chunked encryption v2**, **HKDF-SHA256/384/512**, **canonical PQC seeds and domain-separated native child keys**.
  - Signature Capabilities: **FIPS contexts**, **randomized / deterministic signing**, **HashML-DSA / HashSLH-DSA**, **public-key recovery** and **algorithm metadata**.

Android, iOS, Linux, macOS and Windows are the native plugin targets. The
[verification report](doc/security-verification.md) records conformance results,
platform checks and the release test matrix.

---

<a id="prerequisites"></a>

## 📋 Prerequisites

> [!TIP]
> You can use the Dart API without writing Rust. The Rust toolchain is required
> on the development machine to compile the native  for the target platform.

- Install **Flutter 3.38+ / Dart 3.10+** and the platform toolchains; check your setup with `flutter doctor`.
- Install **Rust 1.100+** and Cargo using [rustup](https://rustup.rs).
- **Windows**: install the C/C++ build tools required by Rust and Flutter Windows builds.
- **macOS / iOS**: install Xcode and the tooling required by Flutter for the target.
- **Android**: install **compile SDK 36+** and the NDK required by Flutter. The plugin minimum is API 21; the app must also meet its Flutter SDK’s minimum.
- **Linux**: install Flutter's desktop build dependencies, including a C/C++ compiler,
  CMake, Ninja, pkg-config and GTK development libraries.

> [!IMPORTANT]
> Flutter platform build scripts compile the Rust  during application builds.
> When running repository tests, build the native release library first so the
> bridge can load it. Linux interoperability tests also require Python 3 and
> system OpenSSL `libcrypto`.

---

<a id="getting-started"></a>

## 🚀 Getting Started (Installation)

### 1. Add the Dependency

Add the package to your `pubspec.yaml`:

```yaml
dependencies:
  quantum_crypto: ^0.1.0
```

```bash
flutter pub get
```

Review the [0.1.0 migration guide](doc/migration-0.1.0.md) before upgrading
stored signatures or encrypted messages. ML-DSA uses detached signatures and
message packages use v3; STREAM and hybrid exchange retain v2.

### 2. Initialization

Initialize once before cryptographic operations. In your Flutter application's
`main()`, initialize the bridge before calling `runApp`:

```dart
import 'package:flutter/widgets.dart';
import 'package:quantum_crypto/quantum_crypto.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await QuantumCrypto.init();
  // Call runApp with your application's root widget here.
}
```

### 3. Working on This Repository

```bash
git clone https://github.com/MostafaSensei106/Quantum-Crypto.git
cd Quantum-Crypto
flutter pub get
cargo build --release --manifest-path rust/Cargo.toml
```

No database, server credentials or application `.env` file is required for the
library examples. Package the matching native binary and Dart bindings together.

---

<a id="basic-usage"></a>

## 📖 Basic Usage

The snippets assume `QuantumCrypto.init()` has completed. Import
`dart:typed_data`, `dart:convert` when using UTF-8, and
`package:quantum_crypto/quantum_crypto.dart`. Statement-only snippets belong
inside an `async` function. Prefer native handles when private keys do not need
to leave Rust; the explicit byte-key APIs remain available.

### 1. Key Encapsulation Mechanism (ML-KEM)

Generate post-quantum keys and encapsulate a shared secret. This example uses
explicit byte-key APIs: the private key and shared secret reside in Dart.
For a native-only secret path, use `nativeKeys.generateKem`,
`nativeKeys.encapsulateKem`, and the recipient handle's `decapsulate`.

```dart
import 'package:quantum_crypto/quantum_crypto.dart';

Future<void> performKem() async {
  // 1. Generate Key Pair (e.g. ML-KEM-768 for NIST Security Level 3)
  final keyPair = await QuantumCrypto.kem.generateKeyPair(KemAlgorithm.mlKem768);

  // 2. Sender encapsulates a shared secret using the recipient's public key
  final encapsulation = await QuantumCrypto.kem.encapsulate(
    algorithm: KemAlgorithm.mlKem768,
    publicKey: keyPair.publicKey,
  );

  // Send encapsulation.ciphertext over the network...

  // 3. Recipient decapsulates to retrieve the exact same shared secret
  final sharedSecret = await QuantumCrypto.kem.decapsulate(
    algorithm: KemAlgorithm.mlKem768,
    ciphertext: encapsulation.ciphertext,
    secretKey: keyPair.secretKey,
  );
}
```

### 2. Digital Signatures (ML-DSA)

Sign without exposing a private key:

```dart
final key = await QuantumCrypto.nativeKeys.generateDsa(
  algorithm: DsaAlgorithm.mlDsa65,
  exportable: false,
);
try {
  final message = Uint8List.fromList([1, 2, 3]);
  final signature = await key.sign(message);
  final publicKey = await key.publicKey();
  final valid = await QuantumCrypto.dsa.verify(
    algorithm: DsaAlgorithm.mlDsa65,
    message: message,
    signature: signature,
    publicKey: publicKey,
  );
  print(valid);
} finally {
  await key.dispose();
}
```

The private key remains in Rust in this path. `dispose()` waits for active use,
clears the owned secret buffers and invalidates every native alias. Call it
explicitly; bridge finalization is only a backup. Handles live in this process
and are not hardware-backed keys or a persistent keystore.

`generateKem`, `generateHybrid`, `generateSlhDsa`, `generateAead`, and
`generateSeed` provide the other key types. `usages` can restrict operations;
incompatible operations are rejected in Rust. See [native key management](doc/native-keys.md).

### 3. Hash-Based Signatures (SLH-DSA)

Choose from all twelve final FIPS 205 parameter sets through `QuantumCrypto.slhDsa`.
SHA2 and SHAKE each support 128, 192 and 256, with `f` variants favoring signing
speed and `s` variants producing smaller signatures. Signatures are **detached**.
Use `nativeKeys.generateSlhDsa` to keep private key bytes in Rust.

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:quantum_crypto/quantum_crypto.dart';

Future<void> signHashBased() async {
  final message = Uint8List.fromList(utf8.encode("Critical Contract"));

  // 1. Generate Key Pair (Level 1; use 192f/256f for Levels 3/5)
  final keyPair = await QuantumCrypto.slhDsa.generateKeyPair(
    SlhDsaAlgorithm.slhDsaSha2_128f,
  );

  // 2. Sign (returns detached signature bytes)
  final signature = await QuantumCrypto.slhDsa.sign(
    algorithm: SlhDsaAlgorithm.slhDsaSha2_128f,
    message: message,
    secretKey: keyPair.secretKey,
  );

  // 3. Verify
  final isValid = await QuantumCrypto.slhDsa.verify(
    algorithm: SlhDsaAlgorithm.slhDsaSha2_128f,
    message: message,
    signature: signature,
    publicKey: keyPair.publicKey,
  );
  print('SLH-DSA signature valid: $isValid');
}
```

### 4. AEAD Symmetric Encryption

```dart
final key = await QuantumCrypto.nativeKeys.generateAead(
  algorithm: AeadAlgorithm.xChaCha20Poly1305,
);
try {
  final message = Uint8List.fromList([10, 20, 30]);
  final metadata = Uint8List.fromList([1]);
  final ciphertext = await key.encrypt(message, associatedData: metadata);
  final plaintext = await key.decrypt(ciphertext, associatedData: metadata);
  print(plaintext);
} finally {
  await key.dispose();
}
```

AAD is authenticated but unencrypted; both parties must supply identical bytes.
The existing `QuantumCrypto.aead` byte-key API also accepts `associatedData`.
For byte-key applications use `Random.secure()` or an operating-system CSPRNG,
not a zero-filled `Uint8List(32)`. Keep persistent keys in a platform keystore or
an encrypted key store whose wrapping key is protected separately. Handle export
and platform storage integration are explicit application responsibilities.

Random 96-bit nonces have a birthday collision risk. Adopt a conservative
application limit of at most 2^16 encryptions per key across all senders and
copies of that key, and rotate earlier for your threat model. This is a project
policy, not a universal AEAD security bound or an enforced counter. Prefer
XChaCha20-Poly1305 for random-nonce workloads; rotate keys for exposure and
lifecycle reasons even with its larger nonce space. See [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html)
and [SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final).

### 5. Key Serialization

Easily convert keys between raw bytes, Hex, and Base64 formats.

```dart
import 'package:quantum_crypto/quantum_crypto.dart';

Future<void> serializeKeys() async {
  final keyPair = await QuantumCrypto.kem.generateKeyPair(KemAlgorithm.mlKem768);

  // To String
  final hexString = await QuantumCrypto.keys.bytesToHex(keyPair.publicKey);
  final base64String = await QuantumCrypto.keys.bytesToBase64(keyPair.publicKey);

  // From String
  final restoredKey = await QuantumCrypto.keys.hexToBytes(hexString);
}
```

### 6. Cryptographic Hashing

One-shot SHA-2 and SHA-3 digests for key commitment, content addressing, and
transcript hashing around the PQC primitives.

```dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:quantum_crypto/quantum_crypto.dart';

Future<void> hashData() async {
  final data = Uint8List.fromList(utf8.encode("hello"));

  final sha256 = await QuantumCrypto.hash.digest(HashAlgorithm.sha256, data);
  final sha3 = await QuantumCrypto.hash.digest(HashAlgorithm.sha3_512, data);
  print('SHA-256: ${sha256.length} bytes, SHA3-512: ${sha3.length} bytes');
}
```

### 7. Native Key Management

| Key type | Constructor | Secret operations |
| :--- | :--- | :--- |
| ML-DSA | `generateDsa` | `sign`, `signPrehashed`, `signAndEncrypt`, `encryptAndSign` |
| SLH-DSA | `generateSlhDsa` | `sign`, `signPrehashed` |
| ML-KEM | `generateKem` | `decapsulate` into a shared-secret handle |
| Hybrid | `generateHybrid` | `decapsulate`, `decryptAndVerify`, `verifyAndDecrypt` |
| AEAD | `generateAead` | `encrypt`, `decrypt`, `streamEncrypt`, `streamDecrypt` |
| Master seed | `generateSeed` | `deriveAead`, `deriveKeyPair` |
| Shared secret | Encapsulation result | `deriveAead` |

`exportable` defaults to `false` and cannot be enabled later. `exportSecret()` is
an explicit operation that succeeds only for an exportable key; exported bytes
then reside in Dart. `importKey` supports existing keys but cannot erase the
original Dart copies. A non-exportable parent cannot derive an exportable child.
The `usages` option restricts permitted operations in Rust.

Use `try/finally` and `await key.dispose()`. Disposal waits for active operations,
clears project-owned secret buffers, and invalidates native aliases. Derived
children have independent lifetimes. See [native key management](doc/native-keys.md)
for import, export and lifecycle details.

---

<a id="advanced-usage"></a>

## 🔬 Advanced Usage

### Defense-in-Depth with Hybrid KEM

Hybrid v2 combines ML-KEM and X25519 with a versioned, context-bound HKDF.
X25519 non-contributory shared secrets are rejected. All three parameter sets
are project constructions, not implementations of an established hybrid protocol.
A sufficiently capable quantum computer threatens X25519 as well; it is not a
fallback guarantee against quantum attacks on ML-KEM.

```dart
final hybridKeyPair = await QuantumCrypto.hybrid.generateKeyPair(
  HybridKemAlgorithm.mlKem768X25519,
);
final result = await QuantumCrypto.hybrid.encapsulate(
  algorithm: HybridKemAlgorithm.mlKem768X25519,
  mlKemPublicKey: hybridKeyPair.mlKemPublicKey,
  x25519PublicKey: hybridKeyPair.x25519PublicKey,
);
final sharedSecret = await QuantumCrypto.hybrid.decapsulate(
  algorithm: HybridKemAlgorithm.mlKem768X25519,
  mlKemCiphertext: result.mlKemCiphertext,
  x25519EphemeralPk: result.x25519EphemeralPk,
  mlKemPublicKey: hybridKeyPair.mlKemPublicKey,
  x25519PublicKey: hybridKeyPair.x25519PublicKey,
  mlKemSecretKey: hybridKeyPair.mlKemSecretKey,
  x25519SecretKey: hybridKeyPair.x25519SecretKey,
);
print(sharedSecret.length); // 32; byte-key API output resides in Dart.
```

For native shared secrets, use `nativeKeys.generateHybrid` and
`nativeKeys.encapsulateHybrid`, then derive an AEAD handle on each side with
the same algorithm, context and key index. The v2 ciphertext includes a version
byte; preserve the bytes exactly as returned. See [protocol formats](doc/protocols-v2.md).

### Sign-then-Encrypt Secure Messaging

The `messaging` APIs and matching native-key methods provide Sign-then-Encrypt
and Encrypt-then-Sign. Hybrid recipient keys are required. Version, composition,
algorithms, public keys, KEM outputs and application AAD are bound cryptographically.
Applications must authenticate public keys and implement identity, sessions,
sequence/message IDs and replay detection. These are message protection
primitives, not a complete chat protocol. Static recipient keys do not provide
forward secrecy after recipient-key compromise.

Both ML-DSA and SLH-DSA return detached signatures. Message protection v3
signs a domain-separated SHA-256 transcript digest. The separate
`signPrehashed` / `verifyPrehashed` APIs implement HashML-DSA and HashSLH-DSA.

This native-key example keeps generated signing and recipient private keys in Rust:

```dart
final sender = await QuantumCrypto.nativeKeys.generateDsa(
  algorithm: DsaAlgorithm.mlDsa65,
);
try {
  final recipient = await QuantumCrypto.nativeKeys.generateHybrid(
    algorithm: HybridKemAlgorithm.mlKem768X25519,
  );
  try {
    final message = Uint8List.fromList(utf8.encode('Top Secret'));
    final context = Uint8List.fromList(utf8.encode('example/message/v2'));
    final package = await sender.signAndEncrypt(
      message: message,
      recipientAlgorithm: HybridKemAlgorithm.mlKem768X25519,
      recipientMlKemPublicKey: await recipient.publicKey(),
      recipientX25519PublicKey: await recipient.secondaryPublicKey(),
      associatedData: context,
    );
    final originalMessage = await recipient.decryptAndVerify(
      package: package,
      senderDsaPublicKey: await sender.publicKey(),
      associatedData: context,
    );
    print(utf8.decode(originalMessage)); // Top Secret
  } finally {
    await recipient.dispose();
  }
} finally {
  await sender.dispose();
}
```

For Encrypt-then-Sign, use `sender.encryptAndSign` and
`recipient.verifyAndDecrypt` with the corresponding package type. That mode
exposes the signature and supports verification before decryption. Hybrid
recipient keys are required in both modes; they are not optional.

The byte-key `QuantumCrypto.messaging` service also remains available. In v3,
creation requires `senderDsaPublicKey`, and opening requires the recipient's
ML-KEM and X25519 public keys in addition to secret keys. Both modes accept
`associatedData`, and package versions must be preserved.

### Streaming AEAD Encryption

```dart
final key = await QuantumCrypto.nativeKeys.generateAead(
  algorithm: AeadAlgorithm.xChaCha20Poly1305,
);
try {
  final data = Uint8List.fromList([1, 2, 3]);
  final encrypted = await key.streamEncrypt(data, chunkSize: 65536);
  final decrypted = await key.streamDecrypt(encrypted);
  print(decrypted);
} finally {
  await key.dispose();
}
```

Version 2 uses a fresh random salt, a derived per-stream key, authenticated
headers and STREAM sequence/final-segment authentication. Empty data includes an
authentication tag. Version 1 is rejected. These APIs take complete buffers;
they do not provide file streaming or constant-memory I/O.

Messages and stream plaintext are limited to 64 MiB, AAD to 1 MiB, and chunk
sizes to 1..1 MiB. Encoded streams must also fit the 66 MiB encoded-size limit;
small chunks can hit this limit sooner. FFI decoding itself may allocate before
Rust checks these bounds, so applications must also limit untrusted ingress.

The existing `QuantumCrypto.streaming.streamEncrypt` / `streamDecrypt` APIs
accept explicit byte keys and now use the same v2 format. The native example
above generates a process-local key for the round trip; persistent ciphertext
requires an application-managed key recovery/storage strategy.

### Key Derivation Function (HKDF)

Derive key material from a high-entropy shared secret. The byte API supports
SHA-256 (default), SHA-384 and SHA-512. The following function takes a shared
secret already obtained from a validated exchange; it does not generate one:

```dart
Future<Uint8List> deriveApplicationKey(Uint8List kemSharedSecret) async {
  return QuantumCrypto.kdf.derive(
    sharedSecret: kemSharedSecret,
    info: Uint8List.fromList(utf8.encode('example/aes256gcm/v2')),
    outputLength: 32,
    hash: HkdfHash.sha256,
  );
}
```

Use different contexts for different applications, protocols and algorithms.
`deriveMulti` can derive separate outputs with distinct `infoStrings`.
Native seed/shared-secret handles provide `deriveAead`, binding the chosen AEAD
algorithm, application context and key index without exporting the input secret.

### Deterministic Seed Generation

Master seeds are generated randomly; key material is derived deterministically.

```dart
final seed = await QuantumCrypto.nativeKeys.generateSeed();
try {
  final key = await seed.deriveAead(
    algorithm: AeadAlgorithm.xChaCha20Poly1305,
    context: Uint8List.fromList(utf8.encode('example/file-encryption/v2')),
    keyIndex: 0,
  );
  try {
    final ciphertext = await key.encrypt(
      Uint8List.fromList(utf8.encode('Derived-key example')),
    );
    print(ciphertext.length);
  } finally {
    await key.dispose();
  }
} finally {
  await seed.dispose();
}
```

Generate seeds from a CSPRNG. Seed length does not prove entropy, and HKDF is
not a password KDF. Compromise of a master seed exposes every key derivable
from it. Native `deriveAead` and `deriveKeyPair` bind algorithm, application
context and key index. The byte APIs also expose canonical
`generateKeyPairFromSeed` for ML-KEM, ML-DSA and SLH-DSA.

### Context-Aware & Prehashed Signatures

Use `SignatureOptions` for domain separation and randomness policy. A FIPS
context is a byte string of at most 255 bytes; randomized signing is the default.
Both signature services expose the same interface and metadata capabilities.

```dart
final key = await QuantumCrypto.nativeKeys.generateDsa(
  algorithm: DsaAlgorithm.mlDsa65,
);
try {
  final message = Uint8List.fromList(utf8.encode('Invoice #106'));
  final context = Uint8List.fromList(utf8.encode('invoices/v1'));
  final digest = await QuantumCrypto.hash.digest(HashAlgorithm.sha512, message);
  final signature = await key.signPrehashed(
    digest,
    hash: HashAlgorithm.sha512,
    options: SignatureOptions(
      context: context,
      randomness: SignatureRandomness.deterministic,
    ),
  );
  final valid = await QuantumCrypto.dsa.verifyPrehashed(
    algorithm: DsaAlgorithm.mlDsa65,
    digest: digest,
    hash: HashAlgorithm.sha512,
    signature: signature,
    publicKey: await key.publicKey(),
    context: context,
  );
  print(valid);
} finally {
  await key.dispose();
}
```

Prehash operations take an **already computed digest** and authenticate its
algorithm identifier. SHAKE128/256 return 32/64 bytes respectively. Choose a digest
with enough collision resistance for the signature parameter set; SHA-512 and
SHAKE256 cover the largest parameter sets.

### Reproducible Native PQC Keys

A native master-seed handle derives ML-KEM, ML-DSA and SLH-DSA key pairs without
exporting private bytes. Same seed, algorithm, context and index reproduce the
same key pair. Children inherit the parent's export restriction.

```dart
final master = await QuantumCrypto.nativeKeys.generateSeed();
try {
  final key = await master.deriveKeyPair(
    algorithm: NativeKeyAlgorithm.mlDsa65,
    context: Uint8List.fromList(utf8.encode('documents/v1')),
    keyIndex: 0,
  );
  try {
    print((await key.publicKey()).length);
  } finally {
    await key.dispose();
  }
} finally {
  await master.dispose();
}
```

Canonical byte-key seeds are **64 bytes** for ML-KEM, **32 bytes** for ML-DSA,
and **48/72/96 bytes** for SLH-DSA at 128/192/256. Signature services provide
`metadata(algorithm)` for sizes and `publicKeyFromSecret` for key recovery.
See [native key management](doc/native-keys.md) for policies and lifecycle.

---

<a id="performance-benchmarks"></a>

## ⚡ Performance Benchmarks

**0.1.0 · AMD Ryzen 7 5800H · CachyOS Linux · Rust release + Dart AOT / FFI**

**Interim main-campaign results: 3 completed process runs per path**, covering all 182 workloads. These are measured main runs, excluding pilot observations. The registered 30-run campaign continues; confidence intervals and final paired ratios will be published after completion.

![Measured native and Dart AOT latency](.github/benchmarks/0.1.0/interim/figures/latency-overview.svg)

Public **Dart AOT / FFI** latency in **µs**. SD describes pooled call variation. Tail quantiles are shown only at N ≥100 for p90, ≥200 for p95 and ≥1000 for p99. Each row states its total call count and independent process count.

| Workload · input bytes | Mean ± SD | p50 | p90 | p95 | p99 | Calls / processes |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-KEM-512 · Encapsulate · 0 | 55.817 ± 18.131 | 54.773 | 59.813 | 63.440 | 76.489 | 49,113 / 3 |
| ML-KEM-768 · Encapsulate · 0 | 74.866 ± 7.721 | 74.601 | 78.327 | 79.901 | 88.668 | 38,421 / 3 |
| ML-KEM-1024 · Encapsulate · 0 | 101.802 ± 9.488 | 100.890 | 105.559 | 108.414 | 125.259 | 29,388 / 3 |
| ML-DSA-44 · Sign · 1,024 | 445.184 ± 274.081 | 348.425 | 793.200 | 998.527 | 1,444.705 | 8,598 / 3 |
| ML-DSA-65 · Sign · 1,024 | 682.919 ± 432.660 | 571.919 | 1,260.632 | 1,548.987 | 2,186.334 | 7,650 / 3 |
| ML-DSA-87 · Sign · 1,024 | 789.985 ± 430.579 | 676.194 | 1,343.134 | 1,645.140 | 2,393.949 | 3,156 / 3 |
| SLH-DSA-SHA2-128f · Sign · 1,024 | 11,302.659 ± 569.921 | 11,180.921 | 12,019.196 | 12,265.545 | — | 249 / 3 |
| SLH-DSA-SHAKE-128f · Sign · 1,024 | 77,310.532 ± 5,590.513 | 74,709.950 | — | — | — | 60 / 3 |
| AES-256-GCM · Encrypt · 1,048,576 | 5,023.531 ± 610.721 | 4,981.197 | 5,664.334 | 6,035.406 | 7,287.932 | 3,000 / 3 |
| XChaCha20-Poly1305 · Encrypt · 1,048,576 | 4,914.595 ± 615.260 | 4,781.088 | 5,686.237 | 6,158.132 | 7,073.486 | 3,000 / 3 |
| SHA-256 · Digest · 1,048,576 | 1,971.121 ± 62.958 | 1,963.666 | 2,046.554 | 2,083.815 | 2,172.406 | 3,000 / 3 |
| Sign-then-Encrypt-v3 · Protect · 1,024 | 965.699 ± 435.353 | 852.720 | 1,533.971 | 1,836.749 | 2,506.613 | 4,401 / 3 |

![Observed latency distributions](.github/benchmarks/0.1.0/interim/figures/latency-ecdf.svg)

Rust  and public Dart timings include different call boundaries; per-case scopes accompany the full dataset. All observations are retained.

[Complete interim CSV](.github/benchmarks/0.1.0/interim/summary.csv) · [JSON](.github/benchmarks/0.1.0/interim/summary.json) · [SVG / PDF / 300 DPI PNG](.github/benchmarks/0.1.0/interim/figures/) · [Provenance](.github/benchmarks/0.1.0/interim/provenance.json) · [Methods](doc/benchmarks.md) · [Live status](.github/benchmarks/0.1.0/status.json)

---

<a id="architecture"></a>

## 🏛️ Architecture

```text
Flutter / Dart application
  → QuantumCrypto facade and public service interfaces
  → native key wrappers or explicit byte-key APIs
  → generated flutter_rust_bridge bindings
  → Rust API validation and opaque handle lifecycle
  →  engines / strategy factories
  → upstream PQC, AEAD, hash and KDF implementations
```

| Location | Responsibility |
| :--- | :--- |
| `lib/quantum_crypto.dart`, `lib/src/crypto.dart` | Public exports, initialization and facade |
| `lib/src/core/` | Algorithms, models and service interfaces |
| `lib/src/native/` | Public native-key wrappers |
| `lib/src/infrastructure/services/` | Byte-key service adapters |
| `lib/src/rust/`, `rust/src/frb_generated.rs` | Generated bridge code |
| `rust/src/api/`, `rust/src/core/`, `rust/src/factory/` | Native API, engines, validation and dispatch |
| `rust/tests/`, `rust/fuzz/`, `test/` | Vectors, regression/property tests, fuzzing and Dart integration |
| `example/`, `doc/`, `tools/` | Example application, detailed documentation and verification tools |

For bridge changes, regenerate with the matching code generator rather than
editing generated files by hand:

```bash
cargo install flutter_rust_bridge_codegen --version 2.13.0 --locked
flutter_rust_bridge_codegen generate
```

---

<a id="testing"></a>

## 🧪 Testing

### Running the Checks

Run these commands from the repository root:

```bash
flutter pub get
(cd cargokit/build_tool && dart pub get)
cargo test --locked --release --manifest-path rust/Cargo.toml
cargo clippy --locked --manifest-path rust/Cargo.toml --all-targets -- -D warnings
python3 tools/check_dependency_policy.py
cargo build --locked --release --manifest-path rust/Cargo.toml
flutter analyze --no-pub
flutter test --no-pub --exclude-tags benchmark
python3 tools/run_conformance.py
python3 tools/check_release_package.py --build-consumer
```

### Coverage and Verification

| Area | Checks |
| :--- | :--- |
| Streaming v2 | Empty input, header/ciphertext tampering, ordering, truncation, extra data and wrong keys |
| Hybrid v2 / messaging v3 | Non-contributory X25519 rejection, key/context binding and version enforcement |
| Native keys | Export/usage restrictions, import, derivation, concurrent use and synchronized disposal |
| Reference vectors | Complete pinned backend ACVP/Wycheproof/SLotH suites, plus public-adapter vectors |
| Interoperability | Independent OpenSSL AES-GCM/ChaCha20-Poly1305 and STREAM decoding on Linux |
| Parser robustness | Property tests and parser, authenticated-path and signature fuzz targets |

Local verification includes **26 Rust tests**, **35 Flutter/FFI tests**, full
backend conformance, Linux builds, a clean package-consumer build, Android
runtime/profile checks and an ARM64 release build. Detailed environments and
results are in the [verification record](doc/security-verification.md).

### Fuzzing and Dependency Auditing

```bash
cargo install cargo-fuzz --version 0.13.2 --locked
cd rust
cargo +nightly fuzz run parsers -- -max_total_time=60 -max_len=8192
```

Dependency scanning, from the repository root:

```bash
cargo install cargo-audit --version 0.23.0 --locked
cargo audit --deny warnings --file rust/Cargo.lock
cargo audit --deny warnings --file rust/fuzz/Cargo.lock
```

Both Cargo lockfiles pass RustSec auditing with warnings denied. Backend
versions, registry sources and runtime features are checked by the dependency
policy tool. Sustained campaigns completed **289,918,986 parser executions**,
**3,676,169 authenticated-path executions** and **75,102 signature executions**.
See the [verification record](doc/security-verification.md) for scope and logs.

---

<a id="security-and-migration"></a>

## 🔒 Security & Migration

| Topic | Current guarantee or responsibility |
| :--- | :--- |
| Release | 0.1.0; final FIPS 203/204/205 algorithm backends |
| Native secrets | Generated private keys stay in Rust unless explicitly exportable and exported |
| Memory cleanup | Project-controlled secret buffers are cleared on close/drop; complete erasure across runtimes/dependencies is not guaranteed |
| Streaming | Authenticated v2 headers, sequence and final/empty segments; whole-buffer API |
| Hybrid / messaging | Versioned contexts bind algorithms, keys, KEM outputs and AAD |
| Forward secrecy | Not provided after compromise of static recipient keys |
| Identity / replay / sessions | Application or higher-level protocol responsibility |
| Persistence | Native handles are process-local, not a hardware-backed or persistent keystore |
| Migration | v1 streams and old hybrid/message formats are rejected; no automatic fallback |

Keep persistent keys in a platform keystore or an encrypted store whose wrapping
key is protected separately. Plan recovery before discarding a process-local
handle used for persistent data. Never log private keys or master seeds.

Read the [threat model](doc/threat-model.md), [protocol formats](doc/protocols-v2.md),
[migration guide](doc/migration-0.1.0.md) and [verification report](doc/security-verification.md).
Report vulnerabilities privately using the contact and process in [SECURITY.md](SECURITY.md).
Release changes are listed in [CHANGELOG.md](CHANGELOG.md).

---

<a id="contributing"></a>

## 🤝 Contributing

Contributions are welcome! Here’s how to get started:

1.  Fork the repository.
2.  Create a new branch: `git checkout -b feature/YourFeature`
3.  Commit your changes: `git commit -m "Add amazing feature"`
4.  Push to your branch: `git push origin feature/YourFeature`
5.  Open a pull request.

> 💡 Please read our **[Contributing Guidelines](CONTRIBUTING.md)** and open an issue first for major feature ideas or changes.

---

<a id="license"></a>

## ⚖️ License

This project is dual-licensed:

1. **Open Source License**: GPL-3.0
   - Free to use, modify, and distribute under GPL terms.
   - Any distributed modified version must also be GPL-3.0.

2. **Commercial License**:
   - Required for using the library in proprietary / closed-source products.
   - Only available from the copyright holder (Mostafa Mahmoud).
   - Contact: [mostafasensei106@gmail.com](mailto:mostafasensei106@gmail.com)

See the [LICENSE](LICENSE) file for full details.

<p align="center">
  Made with ❤️ by <a href="https://github.com/MostafaSensei106">MostafaSensei106</a>
</p>
