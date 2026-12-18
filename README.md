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

Quantum-Crypto brings these operations into Flutter through a Rust core, alongside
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

- **Language**: Dart (public API), Rust (native core), pinned `fips203` / `fips204` / `fips205` backends.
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
> on the development machine to compile the native core for the target platform.

- Install **Flutter 3.38+ / Dart 3.10+** and the platform toolchains; check your setup with `flutter doctor`.
- Install **Rust 1.100+** and Cargo using [rustup](https://rustup.rs).
- **Windows**: install the C/C++ build tools required by Rust and Flutter Windows builds.
- **macOS / iOS**: install Xcode and the tooling required by Flutter for the target.
- **Android**: install **compile SDK 36+** and the NDK required by Flutter. The plugin minimum is API 21; the app must also meet its Flutter SDK’s minimum.
- **Linux**: install Flutter's desktop build dependencies, including a C/C++ compiler,
  CMake, Ninja, pkg-config and GTK development libraries.

> [!IMPORTANT]
> Flutter platform build scripts compile the Rust core during application builds.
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

**Preliminary pilot:** all 182 workloads completed through both paths. Each case has one warmup and five timed calls in one process per layer. The 30-process research campaign is still running; these pilot observations have no process-level confidence intervals. p90/p95/p99 interpolate five observations.

![0.1.0 pilot latency](.github/benchmarks/0.1.0/preliminary/figures/latency-overview.svg)

Times below are **µs** for the public **Dart AOT / FFI** path. SD describes five calls. Input and chunk sizes are bytes.

<details>
<summary><strong>ML-KEM</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **ML-KEM-512** | KeyGen | 60.157 ± 3.133 | 59.332 | 63.493 | 64.353 | 65.040 |
| **ML-KEM-512** | Encapsulate | 60.398 ± 2.159 | 61.085 | 62.424 | 62.766 | 63.040 |
| **ML-KEM-512** | Decapsulate | 73.569 ± 1.736 | 74.320 | 75.022 | 75.112 | 75.184 |
| **ML-KEM-512** | Roundtrip | 204.876 ± 14.158 | 198.314 | 219.257 | 224.354 | 228.432 |
| **ML-KEM-512** | SeededKeyGen | 61.754 ± 10.426 | 57.649 | 71.653 | 75.927 | 79.346 |
| **ML-KEM-768** | KeyGen | 88.168 ± 7.233 | 85.361 | 95.881 | 97.313 | 98.459 |
| **ML-KEM-768** | Encapsulate | 79.726 ± 3.528 | 78.087 | 83.491 | 84.561 | 85.417 |
| **ML-KEM-768** | Decapsulate | 100.529 ± 1.462 | 101.150 | 101.794 | 101.918 | 102.017 |
| **ML-KEM-768** | Roundtrip | 349.220 ± 159.565 | 281.040 | 493.660 | 564.112 | 620.474 |
| **ML-KEM-768** | SeededKeyGen | 75.654 ± 1.205 | 75.562 | 76.809 | 77.147 | 77.418 |
| **ML-KEM-1024** | KeyGen | 111.470 ± 3.305 | 110.328 | 114.879 | 116.005 | 116.906 |
| **ML-KEM-1024** | Encapsulate | 101.663 ± 1.441 | 102.092 | 103.024 | 103.244 | 103.420 |
| **ML-KEM-1024** | Decapsulate | 129.838 ± 2.034 | 129.564 | 131.898 | 132.539 | 133.052 |
| **ML-KEM-1024** | Roundtrip | 352.173 ± 5.553 | 351.412 | 358.036 | 358.551 | 358.963 |
| **ML-KEM-1024** | SeededKeyGen | 98.558 ± 2.309 | 99.708 | 100.237 | 100.374 | 100.483 |

</details>

<details>
<summary><strong>ML-DSA & SLH-DSA</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **ML-DSA-44 · 1,024 B** | KeyGen | 198.937 ± 1.809 | 198.093 | 200.785 | 201.438 | 201.960 |
| **ML-DSA-44 · 1,024 B** | Sign | 365.100 ± 140.501 | 349.018 | 512.150 | 541.648 | 565.246 |
| **ML-DSA-44 · 1,024 B** | Verify | 125.801 ± 2.270 | 126.718 | 127.637 | 127.669 | 127.695 |
| **ML-DSA-44 · 1,024 B** | Roundtrip | 607.400 ± 89.527 | 611.521 | 694.664 | 722.338 | 744.477 |
| **ML-DSA-65 · 1,024 B** | KeyGen | 313.961 ± 6.596 | 318.079 | 319.117 | 319.129 | 319.139 |
| **ML-DSA-65 · 1,024 B** | Sign | 447.771 ± 195.149 | 389.173 | 653.634 | 712.473 | 759.544 |
| **ML-DSA-65 · 1,024 B** | Verify | 180.905 ± 0.536 | 180.790 | 181.482 | 181.592 | 181.680 |
| **ML-DSA-65 · 1,024 B** | Roundtrip | 1,245.862 ± 390.810 | 1,280.752 | 1,627.561 | 1,742.760 | 1,834.919 |
| **ML-DSA-87 · 1,024 B** | KeyGen | 471.859 ± 100.453 | 427.415 | 564.143 | 607.755 | 642.645 |
| **ML-DSA-87 · 1,024 B** | Sign | 1,052.055 ± 532.169 | 950.670 | 1,624.024 | 1,673.680 | 1,713.404 |
| **ML-DSA-87 · 1,024 B** | Verify | 284.798 ± 10.293 | 280.137 | 295.316 | 298.963 | 301.881 |
| **ML-DSA-87 · 1,024 B** | Roundtrip | 1,506.210 ± 619.876 | 1,267.477 | 2,117.776 | 2,357.694 | 2,549.628 |
| **SLH-DSA-SHA2-128f · 1,024 B** | KeyGen | 480.984 ± 3.216 | 479.713 | 483.925 | 485.326 | 486.447 |
| **SLH-DSA-SHA2-128f · 1,024 B** | Sign | 11,263.319 ± 131.350 | 11,317.872 | 11,377.675 | 11,384.648 | 11,390.226 |
| **SLH-DSA-SHA2-128f · 1,024 B** | Verify | 712.019 ± 5.597 | 709.506 | 718.214 | 718.950 | 719.538 |
| **SLH-DSA-SHA2-128f · 1,024 B** | Roundtrip | 12,497.500 ± 206.014 | 12,521.920 | 12,657.953 | 12,668.509 | 12,676.954 |
| **SLH-DSA-SHA2-128s · 1,024 B** | KeyGen | 28,903.990 ± 340.256 | 29,004.647 | 29,190.215 | 29,234.565 | 29,270.044 |
| **SLH-DSA-SHA2-128s · 1,024 B** | Sign | 254,014.127 ± 1,741.211 | 253,781.670 | 255,859.328 | 256,089.122 | 256,272.958 |
| **SLH-DSA-SHA2-128s · 1,024 B** | Verify | 271.083 ± 3.723 | 270.289 | 275.028 | 275.969 | 276.723 |
| **SLH-DSA-SHA2-128s · 1,024 B** | Roundtrip | 281,588.884 ± 688.329 | 281,726.812 | 282,244.070 | 282,256.491 | 282,266.428 |
| **SLH-DSA-SHA2-192f · 1,024 B** | KeyGen | 791.362 ± 3.148 | 791.139 | 794.342 | 795.356 | 796.167 |
| **SLH-DSA-SHA2-192f · 1,024 B** | Sign | 24,270.271 ± 349.067 | 24,254.212 | 24,591.927 | 24,606.370 | 24,617.924 |
| **SLH-DSA-SHA2-192f · 1,024 B** | Verify | 1,301.619 ± 5.053 | 1,301.701 | 1,306.585 | 1,307.735 | 1,308.655 |
| **SLH-DSA-SHA2-192f · 1,024 B** | Roundtrip | 26,918.363 ± 598.718 | 27,061.368 | 27,457.412 | 27,518.272 | 27,566.961 |
| **SLH-DSA-SHA2-192s · 1,024 B** | KeyGen | 48,269.326 ± 552.991 | 48,467.147 | 48,769.444 | 48,815.086 | 48,851.600 |
| **SLH-DSA-SHA2-192s · 1,024 B** | Sign | 600,756.114 ± 766.219 | 600,886.115 | 601,429.161 | 601,531.302 | 601,613.014 |
| **SLH-DSA-SHA2-192s · 1,024 B** | Verify | 503.881 ± 12.076 | 510.461 | 513.669 | 513.914 | 514.109 |
| **SLH-DSA-SHA2-192s · 1,024 B** | Roundtrip | 651,944.079 ± 6,086.696 | 648,944.895 | 658,011.685 | 660,339.019 | 662,200.887 |
| **SLH-DSA-SHA2-256f · 1,024 B** | KeyGen | 1,991.536 ± 8.740 | 1,989.456 | 2,000.626 | 2,001.243 | 2,001.737 |
| **SLH-DSA-SHA2-256f · 1,024 B** | Sign | 49,456.865 ± 371.870 | 49,593.268 | 49,774.125 | 49,783.796 | 49,791.532 |
| **SLH-DSA-SHA2-256f · 1,024 B** | Verify | 1,358.971 ± 9.264 | 1,360.211 | 1,368.086 | 1,369.730 | 1,371.044 |
| **SLH-DSA-SHA2-256f · 1,024 B** | Roundtrip | 52,693.669 ± 528.202 | 52,802.261 | 53,168.987 | 53,190.490 | 53,207.692 |
| **SLH-DSA-SHA2-256s · 1,024 B** | KeyGen | 30,365.168 ± 464.620 | 30,391.880 | 30,796.186 | 30,800.231 | 30,803.468 |
| **SLH-DSA-SHA2-256s · 1,024 B** | Sign | 553,794.313 ± 2,544.411 | 552,863.288 | 556,491.758 | 557,262.776 | 557,879.590 |
| **SLH-DSA-SHA2-256s · 1,024 B** | Verify | 743.438 ± 2.359 | 743.751 | 745.312 | 745.789 | 746.171 |
| **SLH-DSA-SHA2-256s · 1,024 B** | Roundtrip | 588,427.756 ± 4,866.849 | 587,229.003 | 593,113.365 | 594,839.950 | 596,221.218 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | KeyGen | 3,092.884 ± 15.498 | 3,099.176 | 3,106.704 | 3,109.037 | 3,110.903 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | Sign | 74,227.513 ± 248.654 | 74,163.165 | 74,497.089 | 74,533.806 | 74,563.180 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | Verify | 4,228.040 ± 7.342 | 4,228.383 | 4,234.987 | 4,235.021 | 4,235.048 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | Roundtrip | 81,479.172 ± 229.218 | 81,525.109 | 81,690.575 | 81,743.492 | 81,785.826 |
| **SLH-DSA-SHAKE-128s · 1,024 B** | KeyGen | 192,914.940 ± 340.942 | 192,872.857 | 193,250.853 | 193,370.496 | 193,466.210 |
| **SLH-DSA-SHAKE-128s · 1,024 B** | Sign | 1,666,034.155 ± 2,122.167 | 1,665,302.835 | 1,668,170.142 | 1,668,946.968 | 1,669,568.429 |
| **SLH-DSA-SHAKE-128s · 1,024 B** | Verify | 1,550.880 ± 5.936 | 1,549.578 | 1,557.134 | 1,557.509 | 1,557.809 |
| **SLH-DSA-SHAKE-128s · 1,024 B** | Roundtrip | 1,865,804.937 ± 6,786.499 | 1,861,640.136 | 1,873,180.216 | 1,875,134.878 | 1,876,698.608 |
| **SLH-DSA-SHAKE-192f · 1,024 B** | KeyGen | 4,468.224 ± 12.022 | 4,464.437 | 4,481.098 | 4,481.379 | 4,481.603 |
| **SLH-DSA-SHAKE-192f · 1,024 B** | Sign | 119,222.929 ± 206.351 | 119,161.003 | 119,440.250 | 119,498.544 | 119,545.179 |
| **SLH-DSA-SHAKE-192f · 1,024 B** | Verify | 6,084.355 ± 118.009 | 6,145.943 | 6,166.592 | 6,166.713 | 6,166.809 |
| **SLH-DSA-SHAKE-192f · 1,024 B** | Roundtrip | 129,627.474 ± 416.142 | 129,588.138 | 130,012.004 | 130,044.211 | 130,069.977 |
| **SLH-DSA-SHAKE-192s · 1,024 B** | KeyGen | 284,505.707 ± 195.992 | 284,417.539 | 284,718.801 | 284,721.674 | 284,723.973 |
| **SLH-DSA-SHAKE-192s · 1,024 B** | Sign | 2,849,098.254 ± 9,890.606 | 2,843,756.830 | 2,860,112.238 | 2,861,973.592 | 2,863,462.674 |
| **SLH-DSA-SHAKE-192s · 1,024 B** | Verify | 2,112.725 ± 11.272 | 2,112.819 | 2,124.004 | 2,126.898 | 2,129.212 |
| **SLH-DSA-SHAKE-192s · 1,024 B** | Roundtrip | 3,123,519.429 ± 2,552.074 | 3,124,938.670 | 3,125,298.725 | 3,125,381.543 | 3,125,447.797 |
| **SLH-DSA-SHAKE-256f · 1,024 B** | KeyGen | 11,742.697 ± 19.453 | 11,736.902 | 11,762.508 | 11,768.586 | 11,773.448 |
| **SLH-DSA-SHAKE-256f · 1,024 B** | Sign | 248,610.452 ± 592.245 | 248,293.490 | 249,260.298 | 249,292.916 | 249,319.010 |
| **SLH-DSA-SHAKE-256f · 1,024 B** | Verify | 6,460.323 ± 46.800 | 6,454.766 | 6,506.158 | 6,521.739 | 6,534.204 |
| **SLH-DSA-SHAKE-256f · 1,024 B** | Roundtrip | 266,379.901 ± 474.376 | 266,551.573 | 266,793.666 | 266,841.172 | 266,879.176 |
| **SLH-DSA-SHAKE-256s · 1,024 B** | KeyGen | 186,753.276 ± 865.614 | 186,593.120 | 187,673.771 | 187,806.213 | 187,912.166 |
| **SLH-DSA-SHAKE-256s · 1,024 B** | Sign | 2,441,162.882 ± 6,020.030 | 2,440,123.929 | 2,447,349.560 | 2,449,148.354 | 2,450,587.389 |
| **SLH-DSA-SHAKE-256s · 1,024 B** | Verify | 3,173.600 ± 29.670 | 3,165.260 | 3,204.416 | 3,208.448 | 3,211.673 |
| **SLH-DSA-SHAKE-256s · 1,024 B** | Roundtrip | 2,628,664.690 ± 2,875.436 | 2,629,404.352 | 2,631,009.181 | 2,631,424.248 | 2,631,756.301 |
| **ML-DSA-65 · 1,024 B** | SeededKeyGen | 313.318 ± 9.351 | 314.052 | 322.297 | 323.780 | 324.966 |
| **ML-DSA-65 · 1,024 B** | SignDeterministic | 293.581 ± 12.285 | 292.030 | 305.361 | 309.421 | 312.669 |
| **ML-DSA-65 · 1,024 B** | SignPrehashed | 1,119.789 ± 1,190.415 | 781.371 | 2,247.989 | 2,733.325 | 3,121.594 |
| **ML-DSA-65 · 1,024 B** | VerifyPrehashed | 182.133 ± 5.253 | 180.199 | 187.357 | 189.298 | 190.852 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | SeededKeyGen | 3,018.574 ± 57.394 | 3,042.820 | 3,069.422 | 3,076.189 | 3,081.603 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | SignDeterministic | 73,917.953 ± 145.341 | 73,850.221 | 74,080.206 | 74,107.953 | 74,130.150 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | SignPrehashed | 74,053.236 ± 103.590 | 74,038.236 | 74,154.548 | 74,173.051 | 74,187.853 |
| **SLH-DSA-SHAKE-128f · 1,024 B** | VerifyPrehashed | 4,353.775 ± 9.936 | 4,354.160 | 4,363.898 | 4,366.143 | 4,367.938 |

</details>

<details>
<summary><strong>Hybrid KEM</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **ML-KEM-512+X25519** | KeyGen | 78.239 ± 4.389 | 78.277 | 82.788 | 83.483 | 84.039 |
| **ML-KEM-512+X25519** | Encapsulate | 129.031 ± 12.164 | 123.493 | 141.102 | 145.763 | 149.492 |
| **ML-KEM-512+X25519** | Decapsulate | 140.635 ± 3.479 | 139.172 | 144.062 | 145.404 | 146.478 |
| **ML-KEM-512+X25519** | Roundtrip | 354.610 ± 20.753 | 345.671 | 374.205 | 382.881 | 389.822 |
| **ML-KEM-768+X25519** | KeyGen | 96.474 ± 1.890 | 97.073 | 98.199 | 98.477 | 98.700 |
| **ML-KEM-768+X25519** | Encapsulate | 146.550 ± 4.317 | 145.223 | 150.782 | 152.371 | 153.642 |
| **ML-KEM-768+X25519** | Decapsulate | 168.706 ± 2.221 | 168.397 | 170.978 | 171.030 | 171.072 |
| **ML-KEM-768+X25519** | Roundtrip | 416.899 ± 3.673 | 414.581 | 421.047 | 421.516 | 421.891 |
| **ML-KEM-1024+X25519** | KeyGen | 125.502 ± 2.061 | 124.654 | 127.771 | 127.901 | 128.005 |
| **ML-KEM-1024+X25519** | Encapsulate | 170.972 ± 3.037 | 171.643 | 173.813 | 174.446 | 174.952 |
| **ML-KEM-1024+X25519** | Decapsulate | 203.624 ± 3.840 | 203.383 | 207.581 | 208.333 | 208.934 |
| **ML-KEM-1024+X25519** | Roundtrip | 510.206 ± 7.146 | 508.106 | 517.881 | 519.657 | 521.077 |

</details>

<details>
<summary><strong>Authenticated Encryption</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **AES-256-GCM · 64 B** | Encrypt | 20.815 ± 0.268 | 20.889 | 21.062 | 21.086 | 21.105 |
| **AES-256-GCM · 64 B** | Decrypt | 20.032 ± 0.475 | 20.038 | 20.497 | 20.603 | 20.688 |
| **AES-256-GCM · 1,024 B** | Encrypt | 26.997 ± 2.301 | 26.741 | 29.249 | 30.068 | 30.724 |
| **AES-256-GCM · 1,024 B** | Decrypt | 24.482 ± 0.458 | 24.606 | 24.891 | 24.979 | 25.049 |
| **AES-256-GCM · 65,536 B** | Encrypt | 264.989 ± 2.909 | 265.009 | 267.955 | 268.135 | 268.280 |
| **AES-256-GCM · 65,536 B** | Decrypt | 252.600 ± 1.224 | 252.135 | 253.932 | 254.050 | 254.144 |
| **AES-256-GCM · 1,048,576 B** | Encrypt | 4,617.231 ± 136.870 | 4,642.112 | 4,748.099 | 4,778.533 | 4,802.879 |
| **AES-256-GCM · 1,048,576 B** | Decrypt | 5,177.318 ± 433.381 | 5,051.413 | 5,614.004 | 5,639.876 | 5,660.574 |
| **ChaCha20-Poly1305 · 64 B** | Encrypt | 21.593 ± 0.249 | 21.541 | 21.852 | 21.862 | 21.870 |
| **ChaCha20-Poly1305 · 64 B** | Decrypt | 20.741 ± 0.223 | 20.739 | 20.969 | 20.979 | 20.987 |
| **ChaCha20-Poly1305 · 1,024 B** | Encrypt | 25.269 ± 0.294 | 25.318 | 25.496 | 25.502 | 25.507 |
| **ChaCha20-Poly1305 · 1,024 B** | Decrypt | 24.080 ± 0.110 | 24.065 | 24.194 | 24.210 | 24.223 |
| **ChaCha20-Poly1305 · 65,536 B** | Encrypt | 267.668 ± 3.342 | 267.664 | 271.041 | 271.642 | 272.123 |
| **ChaCha20-Poly1305 · 65,536 B** | Decrypt | 255.760 ± 2.650 | 254.710 | 258.331 | 259.391 | 260.239 |
| **ChaCha20-Poly1305 · 1,048,576 B** | Encrypt | 4,568.564 ± 384.831 | 4,390.648 | 4,990.406 | 5,089.188 | 5,168.214 |
| **ChaCha20-Poly1305 · 1,048,576 B** | Decrypt | 5,167.001 ± 253.935 | 5,153.144 | 5,416.188 | 5,484.403 | 5,538.974 |
| **XChaCha20-Poly1305 · 64 B** | Encrypt | 21.464 ± 0.359 | 21.681 | 21.755 | 21.773 | 21.787 |
| **XChaCha20-Poly1305 · 64 B** | Decrypt | 28.674 ± 17.265 | 20.618 | 44.736 | 52.124 | 58.034 |
| **XChaCha20-Poly1305 · 1,024 B** | Encrypt | 25.222 ± 0.327 | 25.118 | 25.574 | 25.586 | 25.596 |
| **XChaCha20-Poly1305 · 1,024 B** | Decrypt | 25.707 ± 3.401 | 24.066 | 29.041 | 30.385 | 31.461 |
| **XChaCha20-Poly1305 · 65,536 B** | Encrypt | 271.109 ± 9.414 | 265.450 | 281.496 | 281.729 | 281.915 |
| **XChaCha20-Poly1305 · 65,536 B** | Decrypt | 252.061 ± 2.049 | 251.394 | 254.247 | 254.333 | 254.402 |
| **XChaCha20-Poly1305 · 1,048,576 B** | Encrypt | 4,305.750 ± 411.527 | 4,162.369 | 4,696.709 | 4,861.698 | 4,993.689 |
| **XChaCha20-Poly1305 · 1,048,576 B** | Decrypt | 4,466.964 ± 115.768 | 4,410.987 | 4,594.839 | 4,622.793 | 4,645.157 |

</details>

<details>
<summary><strong>Authenticated Streaming</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **AES-256-GCM · 1,048,576 B / 4,096 B** | Encrypt | 5,365.138 ± 309.567 | 5,187.579 | 5,694.739 | 5,793.142 | 5,871.864 |
| **AES-256-GCM · 1,048,576 B / 4,096 B** | Decrypt | 4,538.232 ± 182.290 | 4,540.541 | 4,711.819 | 4,717.983 | 4,722.914 |
| **AES-256-GCM · 1,048,576 B / 65,536 B** | Encrypt | 4,733.267 ± 168.031 | 4,715.159 | 4,909.890 | 4,949.563 | 4,981.301 |
| **AES-256-GCM · 1,048,576 B / 65,536 B** | Decrypt | 4,759.369 ± 408.682 | 4,573.653 | 5,153.026 | 5,319.424 | 5,452.542 |
| **ChaCha20-Poly1305 · 1,048,576 B / 4,096 B** | Encrypt | 4,828.715 ± 170.284 | 4,808.134 | 5,003.805 | 5,047.061 | 5,081.665 |
| **ChaCha20-Poly1305 · 1,048,576 B / 4,096 B** | Decrypt | 4,951.166 ± 140.276 | 4,865.763 | 5,108.343 | 5,121.025 | 5,131.171 |
| **ChaCha20-Poly1305 · 1,048,576 B / 65,536 B** | Encrypt | 4,905.306 ± 329.886 | 4,734.887 | 5,267.181 | 5,274.609 | 5,280.551 |
| **ChaCha20-Poly1305 · 1,048,576 B / 65,536 B** | Decrypt | 4,655.231 ± 108.717 | 4,661.959 | 4,766.150 | 4,784.973 | 4,800.031 |
| **XChaCha20-Poly1305 · 1,048,576 B / 4,096 B** | Encrypt | 5,048.920 ± 194.725 | 4,941.315 | 5,262.187 | 5,266.101 | 5,269.231 |
| **XChaCha20-Poly1305 · 1,048,576 B / 4,096 B** | Decrypt | 5,287.415 ± 340.618 | 5,358.441 | 5,608.652 | 5,670.919 | 5,720.733 |
| **XChaCha20-Poly1305 · 1,048,576 B / 65,536 B** | Encrypt | 4,576.086 ± 115.827 | 4,516.015 | 4,703.618 | 4,712.305 | 4,719.254 |
| **XChaCha20-Poly1305 · 1,048,576 B / 65,536 B** | Decrypt | 4,640.393 ± 260.489 | 4,526.254 | 4,924.820 | 4,993.291 | 5,048.068 |

</details>

<details>
<summary><strong>Native Key Handles</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **AES-256-GCM · 1,024 B** | Encrypt | 26.311 ± 0.347 | 26.390 | 26.646 | 26.718 | 26.776 |
| **AES-256-GCM · 1,024 B** | Decrypt | 24.532 ± 0.249 | 24.476 | 24.786 | 24.786 | 24.786 |
| **AES-256-GCM · 1,048,576 B** | Encrypt | 4,818.969 ± 512.115 | 4,655.577 | 5,309.537 | 5,508.738 | 5,668.099 |
| **AES-256-GCM · 1,048,576 B** | Decrypt | 4,713.236 ± 383.937 | 4,531.253 | 5,134.761 | 5,231.177 | 5,308.309 |
| **ChaCha20-Poly1305 · 1,024 B** | Encrypt | 28.241 ± 0.384 | 28.474 | 28.544 | 28.544 | 28.544 |
| **ChaCha20-Poly1305 · 1,024 B** | Decrypt | 26.574 ± 0.395 | 26.651 | 26.873 | 26.907 | 26.934 |
| **ChaCha20-Poly1305 · 1,048,576 B** | Encrypt | 4,806.353 ± 151.247 | 4,780.532 | 4,969.024 | 4,990.246 | 5,007.224 |
| **ChaCha20-Poly1305 · 1,048,576 B** | Decrypt | 6,270.192 ± 3,514.618 | 4,753.712 | 9,564.708 | 11,052.262 | 12,242.304 |
| **XChaCha20-Poly1305 · 1,024 B** | Encrypt | 27.248 ± 0.522 | 27.092 | 27.795 | 27.839 | 27.874 |
| **XChaCha20-Poly1305 · 1,024 B** | Decrypt | 26.138 ± 0.691 | 25.829 | 26.887 | 27.080 | 27.234 |
| **XChaCha20-Poly1305 · 1,048,576 B** | Encrypt | 5,201.073 ± 432.245 | 5,358.621 | 5,479.940 | 5,508.073 | 5,530.579 |
| **XChaCha20-Poly1305 · 1,048,576 B** | Decrypt | 4,406.099 ± 340.031 | 4,393.914 | 4,752.218 | 4,768.735 | 4,781.949 |
| **ML-DSA-65 · 1,024 B** | Sign | 734.697 ± 362.609 | 482.909 | 1,144.654 | 1,203.270 | 1,250.163 |
| **ML-DSA-65 · 1,024 B** | SignDeterministic | 569.573 ± 2.739 | 569.743 | 572.334 | 572.496 | 572.626 |
| **ML-DSA-65 · 1,024 B** | SignPrehashed | 514.934 ± 328.024 | 379.715 | 865.793 | 963.851 | 1,042.298 |

</details>

<details>
<summary><strong>HKDF</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **HKDF-SHA256 · 32 B** | Derive | 25.949 ± 4.730 | 25.628 | 30.672 | 30.690 | 30.704 |
| **HKDF-SHA384 · 32 B** | Derive | 22.302 ± 3.707 | 20.729 | 25.725 | 27.320 | 28.596 |
| **HKDF-SHA512 · 32 B** | Derive | 20.346 ± 0.208 | 20.268 | 20.553 | 20.631 | 20.693 |

</details>

<details>
<summary><strong>Hashing & XOF</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **SHA-224 · 1,024 B** | Digest | 19.881 ± 0.128 | 19.917 | 19.975 | 19.991 | 20.004 |
| **SHA-224 · 1,048,576 B** | Digest | 1,972.034 ± 2.375 | 1,971.693 | 1,974.466 | 1,974.472 | 1,974.477 |
| **SHA-256 · 1,024 B** | Digest | 20.565 ± 0.459 | 20.328 | 21.080 | 21.150 | 21.206 |
| **SHA-256 · 1,048,576 B** | Digest | 1,960.917 ± 8.512 | 1,960.071 | 1,968.799 | 1,969.795 | 1,970.592 |
| **SHA-384 · 1,024 B** | Digest | 20.174 ± 0.228 | 20.288 | 20.369 | 20.379 | 20.387 |
| **SHA-384 · 1,048,576 B** | Digest | 2,916.400 ± 48.570 | 2,921.351 | 2,958.976 | 2,971.478 | 2,981.479 |
| **SHA-512 · 1,024 B** | Digest | 21.939 ± 0.979 | 21.520 | 22.971 | 23.268 | 23.505 |
| **SHA-512 · 1,048,576 B** | Digest | 2,942.214 ± 77.126 | 2,991.564 | 3,001.596 | 3,002.195 | 3,002.674 |
| **SHA-512/224 · 1,024 B** | Digest | 22.556 ± 0.435 | 22.643 | 22.913 | 22.933 | 22.949 |
| **SHA-512/224 · 1,048,576 B** | Digest | 2,927.064 ± 53.774 | 2,932.292 | 2,976.544 | 2,985.677 | 2,992.983 |
| **SHA-512/256 · 1,024 B** | Digest | 21.583 ± 1.548 | 21.059 | 23.182 | 23.699 | 24.113 |
| **SHA-512/256 · 1,048,576 B** | Digest | 2,869.959 ± 42.766 | 2,840.970 | 2,917.007 | 2,917.486 | 2,917.869 |
| **SHA3-224 · 1,024 B** | Digest | 25.031 ± 3.358 | 23.455 | 28.776 | 29.120 | 29.396 |
| **SHA3-224 · 1,048,576 B** | Digest | 3,691.498 ± 17.941 | 3,681.052 | 3,711.692 | 3,714.601 | 3,716.929 |
| **SHA3-256 · 1,024 B** | Digest | 22.447 ± 0.417 | 22.513 | 22.849 | 22.881 | 22.907 |
| **SHA3-256 · 1,048,576 B** | Digest | 3,816.866 ± 32.063 | 3,811.558 | 3,850.100 | 3,858.666 | 3,865.519 |
| **SHA3-384 · 1,024 B** | Digest | 23.002 ± 0.232 | 22.944 | 23.230 | 23.312 | 23.378 |
| **SHA3-384 · 1,048,576 B** | Digest | 4,484.341 ± 59.802 | 4,488.983 | 4,538.369 | 4,541.469 | 4,543.949 |
| **SHA3-512 · 1,024 B** | Digest | 25.113 ± 0.663 | 24.907 | 25.826 | 25.993 | 26.126 |
| **SHA3-512 · 1,048,576 B** | Digest | 5,809.344 ± 81.241 | 5,848.744 | 5,880.508 | 5,889.964 | 5,897.529 |
| **SHAKE128 · 1,024 B** | Digest | 21.592 ± 0.260 | 21.651 | 21.813 | 21.857 | 21.892 |
| **SHAKE128 · 1,048,576 B** | Digest | 3,299.940 ± 44.692 | 3,297.550 | 3,340.432 | 3,354.663 | 3,366.048 |
| **SHAKE256 · 1,024 B** | Digest | 24.280 ± 2.538 | 23.053 | 26.906 | 27.790 | 28.497 |
| **SHAKE256 · 1,048,576 B** | Digest | 3,834.687 ± 47.430 | 3,820.494 | 3,886.807 | 3,893.406 | 3,898.684 |

</details>

<details>
<summary><strong>Secure Messaging v3</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **Sign-then-Encrypt-v3 · 1,024 B** | Protect | 858.096 ± 336.157 | 681.814 | 1,231.149 | 1,249.874 | 1,264.854 |
| **Sign-then-Encrypt-v3 · 1,024 B** | Open | 346.000 ± 5.188 | 343.116 | 351.813 | 352.855 | 353.689 |
| **Encrypt-then-Sign-v3 · 1,024 B** | Protect | 746.259 ± 173.253 | 766.864 | 920.664 | 944.559 | 963.675 |
| **Encrypt-then-Sign-v3 · 1,024 B** | Open | 339.806 ± 6.603 | 336.353 | 347.014 | 348.807 | 350.241 |

</details>

<details>
<summary><strong>Seeds & Child Keys</strong></summary>

| Algorithm · input / chunk | Operation | Mean ± SD | p50 | p90 | p95 | p99 |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **OS-CSPRNG · 32 B** | Generate | 18.611 ± 0.205 | 18.585 | 18.810 | 18.838 | 18.860 |
| **HKDF-SHA256 · 32 B** | DeriveBytes | 19.451 ± 0.648 | 19.286 | 20.126 | 20.142 | 20.155 |
| **ML-KEM-768** | DeriveKeyPair | 72.374 ± 2.067 | 71.585 | 74.587 | 74.719 | 74.825 |
| **ML-DSA-65** | DeriveKeyPair | 290.712 ± 2.682 | 292.200 | 292.892 | 292.972 | 293.036 |
| **SLH-DSA-SHAKE-128f** | DeriveKeyPair | 3,053.142 ± 7.412 | 3,057.768 | 3,058.394 | 3,058.552 | 3,058.678 |

</details>

[Full Rust table](.github/benchmarks/0.1.0/preliminary/rust.md) · [Full Dart AOT table](.github/benchmarks/0.1.0/preliminary/dart_aot.md) · [CSV](.github/benchmarks/0.1.0/preliminary/summary.csv) · [JSON](.github/benchmarks/0.1.0/preliminary/summary.json) · [SVG / PDF / 300 DPI PNG](.github/benchmarks/0.1.0/preliminary/figures/) · [Reproduction guide](tools/benchmarks/README.md)

---

<a id="architecture"></a>

## 🏛️ Architecture

```text
Flutter / Dart application
  → QuantumCrypto facade and public service interfaces
  → native key wrappers or explicit byte-key APIs
  → generated flutter_rust_bridge bindings
  → Rust API validation and opaque handle lifecycle
  → core engines / strategy factories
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
