import 'package:quantum_crypto/src/core/interfaces/aead_service.dart';
import 'package:quantum_crypto/src/core/interfaces/benchmark_service.dart';
import 'package:quantum_crypto/src/core/interfaces/dsa_service.dart';
import 'package:quantum_crypto/src/core/interfaces/hash_service.dart';
import 'package:quantum_crypto/src/core/interfaces/hybrid_kem_service.dart';
import 'package:quantum_crypto/src/core/interfaces/kdf_service.dart';
import 'package:quantum_crypto/src/core/interfaces/kem_service.dart';
import 'package:quantum_crypto/src/core/interfaces/key_serialization_service.dart';
import 'package:quantum_crypto/src/core/interfaces/secure_messaging_service.dart';
import 'package:quantum_crypto/src/core/interfaces/seed_service.dart';
import 'package:quantum_crypto/src/core/interfaces/slh_dsa_service.dart';
import 'package:quantum_crypto/src/core/interfaces/streaming_service.dart';
import 'package:quantum_crypto/src/infrastructure/services/aead_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/benchmark_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/hash_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/hybrid_kem_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/kdf_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/key_serialization_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/ml_dsa_service.dart';
import 'package:quantum_crypto/src/infrastructure/services/ml_kem_service.dart';
import 'package:quantum_crypto/src/infrastructure/services/secure_messaging_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/seed_service_impl.dart';
import 'package:quantum_crypto/src/infrastructure/services/slh_dsa_service.dart';
import 'package:quantum_crypto/src/infrastructure/services/streaming_service_impl.dart';
import 'package:quantum_crypto/src/rust/frb_generated.dart';

import 'native/native_keys.dart';

/// QuantumCrypto  Unified Post-Quantum Cryptography Facade.
///
/// Provides both high-level and low-level access to:
/// - ML-KEM (Key Encapsulation)
/// - ML-DSA (Digital Signatures)
/// - SLH-DSA (Stateless Hash-Based Signatures)
/// - Hybrid KEM (ML-KEM + X25519)
/// - AEAD Encryption (AES-256-GCM / ChaCha20-Poly1305 / XChaCha20-Poly1305)
/// - Hashing (SHA-2 / SHA-3)
/// - Key Serialization (Hex, Base64)
/// - Secure Messaging (Sign-then-Encrypt)
abstract final class QuantumCrypto {
  const QuantumCrypto._();
  static Future<void>? _initialization;

  /// Initializes the underlying Rust FFI bridge and cryptographic context.
  ///
  /// Call once before using the cryptographic services.
  ///
  /// Example:
  /// ```dart
  /// void main() async {
  ///   await QuantumCrypto.init();
  ///   runApp(MyApp());
  /// }
  /// ```
  static Future<void> init() {
    if (const bool.fromEnvironment('dart.library.js_interop') ||
        const bool.fromEnvironment('dart.library.html')) {
      return Future.error(
        UnsupportedError(
          'Quantum-Crypto 0.1.0 supports native Flutter platforms.',
        ),
      );
    }
    return _initialization ??= _initialize();
  }

  static Future<void> _initialize() async {
    try {
      await RustLib.init();
    } catch (_) {
      _initialization = null;
      rethrow;
    }
  }

  /// Native-owned secret keys with explicit disposal and export policy.
  static const NativeKeysService nativeKeys = NativeKeysService();

  // === Low-Level Services ===

  /// ML-KEM Key Encapsulation Mechanism service.
  static const KemService kem = MlKemService();

  /// ML-DSA Digital Signature Algorithm service.
  static const DsaService dsa = MlDsaService();

  /// SLH-DSA (FIPS 205) stateless hash-based signature service.
  static const SlhDsaService slhDsa = SlhDsaServiceImpl();

  /// One-shot hash (SHA-2 / SHA-3) service.
  static const HashService hash = HashServiceImpl();

  /// Hybrid KEM (ML-KEM + X25519) service.
  static const HybridKemService hybrid = HybridKemServiceImpl();

  /// AEAD symmetric encryption service.
  static const AeadService aead = AeadServiceImpl();

  /// Key serialization utilities (Hex, Base64).
  static const KeySerializationService keys = KeySerializationServiceImpl();

  // === High-Level Services ===

  /// Secure messaging: Sign-then-Encrypt / Decrypt-then-Verify.
  static const SecureMessagingService messaging = SecureMessagingServiceImpl();

  /// Streaming AEAD encryption service for large files.
  static const StreamingService streaming = StreamingServiceImpl();

  /// HKDF key derivation service.
  static const KdfService kdf = KdfServiceImpl();

  /// Seed-based deterministic key derivation service.
  static const SeedService seed = SeedServiceImpl();

  /// Cryptographic benchmark suite.
  static const BenchmarkService benchmark = BenchmarkServiceImpl();
}
