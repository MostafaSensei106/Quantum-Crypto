import 'dart:typed_data';
import '../enums/hash_algorithm.dart';
import '../models/key_pair.dart';
import '../models/signature_options.dart';
import '../models/signature_metadata.dart';

/// Common capabilities of standard detached-signature services.
abstract interface class SignatureService<A extends Enum> {
  /// Describes key, signature and canonical seed encodings.
  Future<SignatureMetadata> metadata(A algorithm);

  /// Generates a new key pair using OS randomness.
  Future<PqcKeyPair> generateKeyPair(A algorithm);

  /// Reproduces a key pair from an exact-length canonical algorithm seed.
  Future<PqcKeyPair> generateKeyPairFromSeed(
      {required A algorithm, required Uint8List seed});

  /// Recovers the public key encoded by a private signing key.
  Future<Uint8List> publicKeyFromSecret(
      {required A algorithm, required Uint8List secretKey});

  /// Signs a message; returns detached bytes without embedding the message.
  Future<Uint8List> sign(
      {required A algorithm,
      required Uint8List message,
      required Uint8List secretKey,
      SignatureOptions? options});

  /// Verifies the original message and FIPS context.
  Future<bool> verify(
      {required A algorithm,
      required Uint8List message,
      required Uint8List signature,
      required Uint8List publicKey,
      Uint8List? context});

  /// Signs a digest already computed with [hash]; does not hash it again.
  Future<Uint8List> signPrehashed(
      {required A algorithm,
      required Uint8List digest,
      required HashAlgorithm hash,
      required Uint8List secretKey,
      SignatureOptions? options});

  /// Verifies a HashML-DSA or HashSLH-DSA signature over a precomputed digest.
  Future<bool> verifyPrehashed(
      {required A algorithm,
      required Uint8List digest,
      required HashAlgorithm hash,
      required Uint8List signature,
      required Uint8List publicKey,
      Uint8List? context});
}
