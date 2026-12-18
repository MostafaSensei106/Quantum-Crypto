// ignore_for_file: public_member_api_docs
import 'dart:typed_data';

import 'package:quantum_crypto/src/core/enums/kem_algorithm.dart';
import 'package:quantum_crypto/src/core/interfaces/kem_service.dart';
import 'package:quantum_crypto/src/core/models/encapsulation_result.dart';
import 'package:quantum_crypto/src/core/models/key_pair.dart';

import '../../rust/api/kem_api.dart' as rust_api;
import 'api_conversions.dart';

/// Adapter between the Dart facade and generated Rust bindings.
final class MlKemService implements KemService {
  /// Creates an internal instance of [MlKemService].
  const MlKemService();

  @override
  Future<PqcKeyPair> generateKeyPair(KemAlgorithm algorithm) async {
    final rustAlgorithm = _mapToRustAlgorithm(algorithm);
    final dto = await rust_api.generateKemKeypair(algorithm: rustAlgorithm);

    return PqcKeyPair(
      publicKey: dto.publicKey,
      secretKey: dto.secretKey,
    );
  }

  @override
  Future<PqcEncapsulationResult> encapsulate({
    required KemAlgorithm algorithm,
    required Uint8List publicKey,
  }) async {
    final rustAlgorithm = _mapToRustAlgorithm(algorithm);
    final dto = await rust_api.kemEncapsulate(
      algorithm: rustAlgorithm,
      publicKey: publicKey,
    );

    return PqcEncapsulationResult(
      ciphertext: dto.ciphertext,
      sharedSecret: dto.sharedSecret,
    );
  }

  @override
  Future<Uint8List> decapsulate({
    required KemAlgorithm algorithm,
    required Uint8List ciphertext,
    required Uint8List secretKey,
  }) async {
    final rustAlgorithm = _mapToRustAlgorithm(algorithm);
    final sharedSecretBytes = await rust_api.kemDecapsulate(
      algorithm: rustAlgorithm,
      ciphertext: ciphertext,
      secretKey: secretKey,
    );

    return sharedSecretBytes;
  }

  rust_api.TargetKemAlgorithm _mapToRustAlgorithm(KemAlgorithm algorithm) {
    return switch (algorithm) {
      KemAlgorithm.mlKem512 => rust_api.TargetKemAlgorithm.mlKem512,
      KemAlgorithm.mlKem768 => rust_api.TargetKemAlgorithm.mlKem768,
      KemAlgorithm.mlKem1024 => rust_api.TargetKemAlgorithm.mlKem1024,
    };
  }

  @override
  Future<PqcKeyPair> generateKeyPairFromSeed(
      {required KemAlgorithm algorithm, required Uint8List seed}) async {
    final dto = await rust_api.kemKeypairFromSeed(
        algorithm: algorithm.rust, seed: seed);
    return PqcKeyPair(publicKey: dto.publicKey, secretKey: dto.secretKey);
  }
}
