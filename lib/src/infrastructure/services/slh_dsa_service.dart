// ignore_for_file: public_member_api_docs
import 'dart:typed_data';
import '../../core/enums/slh_dsa_algorithm.dart';
import '../../core/enums/hash_algorithm.dart';
import '../../core/interfaces/slh_dsa_service.dart';
import '../../core/models/key_pair.dart';
import '../../core/models/signature_options.dart';
import '../../core/models/signature_metadata.dart';
import '../../rust/api/slh_dsa_api.dart' as rust_api;
import 'api_conversions.dart';

/// Adapter between the signature service and the Rust capability traits.
final class SlhDsaServiceImpl implements SlhDsaService {
  const SlhDsaServiceImpl();
  @override
  Future<SignatureMetadata> metadata(SlhDsaAlgorithm algorithm) async =>
      signatureMetadata(
          await rust_api.slhDsaMetadata(algorithm: algorithm.rust));
  @override
  Future<PqcKeyPair> generateKeyPair(SlhDsaAlgorithm algorithm) async {
    final dto = await rust_api.generateSlhDsaKeypair(algorithm: algorithm.rust);
    return PqcKeyPair(publicKey: dto.publicKey, secretKey: dto.secretKey);
  }

  @override
  Future<PqcKeyPair> generateKeyPairFromSeed(
      {required SlhDsaAlgorithm algorithm, required Uint8List seed}) async {
    final dto = await rust_api.slhDsaKeypairFromSeed(
        algorithm: algorithm.rust, seed: seed);
    return PqcKeyPair(publicKey: dto.publicKey, secretKey: dto.secretKey);
  }

  @override
  Future<Uint8List> publicKeyFromSecret(
          {required SlhDsaAlgorithm algorithm, required Uint8List secretKey}) =>
      rust_api.slhDsaPublicKey(algorithm: algorithm.rust, secretKey: secretKey);
  @override
  Future<Uint8List> sign(
      {required SlhDsaAlgorithm algorithm,
      required Uint8List message,
      required Uint8List secretKey,
      SignatureOptions? options}) {
    final selected = options ?? SignatureOptions();
    return rust_api.slhDsaSignWithOptions(
        algorithm: algorithm.rust,
        message: message,
        secretKey: secretKey,
        context: selected.context,
        randomness: selected.randomness.rust);
  }

  @override
  Future<bool> verify(
          {required SlhDsaAlgorithm algorithm,
          required Uint8List message,
          required Uint8List signature,
          required Uint8List publicKey,
          Uint8List? context}) =>
      rust_api.slhDsaVerifyWithContext(
          algorithm: algorithm.rust,
          message: message,
          signature: signature,
          publicKey: publicKey,
          context: context ?? Uint8List(0));
  @override
  Future<Uint8List> signPrehashed(
      {required SlhDsaAlgorithm algorithm,
      required Uint8List digest,
      required HashAlgorithm hash,
      required Uint8List secretKey,
      SignatureOptions? options}) {
    final selected = options ?? SignatureOptions();
    return rust_api.slhDsaSignPrehashed(
        algorithm: algorithm.rust,
        digest: digest,
        hash: hash.rust,
        secretKey: secretKey,
        context: selected.context,
        randomness: selected.randomness.rust);
  }

  @override
  Future<bool> verifyPrehashed(
          {required SlhDsaAlgorithm algorithm,
          required Uint8List digest,
          required HashAlgorithm hash,
          required Uint8List signature,
          required Uint8List publicKey,
          Uint8List? context}) =>
      rust_api.slhDsaVerifyPrehashed(
          algorithm: algorithm.rust,
          digest: digest,
          hash: hash.rust,
          signature: signature,
          publicKey: publicKey,
          context: context ?? Uint8List(0));
}
