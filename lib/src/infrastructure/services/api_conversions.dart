// ignore_for_file: public_member_api_docs
import '../../core/enums/dsa_algorithm.dart';
import '../../core/enums/slh_dsa_algorithm.dart';
import '../../core/enums/kem_algorithm.dart';
import '../../core/enums/hash_algorithm.dart';
import '../../core/models/signature_options.dart';
import '../../core/models/signature_metadata.dart';
import '../../rust/api/dsa_api.dart' as dsa;
import '../../rust/api/slh_dsa_api.dart' as slh;
import '../../rust/api/kem_api.dart' as kem;
import '../../rust/api/hash_api.dart' as hash;
import '../../rust/api/signature_api.dart' as signature;
import '../../rust/api/native_keys_api.dart' as native;

extension DsaAlgorithmBridge on DsaAlgorithm {
  dsa.TargetDsaAlgorithm get rust => switch (this) {
        DsaAlgorithm.mlDsa44 => dsa.TargetDsaAlgorithm.mlDsa44,
        DsaAlgorithm.mlDsa65 => dsa.TargetDsaAlgorithm.mlDsa65,
        DsaAlgorithm.mlDsa87 => dsa.TargetDsaAlgorithm.mlDsa87,
      };
}

extension SlhDsaAlgorithmBridge on SlhDsaAlgorithm {
  slh.TargetSlhDsaAlgorithm get rust => switch (this) {
        SlhDsaAlgorithm.slhDsaSha2_128f =>
          slh.TargetSlhDsaAlgorithm.slhDsaSha2128F,
        SlhDsaAlgorithm.slhDsaSha2_192f =>
          slh.TargetSlhDsaAlgorithm.slhDsaSha2192F,
        SlhDsaAlgorithm.slhDsaSha2_256f =>
          slh.TargetSlhDsaAlgorithm.slhDsaSha2256F,
        SlhDsaAlgorithm.slhDsaSha2_128s =>
          slh.TargetSlhDsaAlgorithm.slhDsaSha2128S,
        SlhDsaAlgorithm.slhDsaSha2_192s =>
          slh.TargetSlhDsaAlgorithm.slhDsaSha2192S,
        SlhDsaAlgorithm.slhDsaSha2_256s =>
          slh.TargetSlhDsaAlgorithm.slhDsaSha2256S,
        SlhDsaAlgorithm.slhDsaShake128f =>
          slh.TargetSlhDsaAlgorithm.slhDsaShake128F,
        SlhDsaAlgorithm.slhDsaShake128s =>
          slh.TargetSlhDsaAlgorithm.slhDsaShake128S,
        SlhDsaAlgorithm.slhDsaShake192f =>
          slh.TargetSlhDsaAlgorithm.slhDsaShake192F,
        SlhDsaAlgorithm.slhDsaShake192s =>
          slh.TargetSlhDsaAlgorithm.slhDsaShake192S,
        SlhDsaAlgorithm.slhDsaShake256f =>
          slh.TargetSlhDsaAlgorithm.slhDsaShake256F,
        SlhDsaAlgorithm.slhDsaShake256s =>
          slh.TargetSlhDsaAlgorithm.slhDsaShake256S,
      };
}

extension KemAlgorithmBridge on KemAlgorithm {
  kem.TargetKemAlgorithm get rust => switch (this) {
        KemAlgorithm.mlKem512 => kem.TargetKemAlgorithm.mlKem512,
        KemAlgorithm.mlKem768 => kem.TargetKemAlgorithm.mlKem768,
        KemAlgorithm.mlKem1024 => kem.TargetKemAlgorithm.mlKem1024,
      };
}

extension HashAlgorithmBridge on HashAlgorithm {
  hash.TargetHashAlgorithm get rust => switch (this) {
        HashAlgorithm.sha256 => hash.TargetHashAlgorithm.sha256,
        HashAlgorithm.sha384 => hash.TargetHashAlgorithm.sha384,
        HashAlgorithm.sha512 => hash.TargetHashAlgorithm.sha512,
        HashAlgorithm.sha3_256 => hash.TargetHashAlgorithm.sha3256,
        HashAlgorithm.sha3_512 => hash.TargetHashAlgorithm.sha3512,
        HashAlgorithm.sha224 => hash.TargetHashAlgorithm.sha224,
        HashAlgorithm.sha512_224 => hash.TargetHashAlgorithm.sha512224,
        HashAlgorithm.sha512_256 => hash.TargetHashAlgorithm.sha512256,
        HashAlgorithm.sha3_224 => hash.TargetHashAlgorithm.sha3224,
        HashAlgorithm.sha3_384 => hash.TargetHashAlgorithm.sha3384,
        HashAlgorithm.shake128 => hash.TargetHashAlgorithm.shake128,
        HashAlgorithm.shake256 => hash.TargetHashAlgorithm.shake256,
      };
}

extension SignatureRandomnessBridge on SignatureRandomness {
  signature.TargetSignatureRandomness get rust => switch (this) {
        SignatureRandomness.randomized =>
          signature.TargetSignatureRandomness.randomized,
        SignatureRandomness.deterministic =>
          signature.TargetSignatureRandomness.deterministic,
      };
}

SignatureMetadata signatureMetadata(signature.SignatureMetadataDto value) =>
    SignatureMetadata(
        name: value.name,
        publicKeyLength: value.publicKeyLength,
        secretKeyLength: value.secretKeyLength,
        signatureLength: value.signatureLength,
        seedLength: value.seedLength,
        securityCategory: value.securityCategory);

extension SlhDsaNativeBridge on SlhDsaAlgorithm {
  native.NativeKeyAlgorithm get nativeAlgorithm => switch (this) {
        SlhDsaAlgorithm.slhDsaSha2_128f =>
          native.NativeKeyAlgorithm.sphincsSha2128F,
        SlhDsaAlgorithm.slhDsaSha2_192f =>
          native.NativeKeyAlgorithm.sphincsSha2192F,
        SlhDsaAlgorithm.slhDsaSha2_256f =>
          native.NativeKeyAlgorithm.sphincsSha2256F,
        SlhDsaAlgorithm.slhDsaSha2_128s =>
          native.NativeKeyAlgorithm.slhDsaSha2128S,
        SlhDsaAlgorithm.slhDsaSha2_192s =>
          native.NativeKeyAlgorithm.slhDsaSha2192S,
        SlhDsaAlgorithm.slhDsaSha2_256s =>
          native.NativeKeyAlgorithm.slhDsaSha2256S,
        SlhDsaAlgorithm.slhDsaShake128f =>
          native.NativeKeyAlgorithm.slhDsaShake128F,
        SlhDsaAlgorithm.slhDsaShake128s =>
          native.NativeKeyAlgorithm.slhDsaShake128S,
        SlhDsaAlgorithm.slhDsaShake192f =>
          native.NativeKeyAlgorithm.slhDsaShake192F,
        SlhDsaAlgorithm.slhDsaShake192s =>
          native.NativeKeyAlgorithm.slhDsaShake192S,
        SlhDsaAlgorithm.slhDsaShake256f =>
          native.NativeKeyAlgorithm.slhDsaShake256F,
        SlhDsaAlgorithm.slhDsaShake256s =>
          native.NativeKeyAlgorithm.slhDsaShake256S,
      };
}
