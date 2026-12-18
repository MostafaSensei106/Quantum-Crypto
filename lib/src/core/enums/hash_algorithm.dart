// ignore_for_file: public_member_api_docs
enum HashAlgorithm {
  sha256,
  sha384,
  sha512,
  sha3_256,
  sha3_512,
  sha224,
  sha512_224,
  sha512_256,
  sha3_224,
  sha3_384,
  shake128,
  shake256
}

extension HashAlgorithmExt on HashAlgorithm {
  String get name => switch (this) {
        HashAlgorithm.sha256 => 'SHA-256',
        HashAlgorithm.sha384 => 'SHA-384',
        HashAlgorithm.sha512 => 'SHA-512',
        HashAlgorithm.sha3_256 => 'SHA3-256',
        HashAlgorithm.sha3_512 => 'SHA3-512',
        HashAlgorithm.sha224 => 'SHA-224',
        HashAlgorithm.sha512_224 => 'SHA-512/224',
        HashAlgorithm.sha512_256 => 'SHA-512/256',
        HashAlgorithm.sha3_224 => 'SHA3-224',
        HashAlgorithm.sha3_384 => 'SHA3-384',
        HashAlgorithm.shake128 => 'SHAKE128',
        HashAlgorithm.shake256 => 'SHAKE256',
      };
  int get digestLength => switch (this) {
        HashAlgorithm.sha256 => 32,
        HashAlgorithm.sha384 => 48,
        HashAlgorithm.sha512 => 64,
        HashAlgorithm.sha3_256 => 32,
        HashAlgorithm.sha3_512 => 64,
        HashAlgorithm.sha224 => 28,
        HashAlgorithm.sha512_224 => 28,
        HashAlgorithm.sha512_256 => 32,
        HashAlgorithm.sha3_224 => 28,
        HashAlgorithm.sha3_384 => 48,
        HashAlgorithm.shake128 => 32,
        HashAlgorithm.shake256 => 64,
      };
}
