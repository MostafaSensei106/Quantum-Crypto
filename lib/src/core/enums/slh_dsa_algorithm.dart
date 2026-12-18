// ignore_for_file: public_member_api_docs
enum SlhDsaAlgorithm {
  slhDsaSha2_128f,
  slhDsaSha2_192f,
  slhDsaSha2_256f,
  slhDsaSha2_128s,
  slhDsaSha2_192s,
  slhDsaSha2_256s,
  slhDsaShake128f,
  slhDsaShake128s,
  slhDsaShake192f,
  slhDsaShake192s,
  slhDsaShake256f,
  slhDsaShake256s
}

extension SlhDsaAlgorithmExtension on SlhDsaAlgorithm {
  String get name => switch (this) {
        SlhDsaAlgorithm.slhDsaSha2_128f =>
          'SLH-DSA-SHA2-128f (NIST Security Category 1)',
        SlhDsaAlgorithm.slhDsaSha2_192f =>
          'SLH-DSA-SHA2-192f (NIST Security Category 3)',
        SlhDsaAlgorithm.slhDsaSha2_256f =>
          'SLH-DSA-SHA2-256f (NIST Security Category 5)',
        SlhDsaAlgorithm.slhDsaSha2_128s =>
          'SLH-DSA-SHA2-128s (NIST Security Category 1)',
        SlhDsaAlgorithm.slhDsaSha2_192s =>
          'SLH-DSA-SHA2-192s (NIST Security Category 3)',
        SlhDsaAlgorithm.slhDsaSha2_256s =>
          'SLH-DSA-SHA2-256s (NIST Security Category 5)',
        SlhDsaAlgorithm.slhDsaShake128f =>
          'SLH-DSA-SHAKE-128f (NIST Security Category 1)',
        SlhDsaAlgorithm.slhDsaShake128s =>
          'SLH-DSA-SHAKE-128s (NIST Security Category 1)',
        SlhDsaAlgorithm.slhDsaShake192f =>
          'SLH-DSA-SHAKE-192f (NIST Security Category 3)',
        SlhDsaAlgorithm.slhDsaShake192s =>
          'SLH-DSA-SHAKE-192s (NIST Security Category 3)',
        SlhDsaAlgorithm.slhDsaShake256f =>
          'SLH-DSA-SHAKE-256f (NIST Security Category 5)',
        SlhDsaAlgorithm.slhDsaShake256s =>
          'SLH-DSA-SHAKE-256s (NIST Security Category 5)',
      };
}
