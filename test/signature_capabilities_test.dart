import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:quantum_crypto/quantum_crypto.dart';

void main() {
  setUpAll(() => Future.wait(List.generate(8, (_) => QuantumCrypto.init())));

  test(
    'ML-DSA metadata, canonical seeds, context and prehash cross FFI',
    () async {
      for (final algorithm in DsaAlgorithm.values) {
        final metadata = await QuantumCrypto.dsa.metadata(algorithm);
        final pair = await QuantumCrypto.dsa.generateKeyPairFromSeed(
          algorithm: algorithm,
          seed: Uint8List(metadata.seedLength)
            ..fillRange(0, metadata.seedLength, 9),
        );
        expect(
          await QuantumCrypto.dsa.publicKeyFromSecret(
            algorithm: algorithm,
            secretKey: pair.secretKey,
          ),
          pair.publicKey,
        );
        final message = Uint8List.fromList([1, 2, 3]);
        final context = Uint8List.fromList([42]);
        final options = SignatureOptions(
          context: context,
          randomness: SignatureRandomness.deterministic,
        );
        final signature = await QuantumCrypto.dsa.sign(
          algorithm: algorithm,
          message: message,
          secretKey: pair.secretKey,
          options: options,
        );
        expect(signature.length, metadata.signatureLength);
        expect(
          await QuantumCrypto.dsa.sign(
            algorithm: algorithm,
            message: message,
            secretKey: pair.secretKey,
            options: options,
          ),
          signature,
        );
        expect(
          await QuantumCrypto.dsa.verify(
            algorithm: algorithm,
            message: message,
            signature: signature,
            publicKey: pair.publicKey,
            context: context,
          ),
          isTrue,
        );
        expect(
          await QuantumCrypto.dsa.verify(
            algorithm: algorithm,
            message: message,
            signature: signature,
            publicKey: pair.publicKey,
          ),
          isFalse,
        );
        final digest = await QuantumCrypto.hash.digest(
          HashAlgorithm.sha512,
          message,
        );
        final prehashed = await QuantumCrypto.dsa.signPrehashed(
          algorithm: algorithm,
          digest: digest,
          hash: HashAlgorithm.sha512,
          secretKey: pair.secretKey,
          options: options,
        );
        expect(
          await QuantumCrypto.dsa.verifyPrehashed(
            algorithm: algorithm,
            digest: digest,
            hash: HashAlgorithm.sha512,
            signature: prehashed,
            publicKey: pair.publicKey,
            context: context,
          ),
          isTrue,
        );
        expect(
          await QuantumCrypto.dsa.verifyPrehashed(
            algorithm: algorithm,
            digest: digest,
            hash: HashAlgorithm.sha3_512,
            signature: prehashed,
            publicKey: pair.publicKey,
            context: context,
          ),
          isFalse,
        );
      }
    },
  );

  test(
    'all twelve SLH-DSA encodings and native generation are mapped',
    () async {
      expect(SlhDsaAlgorithm.values, hasLength(12));
      for (final algorithm in SlhDsaAlgorithm.values) {
        final info = await QuantumCrypto.slhDsa.metadata(algorithm);
        final pair = await QuantumCrypto.slhDsa.generateKeyPairFromSeed(
          algorithm: algorithm,
          seed: Uint8List(info.seedLength)..fillRange(0, info.seedLength, 7),
        );
        expect(pair.publicKey.length, info.publicKeyLength);
        expect(pair.secretKey.length, info.secretKeyLength);
        final key = await QuantumCrypto.nativeKeys.importKey(
          algorithm: _nativeAlgorithm(algorithm),
          secretKey: pair.secretKey,
        );
        try {
          expect(await key.publicKey(), pair.publicKey);
          final message = Uint8List.fromList([1]);
          final context = Uint8List.fromList([2]);
          final signature = await key.sign(
            message,
            options: SignatureOptions(context: context),
          );
          expect(signature.length, info.signatureLength);
          expect(
            await QuantumCrypto.slhDsa.verify(
              algorithm: algorithm,
              message: message,
              signature: signature,
              publicKey: pair.publicKey,
              context: context,
            ),
            isTrue,
          );
        } finally {
          await key.dispose();
        }
      }
    },
    timeout: const Timeout(Duration(minutes: 10)),
  );

  test(
    'native seed children reproduce keys and inherit export policy',
    () async {
      final seed = await QuantumCrypto.nativeKeys.importKey(
        algorithm: NativeKeyAlgorithm.seed,
        secretKey: Uint8List(32)..fillRange(0, 32, 7),
      );
      final context = Uint8List.fromList([1]);
      final first = await seed.deriveKeyPair(
        algorithm: NativeKeyAlgorithm.mlDsa65,
        context: context,
      );
      final second = await seed.deriveKeyPair(
        algorithm: NativeKeyAlgorithm.mlDsa65,
        context: context,
      );
      try {
        expect(await first.publicKey(), await second.publicKey());
        await expectLater(first.exportSecret(), throwsA(anything));
        await expectLater(
          seed.deriveKeyPair(
            algorithm: NativeKeyAlgorithm.mlDsa65,
            context: context,
            exportable: true,
          ),
          throwsA(anything),
        );
        final digest = await QuantumCrypto.hash.digest(
          HashAlgorithm.shake256,
          Uint8List.fromList([1]),
        );
        final signature = await first.signPrehashed(
          digest,
          hash: HashAlgorithm.shake256,
        );
        expect(
          await QuantumCrypto.dsa.verifyPrehashed(
            algorithm: DsaAlgorithm.mlDsa65,
            digest: digest,
            hash: HashAlgorithm.shake256,
            signature: signature,
            publicKey: await first.publicKey(),
          ),
          isTrue,
        );
      } finally {
        await first.dispose();
        await second.dispose();
        await seed.dispose();
      }
    },
  );

  test('canonical ML-KEM seeds and digest catalog are exposed', () async {
    for (final algorithm in KemAlgorithm.values) {
      final first = await QuantumCrypto.kem.generateKeyPairFromSeed(
        algorithm: algorithm,
        seed: Uint8List(64),
      );
      final second = await QuantumCrypto.kem.generateKeyPairFromSeed(
        algorithm: algorithm,
        seed: Uint8List(64),
      );
      expect(first.publicKey, second.publicKey);
    }
    expect(HashAlgorithm.values, hasLength(12));
    for (final algorithm in HashAlgorithm.values) {
      expect(
        await QuantumCrypto.hash.digest(algorithm, Uint8List(0)),
        hasLength(algorithm.digestLength),
      );
    }
    expect(
      () => SignatureOptions(context: Uint8List(256)),
      throwsArgumentError,
    );
  });
}

// Explicit test matrix is independent of the service's conversion table.
NativeKeyAlgorithm _nativeAlgorithm(SlhDsaAlgorithm a) => switch (a) {
  SlhDsaAlgorithm.slhDsaSha2_128f => NativeKeyAlgorithm.sphincsSha2128F,
  SlhDsaAlgorithm.slhDsaSha2_192f => NativeKeyAlgorithm.sphincsSha2192F,
  SlhDsaAlgorithm.slhDsaSha2_256f => NativeKeyAlgorithm.sphincsSha2256F,
  SlhDsaAlgorithm.slhDsaSha2_128s => NativeKeyAlgorithm.slhDsaSha2128S,
  SlhDsaAlgorithm.slhDsaSha2_192s => NativeKeyAlgorithm.slhDsaSha2192S,
  SlhDsaAlgorithm.slhDsaSha2_256s => NativeKeyAlgorithm.slhDsaSha2256S,
  SlhDsaAlgorithm.slhDsaShake128f => NativeKeyAlgorithm.slhDsaShake128F,
  SlhDsaAlgorithm.slhDsaShake128s => NativeKeyAlgorithm.slhDsaShake128S,
  SlhDsaAlgorithm.slhDsaShake192f => NativeKeyAlgorithm.slhDsaShake192F,
  SlhDsaAlgorithm.slhDsaShake192s => NativeKeyAlgorithm.slhDsaShake192S,
  SlhDsaAlgorithm.slhDsaShake256f => NativeKeyAlgorithm.slhDsaShake256F,
  SlhDsaAlgorithm.slhDsaShake256s => NativeKeyAlgorithm.slhDsaShake256S,
};
