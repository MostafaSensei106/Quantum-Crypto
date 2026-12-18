import 'dart:typed_data';

import 'package:quantum_crypto/quantum_crypto.dart';

typedef Operation = Future<Object> Function();
typedef Validation = Future<void> Function(Object value);

class Workload {
  final Operation run;
  final Validation check;
  final int signatureBytes;
  final Future<void> Function()? close;
  Workload(this.run, this.check, {this.signatureBytes = 0, this.close});
}

Uint8List payload(int size) =>
    Uint8List.fromList(List.generate(size, (i) => (i * 131 + 17) % 256));
final context = Uint8List.fromList(List.filled(32, 0x43));
void require(bool condition) {
  if (!condition) throw StateError('Benchmark output validation failed');
}

bool same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

Validation bytesCheck(Uint8List expected) =>
    (value) async => require(same(value as Uint8List, expected));
Future<void> cleanup(Object value) async {
  if (value is NativeKey) await value.dispose();
}

const kems = {
  'ML-KEM-512': KemAlgorithm.mlKem512,
  'ML-KEM-768': KemAlgorithm.mlKem768,
  'ML-KEM-1024': KemAlgorithm.mlKem1024,
};
const dsas = {
  'ML-DSA-44': DsaAlgorithm.mlDsa44,
  'ML-DSA-65': DsaAlgorithm.mlDsa65,
  'ML-DSA-87': DsaAlgorithm.mlDsa87,
};
const slhs = {
  'SLH-DSA-SHA2-128f': SlhDsaAlgorithm.slhDsaSha2_128f,
  'SLH-DSA-SHA2-128s': SlhDsaAlgorithm.slhDsaSha2_128s,
  'SLH-DSA-SHA2-192f': SlhDsaAlgorithm.slhDsaSha2_192f,
  'SLH-DSA-SHA2-192s': SlhDsaAlgorithm.slhDsaSha2_192s,
  'SLH-DSA-SHA2-256f': SlhDsaAlgorithm.slhDsaSha2_256f,
  'SLH-DSA-SHA2-256s': SlhDsaAlgorithm.slhDsaSha2_256s,
  'SLH-DSA-SHAKE-128f': SlhDsaAlgorithm.slhDsaShake128f,
  'SLH-DSA-SHAKE-128s': SlhDsaAlgorithm.slhDsaShake128s,
  'SLH-DSA-SHAKE-192f': SlhDsaAlgorithm.slhDsaShake192f,
  'SLH-DSA-SHAKE-192s': SlhDsaAlgorithm.slhDsaShake192s,
  'SLH-DSA-SHAKE-256f': SlhDsaAlgorithm.slhDsaShake256f,
  'SLH-DSA-SHAKE-256s': SlhDsaAlgorithm.slhDsaShake256s,
};
const aeads = {
  'AES-256-GCM': AeadAlgorithm.aes256Gcm,
  'ChaCha20-Poly1305': AeadAlgorithm.chaCha20Poly1305,
  'XChaCha20-Poly1305': AeadAlgorithm.xChaCha20Poly1305,
};
const hybrids = {
  'ML-KEM-512+X25519': HybridKemAlgorithm.mlKem512X25519,
  'ML-KEM-768+X25519': HybridKemAlgorithm.mlKem768X25519,
  'ML-KEM-1024+X25519': HybridKemAlgorithm.mlKem1024X25519,
};
const hashes = {
  'SHA-224': HashAlgorithm.sha224,
  'SHA-256': HashAlgorithm.sha256,
  'SHA-384': HashAlgorithm.sha384,
  'SHA-512': HashAlgorithm.sha512,
  'SHA-512/224': HashAlgorithm.sha512_224,
  'SHA-512/256': HashAlgorithm.sha512_256,
  'SHA3-224': HashAlgorithm.sha3_224,
  'SHA3-256': HashAlgorithm.sha3_256,
  'SHA3-384': HashAlgorithm.sha3_384,
  'SHA3-512': HashAlgorithm.sha3_512,
  'SHAKE128': HashAlgorithm.shake128,
  'SHAKE256': HashAlgorithm.shake256,
};
const natives = {
  'ML-KEM-768': NativeKeyAlgorithm.mlKem768,
  'ML-DSA-65': NativeKeyAlgorithm.mlDsa65,
  'SLH-DSA-SHAKE-128f': NativeKeyAlgorithm.slhDsaShake128F,
  'AES-256-GCM': NativeKeyAlgorithm.aes256Gcm,
  'ChaCha20-Poly1305': NativeKeyAlgorithm.chaCha20Poly1305,
  'XChaCha20-Poly1305': NativeKeyAlgorithm.xChaCha20Poly1305,
};

Future<Workload> prepare(Map<String, dynamic> c) async {
  final family = c['family'] as String;
  if (family == 'kem') return kemCase(c);
  if (family == 'signature') {
    final algorithm = c['algorithm'] as String;
    if (dsas.containsKey(algorithm)) {
      return signatureCase(c, QuantumCrypto.dsa, dsas[algorithm]!);
    }
    return signatureCase(c, QuantumCrypto.slhDsa, slhs[algorithm]!);
  }
  if (family == 'hybrid') return hybridCase(c);
  if (family == 'aead' || family == 'stream') return cipherCase(c);
  if (family == 'native') return nativeCase(c);
  if (family == 'messaging') return messagingCase(c);
  if (family == 'seed') return seedCase(c);
  if (family == 'hash') {
    final algorithm = hashes[c['algorithm']]!;
    final input = payload(c['size'] as int);
    final expected = await QuantumCrypto.hash.digest(algorithm, input);
    return Workload(
      () => QuantumCrypto.hash.digest(algorithm, input),
      bytesCheck(expected),
    );
  }
  if (family == 'hkdf') {
    final algorithm = {
      'HKDF-SHA256': HkdfHash.sha256,
      'HKDF-SHA384': HkdfHash.sha384,
      'HKDF-SHA512': HkdfHash.sha512,
    }[c['algorithm']]!;
    final secret = Uint8List.fromList(List.filled(32, 0x52));
    final salt = Uint8List.fromList(List.filled(32, 0x53));
    final info = Uint8List.fromList(List.filled(32, 0x49));
    return Workload(
      () => QuantumCrypto.kdf.derive(
        sharedSecret: secret,
        salt: salt,
        info: info,
        outputLength: 32,
        hash: algorithm,
      ),
      (o) async => require((o as Uint8List).length == 32),
    );
  }
  throw ArgumentError('Unknown benchmark family $family');
}

Future<Workload> kemCase(Map<String, dynamic> c) async {
  final a = kems[c['algorithm']]!;
  final pair = await QuantumCrypto.kem.generateKeyPair(a);
  final enc = await QuantumCrypto.kem.encapsulate(
    algorithm: a,
    publicKey: pair.publicKey,
  );
  switch (c['operation']) {
    case 'KeyGen':
    case 'SeededKeyGen':
      final seed = Uint8List.fromList(List.filled(64, 0x35));
      return Workload(
        () => c['operation'] == 'KeyGen'
            ? QuantumCrypto.kem.generateKeyPair(a)
            : QuantumCrypto.kem.generateKeyPairFromSeed(
                algorithm: a,
                seed: seed,
              ),
        (o) async {
          final k = o as PqcKeyPair;
          final e = await QuantumCrypto.kem.encapsulate(
            algorithm: a,
            publicKey: k.publicKey,
          );
          require(
            same(
              await QuantumCrypto.kem.decapsulate(
                algorithm: a,
                ciphertext: e.ciphertext,
                secretKey: k.secretKey,
              ),
              e.sharedSecret,
            ),
          );
        },
      );
    case 'Encapsulate':
      return Workload(
        () => QuantumCrypto.kem.encapsulate(
          algorithm: a,
          publicKey: pair.publicKey,
        ),
        (o) async {
          final e = o as PqcEncapsulationResult;
          require(
            same(
              await QuantumCrypto.kem.decapsulate(
                algorithm: a,
                ciphertext: e.ciphertext,
                secretKey: pair.secretKey,
              ),
              e.sharedSecret,
            ),
          );
        },
      );
    case 'Decapsulate':
      return Workload(
        () => QuantumCrypto.kem.decapsulate(
          algorithm: a,
          ciphertext: enc.ciphertext,
          secretKey: pair.secretKey,
        ),
        bytesCheck(enc.sharedSecret),
      );
    case 'Roundtrip':
      return Workload(
        () async {
          final k = await QuantumCrypto.kem.generateKeyPair(a);
          final e = await QuantumCrypto.kem.encapsulate(
            algorithm: a,
            publicKey: k.publicKey,
          );
          final recovered = await QuantumCrypto.kem.decapsulate(
            algorithm: a,
            ciphertext: e.ciphertext,
            secretKey: k.secretKey,
          );
          return (recovered, e.sharedSecret);
        },
        (o) async {
          final pair = o as (Uint8List, Uint8List);
          require(same(pair.$1, pair.$2));
        },
      );
  }
  throw ArgumentError('Unknown KEM operation');
}

Future<Workload> signatureCase<A extends Enum>(
  Map<String, dynamic> c,
  SignatureService<A> service,
  A a,
) async {
  final pair = await service.generateKeyPair(a);
  final info = await service.metadata(a);
  final prehash = (c['operation'] as String).endsWith('Prehashed');
  final ctx =
      [
        'SignDeterministic',
        'SignPrehashed',
        'VerifyPrehashed',
      ].contains(c['operation'])
      ? context
      : Uint8List(0);
  final options = SignatureOptions(
    context: ctx,
    randomness: c['operation'] == 'SignDeterministic'
        ? SignatureRandomness.deterministic
        : SignatureRandomness.randomized,
  );
  final input = payload(c['size'] as int);
  final message = prehash
      ? await QuantumCrypto.hash.digest(HashAlgorithm.sha512, input)
      : input;
  final signature = !['Verify', 'VerifyPrehashed'].contains(c['operation'])
      ? Uint8List(0)
      : prehash
      ? await service.signPrehashed(
          algorithm: a,
          digest: message,
          hash: HashAlgorithm.sha512,
          secretKey: pair.secretKey,
          options: options,
        )
      : await service.sign(
          algorithm: a,
          message: message,
          secretKey: pair.secretKey,
          options: options,
        );
  Future<void> verifyOutput(Object o) async => require(
    prehash
        ? await service.verifyPrehashed(
            algorithm: a,
            digest: message,
            hash: HashAlgorithm.sha512,
            signature: o as Uint8List,
            publicKey: pair.publicKey,
            context: ctx,
          )
        : await service.verify(
            algorithm: a,
            message: message,
            signature: o as Uint8List,
            publicKey: pair.publicKey,
            context: ctx,
          ),
  );
  switch (c['operation']) {
    case 'KeyGen':
    case 'SeededKeyGen':
      final seed = Uint8List.fromList(List.filled(info.seedLength, 0x35));
      return Workload(
        () => c['operation'] == 'KeyGen'
            ? service.generateKeyPair(a)
            : service.generateKeyPairFromSeed(algorithm: a, seed: seed),
        (o) async {
          final k = o as PqcKeyPair;
          final message = Uint8List.fromList('control'.codeUnits);
          final s = await service.sign(
            algorithm: a,
            message: message,
            secretKey: k.secretKey,
          );
          require(
            await service.verify(
              algorithm: a,
              message: message,
              signature: s,
              publicKey: k.publicKey,
            ),
          );
        },
        signatureBytes: info.signatureLength,
      );
    case 'Sign':
    case 'SignDeterministic':
      return Workload(
        () => service.sign(
          algorithm: a,
          message: message,
          secretKey: pair.secretKey,
          options: options,
        ),
        verifyOutput,
        signatureBytes: info.signatureLength,
      );
    case 'SignPrehashed':
      return Workload(
        () => service.signPrehashed(
          algorithm: a,
          digest: message,
          hash: HashAlgorithm.sha512,
          secretKey: pair.secretKey,
          options: options,
        ),
        verifyOutput,
        signatureBytes: info.signatureLength,
      );
    case 'Verify':
    case 'VerifyPrehashed':
      return Workload(
        () => prehash
            ? service.verifyPrehashed(
                algorithm: a,
                digest: message,
                hash: HashAlgorithm.sha512,
                signature: signature,
                publicKey: pair.publicKey,
                context: ctx,
              )
            : service.verify(
                algorithm: a,
                message: message,
                signature: signature,
                publicKey: pair.publicKey,
                context: ctx,
              ),
        (o) async => require(o as bool),
        signatureBytes: info.signatureLength,
      );
    case 'Roundtrip':
      return Workload(
        () async {
          final k = await service.generateKeyPair(a);
          final s = await service.sign(
            algorithm: a,
            message: message,
            secretKey: k.secretKey,
          );
          return service.verify(
            algorithm: a,
            message: message,
            signature: s,
            publicKey: k.publicKey,
          );
        },
        (o) async => require(o as bool),
        signatureBytes: info.signatureLength,
      );
  }
  throw ArgumentError('Unknown signature operation');
}

Future<Workload> hybridCase(Map<String, dynamic> c) async {
  final a = hybrids[c['algorithm']]!;
  final pair = await QuantumCrypto.hybrid.generateKeyPair(a);
  Future<HybridEncapsulationResult> encapsulate(HybridKeyPair k) =>
      QuantumCrypto.hybrid.encapsulate(
        algorithm: a,
        mlKemPublicKey: k.mlKemPublicKey,
        x25519PublicKey: k.x25519PublicKey,
      );
  Future<Uint8List> decapsulate(HybridKeyPair k, HybridEncapsulationResult e) =>
      QuantumCrypto.hybrid.decapsulate(
        algorithm: a,
        mlKemCiphertext: e.mlKemCiphertext,
        x25519EphemeralPk: e.x25519EphemeralPk,
        mlKemPublicKey: k.mlKemPublicKey,
        x25519PublicKey: k.x25519PublicKey,
        mlKemSecretKey: k.mlKemSecretKey,
        x25519SecretKey: k.x25519SecretKey,
      );
  final enc = await encapsulate(pair);
  switch (c['operation']) {
    case 'KeyGen':
      return Workload(() => QuantumCrypto.hybrid.generateKeyPair(a), (o) async {
        final k = o as HybridKeyPair;
        final e = await encapsulate(k);
        require(same(await decapsulate(k, e), e.sharedSecret));
      });
    case 'Encapsulate':
      return Workload(() => encapsulate(pair), (o) async {
        final e = o as HybridEncapsulationResult;
        require(same(await decapsulate(pair, e), e.sharedSecret));
      });
    case 'Decapsulate':
      return Workload(
        () => decapsulate(pair, enc),
        bytesCheck(enc.sharedSecret),
      );
    case 'Roundtrip':
      return Workload(
        () async {
          final k = await QuantumCrypto.hybrid.generateKeyPair(a);
          final e = await encapsulate(k);
          return (await decapsulate(k, e), e.sharedSecret);
        },
        (o) async {
          final p = o as (Uint8List, Uint8List);
          require(same(p.$1, p.$2));
        },
      );
  }
  throw ArgumentError('Unknown hybrid operation');
}

Future<Workload> cipherCase(Map<String, dynamic> c) async {
  final a = aeads[c['algorithm']]!;
  final key = await QuantumCrypto.seed.generateSeed();
  final input = payload(c['size'] as int);
  final stream = c['family'] == 'stream';
  Future<Uint8List> encrypt() => stream
      ? QuantumCrypto.streaming.streamEncrypt(
          algorithm: a,
          key: key,
          plaintext: input,
          chunkSize: c['chunk'] as int,
        )
      : QuantumCrypto.aead.encrypt(
          algorithm: a,
          key: key,
          plaintext: input,
          associatedData: context,
        );
  Future<Uint8List> decrypt(Uint8List wire) => stream
      ? QuantumCrypto.streaming.streamDecrypt(key: key, encryptedData: wire)
      : QuantumCrypto.aead.decrypt(
          algorithm: a,
          key: key,
          ciphertextWithNonce: wire,
          associatedData: context,
        );
  final wire = await encrypt();
  return c['operation'] == 'Encrypt'
      ? Workload(
          encrypt,
          (o) async => require(same(await decrypt(o as Uint8List), input)),
        )
      : Workload(() => decrypt(wire), bytesCheck(input));
}

Future<Workload> seedCase(Map<String, dynamic> c) async {
  if (c['operation'] == 'Generate') {
    return Workload(
      QuantumCrypto.seed.generateSeed,
      (o) async => require((o as Uint8List).length == 32),
    );
  }
  if (c['operation'] == 'DeriveBytes') {
    final seed = Uint8List.fromList(List.filled(32, 0x35));
    return Workload(
      () => QuantumCrypto.seed.deriveKey(
        seed: seed,
        purpose: 'research-benchmark',
        keyIndex: 0,
        outputLength: 32,
      ),
      (o) async => require((o as Uint8List).length == 32),
    );
  }
  final master = await QuantumCrypto.nativeKeys.importKey(
    algorithm: NativeKeyAlgorithm.seed,
    secretKey: Uint8List.fromList(List.filled(32, 0x35)),
  );
  return Workload(
    () => master.deriveKeyPair(
      algorithm: natives[c['algorithm']]!,
      context: context,
      keyIndex: 0,
    ),
    (o) async => require((await (o as NativeKey).publicKey()).isNotEmpty),
    close: master.dispose,
  );
}

Future<Workload> nativeCase(Map<String, dynamic> c) async {
  final key = await QuantumCrypto.nativeKeys.generate(
    algorithm: natives[c['algorithm']]!,
  );
  final input = payload(c['size'] as int);
  if ((c['operation'] as String).startsWith('Sign')) {
    final a = dsas[c['algorithm']]!;
    final public = await key.publicKey();
    final prehash = c['operation'] == 'SignPrehashed';
    final message = prehash
        ? await QuantumCrypto.hash.digest(HashAlgorithm.sha512, input)
        : input;
    final ctx = c['operation'] == 'Sign' ? Uint8List(0) : context;
    final options = SignatureOptions(
      context: ctx,
      randomness: c['operation'] == 'SignDeterministic'
          ? SignatureRandomness.deterministic
          : SignatureRandomness.randomized,
    );
    final info = await QuantumCrypto.dsa.metadata(a);
    return Workload(
      () => prehash
          ? key.signPrehashed(
              message,
              hash: HashAlgorithm.sha512,
              options: options,
            )
          : key.sign(message, options: options),
      (o) async => require(
        prehash
            ? await QuantumCrypto.dsa.verifyPrehashed(
                algorithm: a,
                digest: message,
                hash: HashAlgorithm.sha512,
                signature: o as Uint8List,
                publicKey: public,
                context: ctx,
              )
            : await QuantumCrypto.dsa.verify(
                algorithm: a,
                message: message,
                signature: o as Uint8List,
                publicKey: public,
                context: ctx,
              ),
      ),
      signatureBytes: info.signatureLength,
      close: key.dispose,
    );
  }
  final wire = await key.encrypt(input, associatedData: context);
  return c['operation'] == 'Encrypt'
      ? Workload(
          () => key.encrypt(input, associatedData: context),
          (o) async => require(
            same(
              await key.decrypt(o as Uint8List, associatedData: context),
              input,
            ),
          ),
          close: key.dispose,
        )
      : Workload(
          () => key.decrypt(wire, associatedData: context),
          bytesCheck(input),
          close: key.dispose,
        );
}

Future<Workload> messagingCase(Map<String, dynamic> c) async {
  final sender = await QuantumCrypto.dsa.generateKeyPair(DsaAlgorithm.mlDsa65);
  final recipient = await QuantumCrypto.hybrid.generateKeyPair(
    HybridKemAlgorithm.mlKem768X25519,
  );
  final input = payload(c['size'] as int);
  final ste = c['algorithm'] == 'Sign-then-Encrypt-v3';
  Future<Object> protect() async => ste
      ? QuantumCrypto.messaging.signAndEncrypt(
          message: input,
          senderDsaSecretKey: sender.secretKey,
          senderDsaPublicKey: sender.publicKey,
          recipientMlKemPublicKey: recipient.mlKemPublicKey,
          recipientX25519PublicKey: recipient.x25519PublicKey,
          associatedData: context,
          aeadAlgorithm: AeadAlgorithm.xChaCha20Poly1305,
        )
      : QuantumCrypto.messaging.encryptAndSign(
          message: input,
          senderDsaSecretKey: sender.secretKey,
          senderDsaPublicKey: sender.publicKey,
          recipientMlKemPublicKey: recipient.mlKemPublicKey,
          recipientX25519PublicKey: recipient.x25519PublicKey,
          associatedData: context,
          aeadAlgorithm: AeadAlgorithm.xChaCha20Poly1305,
        );
  Future<Uint8List> open(Object package) => ste
      ? QuantumCrypto.messaging.decryptAndVerify(
          package: package as SecurePackage,
          recipientMlKemSecretKey: recipient.mlKemSecretKey,
          recipientX25519SecretKey: recipient.x25519SecretKey,
          recipientMlKemPublicKey: recipient.mlKemPublicKey,
          recipientX25519PublicKey: recipient.x25519PublicKey,
          senderDsaPublicKey: sender.publicKey,
          associatedData: context,
        )
      : QuantumCrypto.messaging.verifyAndDecrypt(
          package: package as EncryptThenSignPackage,
          recipientMlKemSecretKey: recipient.mlKemSecretKey,
          recipientX25519SecretKey: recipient.x25519SecretKey,
          recipientMlKemPublicKey: recipient.mlKemPublicKey,
          recipientX25519PublicKey: recipient.x25519PublicKey,
          senderDsaPublicKey: sender.publicKey,
          associatedData: context,
        );
  if (c['operation'] == 'Protect') {
    return Workload(protect, (o) async => require(same(await open(o), input)));
  }
  final package = await protect();
  return Workload(() => open(package), bytesCheck(input));
}
