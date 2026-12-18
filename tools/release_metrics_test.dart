import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:quantum_crypto/quantum_crypto.dart';

void main() {
  test('collect release FFI and native operation distributions', () async {
    await QuantumCrypto.init();
    final reports = <Map<String, Object>>[];
    Future<void> measure<T>(
      String label,
      int iterations,
      Future<T> Function() action, {
      void Function(T)? validate,
    }) async {
      for (var i = 0; i < 10; i++) {
        await action();
      }
      final samples = <int>[];
      for (var i = 0; i < iterations; i++) {
        final clock = Stopwatch()..start();
        final result = await action();
        clock.stop();
        samples.add(clock.elapsedMicroseconds);
        validate?.call(result);
      }
      samples.sort();
      reports.add({
        'operation': label,
        'iterations': iterations,
        'warmup': 10,
        'p50_us': samples[samples.length ~/ 2],
        'p95_us': samples[(samples.length * .95).floor()],
        'min_us': samples.first,
        'max_us': samples.last,
      });
    }

    await measure('metadata FFI + DTO roundtrip', 1000, () async {
      await QuantumCrypto.dsa.metadata(DsaAlgorithm.mlDsa65);
    });
    final signing = await QuantumCrypto.nativeKeys.generateDsa(
      algorithm: DsaAlgorithm.mlDsa65,
    );
    final aead = await QuantumCrypto.nativeKeys.generateAead(
      algorithm: AeadAlgorithm.xChaCha20Poly1305,
    );
    try {
      await measure('ML-DSA-65 native handle sign, 1 KiB', 100, () async {
        await signing.sign(Uint8List(1024));
      });
      for (final size in [1024, 1024 * 1024]) {
        final input = Uint8List(size);
        await measure(
          'XChaCha20-Poly1305 native handle encrypt + decrypt, $size bytes',
          100,
          () async {
            final wire = await aead.encrypt(input);
            return aead.decrypt(wire);
          },
          validate: (result) => expect(result, input),
        );
      }
      final native = await QuantumCrypto.benchmark.benchmarkDsa(
        algorithmName: 'ML-DSA-65',
        iterations: 100,
      );
      final report = <String, Object>{
        'platform': Platform.operatingSystem,
        'os': Platform.operatingSystemVersion,
        'dart': Platform.version,
        'peak_rss_bytes': ProcessInfo.maxRss,
        'ffi_distributions': reports,
        'native_benchmark': native
            .map(
              (r) => {
                'operation': r.operation,
                'avg_us': r.avgUs,
                'iterations': r.iterations,
              },
            )
            .toList(),
      };
      // ignore: avoid_print
      print('RELEASE_METRICS ${jsonEncode(report)}');
    } finally {
      await signing.dispose();
      await aead.dispose();
    }
  });
}
