import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:quantum_crypto/quantum_crypto.dart';
import 'package:quantum_crypto/src/rust/api/benchmark_api.dart' as api;

void main() {
  setUpAll(QuantumCrypto.init);
  test('sync and async boundary diagnostics preserve every payload', () async {
    api.boundaryNoopSync();
    await api.boundaryNoop();
    for (final size in [0, 1024, 65536, 1048576]) {
      final input = Uint8List.fromList(List.generate(size, (i) => i % 251));
      expect(api.boundaryEchoSync(input: input), orderedEquals(input));
      expect(await api.boundaryEcho(input: input), orderedEquals(input));
    }
  });
}
