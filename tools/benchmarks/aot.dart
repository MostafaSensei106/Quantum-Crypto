import 'dart:convert';
import 'dart:io';
import 'package:quantum_crypto/quantum_crypto.dart';
import 'aot_workloads.dart';

Future<void> main() async {
  final request =
      jsonDecode(await stdin.transform(utf8.decoder).join())
          as Map<String, dynamic>;
  await QuantumCrypto.init();
  final timerFrequency = Stopwatch().frequency;
  final floor = List.generate(10000, (_) {
    final t = Stopwatch()..start();
    t.stop();
    return (t.elapsedTicks * 1e9 / timerFrequency).round();
  });
  stdout.writeln(
    jsonEncode({
      'event': 'worker_start',
      'layer': 'dart_aot',
      'phase': request['phase'],
      'trial': request['trial'],
      'pid': pid,
      'timer_frequency_hz': timerFrequency,
      'timer_floor_ns': floor,
    }),
  );
  for (final raw in request['cases'] as List) {
    final c = raw as Map<String, dynamic>;
    final work = await prepare(c);
    try {
      final control = await work.run();
      await work.check(control);
      await cleanup(control);
      if (request['phase'] == 'memory') {
        for (var i = 0; i < 10; i++) {
          await cleanup(await work.run());
        }
        stdout.writeln(
          jsonEncode({
            'case_id': c['id'],
            'layer': 'dart_aot',
            'trial': request['trial'],
            'phase': 'memory',
            'peak_rss_bytes': ProcessInfo.maxRss,
          }),
        );
        continue;
      }
      for (var i = 0; i < (c['warmups'] as int); i++) {
        await cleanup(await work.run());
      }
      final samples = <int>[];
      Object? last;
      for (var i = 0; i < (c['samples'] as int); i++) {
        final clock = Stopwatch()..start();
        final value = await work.run();
        clock.stop();
        samples.add((clock.elapsedTicks * 1e9 / timerFrequency).round());
        if (last != null) await cleanup(last);
        last = value;
      }
      if (last != null) {
        await work.check(last);
        await cleanup(last);
      }
      final batches = <Map<String, int>>[];
      if (request['phase'] == 'measure') {
        final mean = samples.reduce((a, b) => a + b) / samples.length;
        final n = (100000000 / mean).ceil().clamp(1, 5000);
        for (var batch = 0; batch < 3; batch++) {
          final clock = Stopwatch()..start();
          for (var i = 0; i < n; i++) {
            await cleanup(await work.run());
          }
          clock.stop();
          batches.add({
            'operations': n,
            'elapsed_ns': (clock.elapsedTicks * 1e9 / timerFrequency).round(),
          });
        }
      }
      stdout.writeln(
        jsonEncode({
          'case_id': c['id'],
          'layer': 'dart_aot',
          'trial': request['trial'],
          'phase': request['phase'],
          'samples_ns': samples,
          'batches': batches,
          'warmups': c['warmups'],
          'signature_bytes': work.signatureBytes,
          'pid': pid,
        }),
      );
    } finally {
      await work.close?.call();
    }
  }
}
