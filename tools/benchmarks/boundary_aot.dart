import 'dart:convert';
import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:quantum_crypto/src/rust/api/benchmark_api.dart' as api;
import 'package:quantum_crypto/src/rust/frb_generated.dart';

bool equal(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

Future<void> main() async {
  final request =
      jsonDecode(await stdin.transform(utf8.decoder).join())
          as Map<String, dynamic>;
  await RustLib.init(
    externalLibrary: ExternalLibrary.open(
      Platform.environment['QC_BOUNDARY_LIBRARY']!,
    ),
  );
  final cases = (request['cases'] as List).cast<Map<String, dynamic>>();
  final sync = cases.first['mode'] == 'sync';
  final layer = sync ? 'dart_aot_sync' : 'dart_aot_async';
  final frequency = Stopwatch().frequency;
  int ns(Stopwatch timer) => (timer.elapsedTicks * 1e9 / frequency).round();
  final floor = List.generate(10000, (_) {
    final timer = Stopwatch()..start();
    timer.stop();
    return ns(timer);
  });
  stdout.writeln(
    jsonEncode({
      'event': 'worker_start',
      'layer': layer,
      'pid': pid,
      'timer_frequency_hz': frequency,
      'timer_floor_ns': floor,
    }),
  );
  for (final c in cases) {
    final input = Uint8List.fromList(
      List.generate(c['size'] as int, (i) => (131 * i + 17) % 256),
    );
    final noop = c['operation'] == 'Noop';
    if (!noop && c['operation'] != 'Echo') {
      throw ArgumentError('Unknown operation');
    }
    Object? runSync() {
      if (noop) {
        api.boundaryNoopSync();
        return null;
      }
      return api.boundaryEchoSync(input: input);
    }

    Future<dynamic> runAsync() =>
        noop ? api.boundaryNoop() : api.boundaryEcho(input: input);
    bool valid(Object? value) =>
        noop ? value == null : value is Uint8List && equal(value, input);
    if (!valid(sync ? runSync() : await runAsync())) {
      throw StateError('Control failed');
    }
    for (var i = 0; i < (c['warmups'] as int); i++) {
      if (sync) {
        runSync();
      } else {
        await runAsync();
      }
    }
    stdout.writeln(jsonEncode({'event': 'case_start', 'case_id': c['id']}));
    await stdout.flush();
    final samples = <int>[];
    Object? previous;
    for (var i = 0; i < (c['samples'] as int); i++) {
      final timer = Stopwatch()..start();
      final value = sync ? runSync() : await runAsync();
      timer.stop();
      samples.add(ns(timer));
      previous = value;
    }
    if (!valid(previous)) {
      throw StateError('Output validation failed');
    }
    final batches = <Map<String, dynamic>>[];
    if (request['phase'] == 'measure') {
      for (var batch = 0; batch < 3; batch++) {
        var operations = 0;
        final timer = Stopwatch()..start();
        while (operations < 1000000 && timer.elapsedMicroseconds < 100000) {
          if (sync) {
            runSync();
          } else {
            await runAsync();
          }
          operations++;
        }
        timer.stop();
        final elapsed = ns(timer);
        batches.add({
          'operations': operations,
          'elapsed_ns': elapsed,
          'cap_reached': operations == 1000000,
          'target_met': elapsed >= 100000000,
        });
      }
    }
    stdout.writeln(
      jsonEncode({
        'case_id': c['id'],
        'layer': layer,
        'phase': request['phase'],
        'trial': request['trial'],
        'pid': pid,
        'samples_ns': samples,
        'warmups': c['warmups'],
        'batches': batches,
        'signature_bytes': 0,
      }),
    );
  }
}
