import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:quantum_crypto/quantum_crypto.dart';

import 'package:quantum_crypto_example/main.dart' as example;

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized()
    ..framePolicy = LiveTestWidgetsFlutterBindingFramePolicy.fullyLive;
  testWidgets('0.1.0 native tour and UI responsiveness', (tester) async {
    final logs = <String>[];
    await example.runExample(writeLog: logs.add);
    expect(logs, contains('[CHECKS] 10/10 demonstrations passed.'));

    await tester.pumpWidget(const MaterialApp(home: _BusyIndicator()));
    final timings = <FrameTiming>[];
    void collect(List<FrameTiming> frames) => timings.addAll(frames);
    SchedulerBinding.instance.addTimingsCallback(collect);
    final key = await QuantumCrypto.nativeKeys.generateAead(
      algorithm: AeadAlgorithm.xChaCha20Poly1305,
    );
    final input = Uint8List(1024 * 1024);
    final samples = <int>[];
    try {
      // A live animated widget exercises scheduling while native work is pending.
      await tester.runAsync(() async {
        for (var i = 0; i < 55; i++) {
          final watch = Stopwatch()..start();
          final encrypted = await key.encrypt(input);
          final recovered = await key.decrypt(encrypted);
          watch.stop();
          expect(recovered, input);
          if (i >= 5) samples.add(watch.elapsedMicroseconds);
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
        await Future<void>.delayed(const Duration(milliseconds: 500));
      });
      samples.sort();
      expect(
        timings,
        isNotEmpty,
        reason: 'Frame measurement must run on a live renderer',
      );
      final frameTimes = timings.map((f) => f.totalSpan.inMicroseconds).toList()
        ..sort();
      final report = <String, Object>{
        'platform': Platform.operatingSystem,
        'os': Platform.operatingSystemVersion,
        'dart': Platform.version,
        'workload': 'native-handle XChaCha20-Poly1305 encrypt+decrypt, 1 MiB',
        'warmup': 5,
        'iterations': samples.length,
        'roundtrip_p50_us': samples[samples.length ~/ 2],
        'roundtrip_p95_us': samples[(samples.length * .95).floor()],
        'frames': frameTimes.length,
        'frame_total_p50_us': frameTimes[frameTimes.length ~/ 2],
        'frame_total_p95_us': frameTimes[(frameTimes.length * .95).floor()],
        'peak_rss_bytes': ProcessInfo.maxRss,
      };
      binding.reportData = report;
      // Captured in CI logs as well as the integration driver report.
      // ignore: avoid_print
      print('RELEASE_METRICS ${jsonEncode(report)}');
    } finally {
      SchedulerBinding.instance.removeTimingsCallback(collect);
      await key.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
    }
  });
}

class _BusyIndicator extends StatefulWidget {
  const _BusyIndicator();
  @override
  State<_BusyIndicator> createState() => _BusyIndicatorState();
}

class _BusyIndicatorState extends State<_BusyIndicator>
    with SingleTickerProviderStateMixin {
  late final AnimationController controller = AnimationController(
    vsync: this,
    duration: const Duration(seconds: 1),
  )..repeat();

  @override
  void dispose() {
    controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Center(
    child: RotationTransition(
      turns: controller,
      child: const Icon(Icons.lock, size: 48),
    ),
  );
}
