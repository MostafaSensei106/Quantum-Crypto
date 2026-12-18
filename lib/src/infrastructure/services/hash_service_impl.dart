// ignore_for_file: public_member_api_docs
import 'dart:typed_data';

import 'package:quantum_crypto/src/core/enums/hash_algorithm.dart';
import 'package:quantum_crypto/src/core/interfaces/hash_service.dart';

import '../../rust/api/hash_api.dart' as rust_api;
import 'api_conversions.dart';

/// Adapter between the Dart facade and generated Rust bindings.
final class HashServiceImpl implements HashService {
  /// Creates an internal instance of [HashServiceImpl].
  const HashServiceImpl();

  @override
  Future<Uint8List> digest(HashAlgorithm algorithm, Uint8List data) async {
    final result = await rust_api.hashData(
      algorithm: algorithm.rust,
      data: data,
    );
    return result;
  }
}
