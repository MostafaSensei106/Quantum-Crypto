import 'dart:typed_data';

/// Randomness policy for standard ML-DSA and SLH-DSA signatures.
enum SignatureRandomness {
  /// Mix OS randomness into each signature (default).
  randomized,

  /// Use the standard deterministic signing mode.
  deterministic,
}

/// Immutable FIPS signature context and randomness policy.
final class SignatureOptions {
  /// Domain separation context, at most 255 bytes.
  final Uint8List context;

  /// How signing obtains its optional randomization.
  final SignatureRandomness randomness;

  /// Creates options; omitted context is the empty FIPS context.
  SignatureOptions({
    Uint8List? context,
    this.randomness = SignatureRandomness.randomized,
  }) : context = Uint8List.fromList(
         context ?? Uint8List(0),
       ).asUnmodifiableView() {
    if (this.context.length > 255) {
      throw ArgumentError.value(
        this.context.length,
        'context',
        'Must be at most 255 bytes',
      );
    }
  }
}
