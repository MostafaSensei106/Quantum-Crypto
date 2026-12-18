import '../enums/slh_dsa_algorithm.dart';
import 'signature_service.dart';

/// Standard SLH-DSA (FIPS 205) signature operations.
abstract interface class SlhDsaService
    implements SignatureService<SlhDsaAlgorithm> {}
