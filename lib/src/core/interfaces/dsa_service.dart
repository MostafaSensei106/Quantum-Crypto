import '../enums/dsa_algorithm.dart';
import 'signature_service.dart';

/// Standard ML-DSA (FIPS 204) signature operations.
abstract interface class DsaService implements SignatureService<DsaAlgorithm> {}
