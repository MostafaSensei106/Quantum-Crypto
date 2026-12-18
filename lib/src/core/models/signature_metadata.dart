// ignore_for_file: public_member_api_docs
/// Canonical encoding sizes and the underlying signature parameter set.
final class SignatureMetadata {
  final String name;
  final int publicKeyLength;
  final int secretKeyLength;
  final int signatureLength;
  final int seedLength;
  final int securityCategory;
  const SignatureMetadata(
      {required this.name,
      required this.publicKeyLength,
      required this.secretKeyLength,
      required this.signatureLength,
      required this.seedLength,
      required this.securityCategory});
}
