//! ML-DSA (FIPS 204) digital-signature API  FFI boundary.
//!
//! Signatures are detached fixed-size FIPS 204 encodings with an empty context.

use crate::core::traits::DsaKeyPair;
use crate::factory::dsa_factory::{DsaAlgorithm, DsaFactory};

/// ML-DSA parameter set (FIPS 204).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetDsaAlgorithm {
    /// ML-DSA-44  NIST security level 2.
    MlDsa44,
    /// ML-DSA-65  NIST security level 3 (recommended default).
    MlDsa65,
    /// ML-DSA-87  NIST security level 5.
    MlDsa87,
}

impl From<TargetDsaAlgorithm> for DsaAlgorithm {
    fn from(target: TargetDsaAlgorithm) -> Self {
        match target {
            TargetDsaAlgorithm::MlDsa44 => Self::MlDsa44,
            TargetDsaAlgorithm::MlDsa65 => Self::MlDsa65,
            TargetDsaAlgorithm::MlDsa87 => Self::MlDsa87,
        }
    }
}

/// FFI-safe signature key pair: raw public bytes + raw secret bytes.
pub struct DsaKeyPairDto {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl From<DsaKeyPair> for DsaKeyPairDto {
    fn from(keypair: DsaKeyPair) -> Self {
        Self {
            public_key: keypair.public_key,
            secret_key: keypair.secret_key.into_bytes(),
        }
    }
}

/// Generate an ML-DSA key pair for `algorithm`.
pub fn generate_dsa_keypair(algorithm: TargetDsaAlgorithm) -> Result<DsaKeyPairDto, String> {
    DsaFactory::create_strategy(algorithm.into())
        .generate_keypair()
        .map(DsaKeyPairDto::from)
}

/// Sign `message` with `secret_key`; returns detached signature bytes.
pub fn dsa_sign(
    algorithm: TargetDsaAlgorithm,
    message: Vec<u8>,
    secret_key: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let secret_key = zeroize::Zeroizing::new(secret_key);
    DsaFactory::create_strategy(algorithm.into()).sign(&message, &secret_key)
}

/// Verify a detached `signature` over `message` with `public_key`.
/// Returns `Ok(false)`  not an error  when the signature is invalid.
pub fn dsa_verify(
    algorithm: TargetDsaAlgorithm,
    message: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
) -> Result<bool, String> {
    DsaFactory::create_strategy(algorithm.into()).verify(&message, &signature, &public_key)
}

use crate::api::{
    hash_api::TargetHashAlgorithm,
    signature_api::{SignatureMetadataDto, TargetSignatureRandomness},
};
use crate::core::signatures::SignatureOptions;

/// Describe the canonical algorithm encodings.
pub fn dsa_metadata(algorithm: TargetDsaAlgorithm) -> SignatureMetadataDto {
    DsaFactory::create_strategy(algorithm.into())
        .metadata()
        .into()
}
/// Reproduce a key pair from the canonical algorithm seed.
pub fn dsa_keypair_from_seed(
    algorithm: TargetDsaAlgorithm,
    seed: Vec<u8>,
) -> Result<DsaKeyPairDto, String> {
    let seed = zeroize::Zeroizing::new(seed);
    DsaFactory::create_strategy(algorithm.into())
        .generate_from_seed(&seed)
        .map(DsaKeyPairDto::from)
}
/// Recover the public key from a serialized signing key.
pub fn dsa_public_key(
    algorithm: TargetDsaAlgorithm,
    secret_key: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let secret = zeroize::Zeroizing::new(secret_key);
    DsaFactory::create_strategy(algorithm.into()).public_key_from_secret(&secret)
}
/// Detached signature with an explicit FIPS context and randomness policy.
pub fn dsa_sign_with_options(
    algorithm: TargetDsaAlgorithm,
    message: Vec<u8>,
    secret_key: Vec<u8>,
    context: Vec<u8>,
    randomness: TargetSignatureRandomness,
) -> Result<Vec<u8>, String> {
    let secret = zeroize::Zeroizing::new(secret_key);
    DsaFactory::create_strategy(algorithm.into()).sign_with_options(
        &message,
        &secret,
        SignatureOptions {
            context: &context,
            randomness: randomness.into(),
        },
    )
}
/// Verify a detached signature in the supplied FIPS context.
pub fn dsa_verify_with_context(
    algorithm: TargetDsaAlgorithm,
    message: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
    context: Vec<u8>,
) -> Result<bool, String> {
    DsaFactory::create_strategy(algorithm.into()).verify_with_context(
        &message,
        &signature,
        &public_key,
        &context,
    )
}
/// Sign a precomputed digest; this function does not hash the input again.
pub fn dsa_sign_prehashed(
    algorithm: TargetDsaAlgorithm,
    digest: Vec<u8>,
    hash: TargetHashAlgorithm,
    secret_key: Vec<u8>,
    context: Vec<u8>,
    randomness: TargetSignatureRandomness,
) -> Result<Vec<u8>, String> {
    let secret = zeroize::Zeroizing::new(secret_key);
    DsaFactory::create_strategy(algorithm.into()).sign_prehashed(
        &digest,
        hash.into(),
        &secret,
        SignatureOptions {
            context: &context,
            randomness: randomness.into(),
        },
    )
}
/// Verify a HashML-DSA or HashSLH-DSA signature over a precomputed digest.
pub fn dsa_verify_prehashed(
    algorithm: TargetDsaAlgorithm,
    digest: Vec<u8>,
    hash: TargetHashAlgorithm,
    signature: Vec<u8>,
    public_key: Vec<u8>,
    context: Vec<u8>,
) -> Result<bool, String> {
    DsaFactory::create_strategy(algorithm.into()).verify_prehashed(
        &digest,
        hash.into(),
        &signature,
        &public_key,
        &context,
    )
}
