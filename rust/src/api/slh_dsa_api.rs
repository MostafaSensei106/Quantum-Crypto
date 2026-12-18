//! SLH-DSA (FIPS 205) stateless hash-based signatures  FFI boundary.
//!
//! SLH-DSA signatures are **detached**: [`slh_dsa_sign`]
//! returns the raw signature bytes only, and [`slh_dsa_verify`] expects
//! exactly those bytes alongside the original message.
//!
//! Trade-off vs ML-DSA: larger signatures (17–49 KB) and slower signing,
//! but security rests solely on hash-function strength  no lattice
//! assumptions. All SHA-2/SHAKE fast and small parameter sets are
//! exposed; see [`SlhDsaVariant`](crate::core::slhdsa::SlhDsaVariant).

use crate::core::slhdsa::{SlhDsaStrategy, SlhDsaVariant};
use crate::core::traits::{DsaKeyPair, DsaStrategy};

/// SLH-DSA SHA-2 fast parameter sets (FIPS 205).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetSlhDsaAlgorithm {
    SlhDsaSha2_128f,
    SlhDsaSha2_192f,
    SlhDsaSha2_256f,
    SlhDsaSha2_128s,
    SlhDsaSha2_192s,
    SlhDsaSha2_256s,
    SlhDsaShake128f,
    SlhDsaShake128s,
    SlhDsaShake192f,
    SlhDsaShake192s,
    SlhDsaShake256f,
    SlhDsaShake256s,
}

/// FFI-safe SLH-DSA key pair: raw public bytes + raw secret bytes.
pub struct SlhDsaKeyPairDto {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

impl From<TargetSlhDsaAlgorithm> for SlhDsaVariant {
    fn from(value: TargetSlhDsaAlgorithm) -> Self {
        match value {
            TargetSlhDsaAlgorithm::SlhDsaSha2_128f => Self::Sha2_128f,
            TargetSlhDsaAlgorithm::SlhDsaSha2_192f => Self::Sha2_192f,
            TargetSlhDsaAlgorithm::SlhDsaSha2_256f => Self::Sha2_256f,
            TargetSlhDsaAlgorithm::SlhDsaSha2_128s => Self::Sha2_128s,
            TargetSlhDsaAlgorithm::SlhDsaSha2_192s => Self::Sha2_192s,
            TargetSlhDsaAlgorithm::SlhDsaSha2_256s => Self::Sha2_256s,
            TargetSlhDsaAlgorithm::SlhDsaShake128f => Self::Shake128f,
            TargetSlhDsaAlgorithm::SlhDsaShake128s => Self::Shake128s,
            TargetSlhDsaAlgorithm::SlhDsaShake192f => Self::Shake192f,
            TargetSlhDsaAlgorithm::SlhDsaShake192s => Self::Shake192s,
            TargetSlhDsaAlgorithm::SlhDsaShake256f => Self::Shake256f,
            TargetSlhDsaAlgorithm::SlhDsaShake256s => Self::Shake256s,
        }
    }
}

impl From<DsaKeyPair> for SlhDsaKeyPairDto {
    fn from(keypair: DsaKeyPair) -> Self {
        Self {
            public_key: keypair.public_key,
            secret_key: keypair.secret_key.into_bytes(),
        }
    }
}

fn strategy(algorithm: TargetSlhDsaAlgorithm) -> SlhDsaStrategy {
    SlhDsaStrategy::new(algorithm.into())
}

/// Generate an SLH-DSA key pair for `algorithm`.
pub fn generate_slh_dsa_keypair(
    algorithm: TargetSlhDsaAlgorithm,
) -> Result<SlhDsaKeyPairDto, String> {
    strategy(algorithm)
        .generate_keypair()
        .map(SlhDsaKeyPairDto::from)
}

/// Sign `message`; returns detached signature bytes (message NOT included).
pub fn slh_dsa_sign(
    algorithm: TargetSlhDsaAlgorithm,
    message: Vec<u8>,
    secret_key: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let secret_key = zeroize::Zeroizing::new(secret_key);
    strategy(algorithm).sign(&message, &secret_key)
}

/// Verify a detached `signature` over `message`.
/// Returns `Ok(false)`  not an error  when the signature is invalid.
pub fn slh_dsa_verify(
    algorithm: TargetSlhDsaAlgorithm,
    message: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
) -> Result<bool, String> {
    strategy(algorithm).verify(&message, &signature, &public_key)
}

use crate::api::{
    hash_api::TargetHashAlgorithm,
    signature_api::{SignatureMetadataDto, TargetSignatureRandomness},
};
use crate::core::signatures::{
    ContextualSignature, PrehashedSignature, SeededSignature, SignatureOptions,
};

/// Describe the canonical algorithm encodings.
pub fn slh_dsa_metadata(algorithm: TargetSlhDsaAlgorithm) -> SignatureMetadataDto {
    strategy(algorithm).metadata().into()
}
/// Reproduce a key pair from the canonical algorithm seed.
pub fn slh_dsa_keypair_from_seed(
    algorithm: TargetSlhDsaAlgorithm,
    seed: Vec<u8>,
) -> Result<SlhDsaKeyPairDto, String> {
    let seed = zeroize::Zeroizing::new(seed);
    strategy(algorithm)
        .generate_from_seed(&seed)
        .map(SlhDsaKeyPairDto::from)
}
/// Recover the public key from a serialized signing key.
pub fn slh_dsa_public_key(
    algorithm: TargetSlhDsaAlgorithm,
    secret_key: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let secret = zeroize::Zeroizing::new(secret_key);
    strategy(algorithm).public_key_from_secret(&secret)
}
/// Detached signature with an explicit FIPS context and randomness policy.
pub fn slh_dsa_sign_with_options(
    algorithm: TargetSlhDsaAlgorithm,
    message: Vec<u8>,
    secret_key: Vec<u8>,
    context: Vec<u8>,
    randomness: TargetSignatureRandomness,
) -> Result<Vec<u8>, String> {
    let secret = zeroize::Zeroizing::new(secret_key);
    strategy(algorithm).sign_with_options(
        &message,
        &secret,
        SignatureOptions {
            context: &context,
            randomness: randomness.into(),
        },
    )
}
/// Verify a detached signature in the supplied FIPS context.
pub fn slh_dsa_verify_with_context(
    algorithm: TargetSlhDsaAlgorithm,
    message: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
    context: Vec<u8>,
) -> Result<bool, String> {
    strategy(algorithm).verify_with_context(&message, &signature, &public_key, &context)
}
/// Sign a precomputed digest; this function does not hash the input again.
pub fn slh_dsa_sign_prehashed(
    algorithm: TargetSlhDsaAlgorithm,
    digest: Vec<u8>,
    hash: TargetHashAlgorithm,
    secret_key: Vec<u8>,
    context: Vec<u8>,
    randomness: TargetSignatureRandomness,
) -> Result<Vec<u8>, String> {
    let secret = zeroize::Zeroizing::new(secret_key);
    strategy(algorithm).sign_prehashed(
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
pub fn slh_dsa_verify_prehashed(
    algorithm: TargetSlhDsaAlgorithm,
    digest: Vec<u8>,
    hash: TargetHashAlgorithm,
    signature: Vec<u8>,
    public_key: Vec<u8>,
    context: Vec<u8>,
) -> Result<bool, String> {
    strategy(algorithm).verify_prehashed(&digest, hash.into(), &signature, &public_key, &context)
}
