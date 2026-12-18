//! One-shot cryptographic hash API  FFI boundary.
//!
//! SHA-2 and SHA-3 digests for content addressing, key commitment, and
//! transcript hashing around the PQC primitives.

use crate::core::hash::{digest, HashAlgorithm};

/// Digest algorithm selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetHashAlgorithm {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_512,
    Sha224,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_384,
    Shake128,
    Shake256,
}
impl From<TargetHashAlgorithm> for HashAlgorithm {
    fn from(value: TargetHashAlgorithm) -> Self {
        match value {
            TargetHashAlgorithm::Sha256 => Self::Sha256,
            TargetHashAlgorithm::Sha384 => Self::Sha384,
            TargetHashAlgorithm::Sha512 => Self::Sha512,
            TargetHashAlgorithm::Sha3_256 => Self::Sha3_256,
            TargetHashAlgorithm::Sha3_512 => Self::Sha3_512,
            TargetHashAlgorithm::Sha224 => Self::Sha224,
            TargetHashAlgorithm::Sha512_224 => Self::Sha512_224,
            TargetHashAlgorithm::Sha512_256 => Self::Sha512_256,
            TargetHashAlgorithm::Sha3_224 => Self::Sha3_224,
            TargetHashAlgorithm::Sha3_384 => Self::Sha3_384,
            TargetHashAlgorithm::Shake128 => Self::Shake128,
            TargetHashAlgorithm::Shake256 => Self::Shake256,
        }
    }
}

/// Compute the digest of `data` with `algorithm`.
pub fn hash_data(algorithm: TargetHashAlgorithm, data: Vec<u8>) -> Result<Vec<u8>, String> {
    crate::core::security::bounded(data.len(), crate::core::security::MAX_PLAINTEXT)?;
    Ok(digest(algorithm.into(), &data))
}
