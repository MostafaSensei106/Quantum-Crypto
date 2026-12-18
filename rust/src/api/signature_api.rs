//! Common signature options and algorithm metadata at the bridge boundary.
use crate::core::signatures::{SignatureMetadata, SignatureRandomness};
#[derive(Clone, Copy, Debug)]
pub enum TargetSignatureRandomness {
    Randomized,
    Deterministic,
}
impl From<TargetSignatureRandomness> for SignatureRandomness {
    fn from(value: TargetSignatureRandomness) -> Self {
        match value {
            TargetSignatureRandomness::Randomized => Self::Randomized,
            TargetSignatureRandomness::Deterministic => Self::Deterministic,
        }
    }
}
pub struct SignatureMetadataDto {
    pub name: String,
    pub public_key_length: u32,
    pub secret_key_length: u32,
    pub signature_length: u32,
    pub seed_length: u32,
    pub security_category: u8,
}
impl From<SignatureMetadata> for SignatureMetadataDto {
    fn from(value: SignatureMetadata) -> Self {
        Self {
            name: value.name.into(),
            public_key_length: value.public_key_len as u32,
            secret_key_length: value.secret_key_len as u32,
            signature_length: value.signature_len as u32,
            seed_length: value.seed_len as u32,
            security_category: value.security_category,
        }
    }
}
