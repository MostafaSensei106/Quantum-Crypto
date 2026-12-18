//! Shared signature options, metadata and independent capability traits.
use crate::core::{
    hash::HashAlgorithm,
    traits::{DsaKeyPair, DsaStrategy},
};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignatureRandomness {
    #[default]
    Randomized,
    Deterministic,
}
#[derive(Clone, Copy, Default)]
pub struct SignatureOptions<'a> {
    pub context: &'a [u8],
    pub randomness: SignatureRandomness,
}
impl SignatureOptions<'_> {
    pub fn validate(&self) -> Result<(), String> {
        if self.context.len() > 255 {
            return Err("Signature context exceeds 255 bytes".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug)]
pub struct SignatureMetadata {
    pub name: &'static str,
    pub public_key_len: usize,
    pub secret_key_len: usize,
    pub signature_len: usize,
    pub seed_len: usize,
    pub security_category: u8,
}
pub trait ContextualSignature: Send + Sync {
    fn sign_with_options(
        &self,
        message: &[u8],
        secret_key: &[u8],
        options: SignatureOptions<'_>,
    ) -> Result<Vec<u8>, String>;
    fn verify_with_context(
        &self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
        context: &[u8],
    ) -> Result<bool, String>;
    fn public_key_from_secret(&self, secret_key: &[u8]) -> Result<Vec<u8>, String>;
    fn metadata(&self) -> SignatureMetadata;
}
pub trait PrehashedSignature: Send + Sync {
    fn sign_prehashed(
        &self,
        digest: &[u8],
        hash: HashAlgorithm,
        secret_key: &[u8],
        options: SignatureOptions<'_>,
    ) -> Result<Vec<u8>, String>;
    fn verify_prehashed(
        &self,
        digest: &[u8],
        hash: HashAlgorithm,
        signature: &[u8],
        public_key: &[u8],
        context: &[u8],
    ) -> Result<bool, String>;
}
pub trait SeededSignature: Send + Sync {
    fn generate_from_seed(&self, seed: &[u8]) -> Result<DsaKeyPair, String>;
}
pub trait SignatureStrategy:
    DsaStrategy + ContextualSignature + PrehashedSignature + SeededSignature
{
}
impl<T: DsaStrategy + ContextualSignature + PrehashedSignature + SeededSignature> SignatureStrategy
    for T
{
}
pub fn validate_digest(digest: &[u8], hash: HashAlgorithm) -> Result<(), String> {
    if digest.len() != hash.digest_len() {
        return Err(format!("Digest must be {} bytes", hash.digest_len()));
    }
    Ok(())
}
