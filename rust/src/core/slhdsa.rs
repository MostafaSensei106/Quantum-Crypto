//! Final-standard detached signatures. Public APIs use an empty FIPS context.
use crate::core::traits::{DsaKeyPair, DsaSecretKeyContainer, DsaStrategy};
use fips205::traits::{SerDes, Signer, Verifier};
use zeroize::Zeroizing;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaVariant {
    Sha2_128f,
    Sha2_192f,
    Sha2_256f,
}
pub struct SlhDsaStrategy {
    variant: SlhDsaVariant,
}
impl SlhDsaStrategy {
    pub fn new(variant: SlhDsaVariant) -> Self {
        Self { variant }
    }
}
impl DsaStrategy for SlhDsaStrategy {
    fn generate_keypair(&self) -> Result<DsaKeyPair, String> {
        match self.variant {
            SlhDsaVariant::Sha2_128f => {
                let (pk, sk) = fips205::slh_dsa_sha2_128f::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(DsaKeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: DsaSecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            SlhDsaVariant::Sha2_192f => {
                let (pk, sk) = fips205::slh_dsa_sha2_192f::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(DsaKeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: DsaSecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            SlhDsaVariant::Sha2_256f => {
                let (pk, sk) = fips205::slh_dsa_sha2_256f::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(DsaKeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: DsaSecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
        }
    }
    fn sign(&self, message: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, String> {
        crate::core::security::bounded(message.len(), crate::core::security::MAX_PLAINTEXT)?;
        match self.variant {
            SlhDsaVariant::Sha2_128f => {
                let sk = fips205::slh_dsa_sha2_128f::PrivateKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid secret key length")?,
                )?;
                Ok(sk.try_sign(message, &[], true)?.to_vec())
            }
            SlhDsaVariant::Sha2_192f => {
                let sk = fips205::slh_dsa_sha2_192f::PrivateKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid secret key length")?,
                )?;
                Ok(sk.try_sign(message, &[], true)?.to_vec())
            }
            SlhDsaVariant::Sha2_256f => {
                let sk = fips205::slh_dsa_sha2_256f::PrivateKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid secret key length")?,
                )?;
                Ok(sk.try_sign(message, &[], true)?.to_vec())
            }
        }
    }
    fn verify(&self, message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, String> {
        crate::core::security::bounded(message.len(), crate::core::security::MAX_PLAINTEXT)?;
        match self.variant {
            SlhDsaVariant::Sha2_128f => {
                let pk = fips205::slh_dsa_sha2_128f::PublicKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid public key length")?,
                )?;
                let signature = signature
                    .try_into()
                    .map_err(|_| "Invalid signature length")?;
                Ok(pk.verify(message, signature, &[]))
            }
            SlhDsaVariant::Sha2_192f => {
                let pk = fips205::slh_dsa_sha2_192f::PublicKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid public key length")?,
                )?;
                let signature = signature
                    .try_into()
                    .map_err(|_| "Invalid signature length")?;
                Ok(pk.verify(message, signature, &[]))
            }
            SlhDsaVariant::Sha2_256f => {
                let pk = fips205::slh_dsa_sha2_256f::PublicKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid public key length")?,
                )?;
                let signature = signature
                    .try_into()
                    .map_err(|_| "Invalid signature length")?;
                Ok(pk.verify(message, signature, &[]))
            }
        }
    }
}
impl SlhDsaVariant {
    #[must_use]
    pub fn fips_name(&self) -> &'static str {
        match self {
            Self::Sha2_128f => "SLH-DSA-SHA2-128f",
            Self::Sha2_192f => "SLH-DSA-SHA2-192f",
            Self::Sha2_256f => "SLH-DSA-SHA2-256f",
        }
    }
}
