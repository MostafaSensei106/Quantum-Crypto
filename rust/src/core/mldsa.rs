//! Final-standard detached signatures. Public APIs use an empty FIPS context.
use crate::core::traits::{DsaKeyPair, DsaSecretKeyContainer, DsaStrategy};
use fips204::traits::{SerDes, Signer, Verifier};
use zeroize::Zeroizing;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlDsaVariant {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}
pub struct MlDsaStrategy {
    variant: MlDsaVariant,
}
impl MlDsaStrategy {
    pub fn new(variant: MlDsaVariant) -> Self {
        Self { variant }
    }
}
impl DsaStrategy for MlDsaStrategy {
    fn generate_keypair(&self) -> Result<DsaKeyPair, String> {
        match self.variant {
            MlDsaVariant::MlDsa44 => {
                let (pk, sk) = fips204::ml_dsa_44::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(DsaKeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: DsaSecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            MlDsaVariant::MlDsa65 => {
                let (pk, sk) = fips204::ml_dsa_65::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(DsaKeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: DsaSecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            MlDsaVariant::MlDsa87 => {
                let (pk, sk) = fips204::ml_dsa_87::try_keygen()?;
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
            MlDsaVariant::MlDsa44 => {
                let sk = fips204::ml_dsa_44::PrivateKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid secret key length")?,
                )?;
                Ok(sk.try_sign(message, &[])?.to_vec())
            }
            MlDsaVariant::MlDsa65 => {
                let sk = fips204::ml_dsa_65::PrivateKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid secret key length")?,
                )?;
                Ok(sk.try_sign(message, &[])?.to_vec())
            }
            MlDsaVariant::MlDsa87 => {
                let sk = fips204::ml_dsa_87::PrivateKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid secret key length")?,
                )?;
                Ok(sk.try_sign(message, &[])?.to_vec())
            }
        }
    }
    fn verify(&self, message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, String> {
        crate::core::security::bounded(message.len(), crate::core::security::MAX_PLAINTEXT)?;
        match self.variant {
            MlDsaVariant::MlDsa44 => {
                let pk = fips204::ml_dsa_44::PublicKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid public key length")?,
                )?;
                let signature = signature
                    .try_into()
                    .map_err(|_| "Invalid signature length")?;
                Ok(pk.verify(message, signature, &[]))
            }
            MlDsaVariant::MlDsa65 => {
                let pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid public key length")?,
                )?;
                let signature = signature
                    .try_into()
                    .map_err(|_| "Invalid signature length")?;
                Ok(pk.verify(message, signature, &[]))
            }
            MlDsaVariant::MlDsa87 => {
                let pk = fips204::ml_dsa_87::PublicKey::try_from_bytes(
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
