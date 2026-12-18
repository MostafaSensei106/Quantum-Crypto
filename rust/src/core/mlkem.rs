//! ML-KEM adapters using the final FIPS 203 encoding and fallible OS randomness.
use crate::core::traits::{EncapsulationResult, KemStrategy, KeyPair, SecretKeyContainer};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use zeroize::Zeroizing;

pub enum MlKemVariant {
    MlKem512,
    MlKem768,
    MlKem1024,
}
pub struct MlKemStrategy {
    variant: MlKemVariant,
}
impl MlKemStrategy {
    pub fn new(variant: MlKemVariant) -> Self {
        Self { variant }
    }
    fn rank(&self) -> usize {
        match self.variant {
            MlKemVariant::MlKem512 => 2,
            MlKemVariant::MlKem768 => 3,
            MlKemVariant::MlKem1024 => 4,
        }
    }
}
impl KemStrategy for MlKemStrategy {
    fn generate_keypair(&self) -> Result<KeyPair, String> {
        match self.variant {
            MlKemVariant::MlKem512 => {
                let (pk, sk) = fips203::ml_kem_512::KG::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(KeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: SecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            MlKemVariant::MlKem768 => {
                let (pk, sk) = fips203::ml_kem_768::KG::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(KeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: SecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            MlKemVariant::MlKem1024 => {
                let (pk, sk) = fips203::ml_kem_1024::KG::try_keygen()?;
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(KeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: SecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
        }
    }
    fn encapsulate(&self, public_key: &[u8]) -> Result<EncapsulationResult, String> {
        crate::core::mlkem_validation::validate_public_key(public_key, self.rank())?;
        match self.variant {
            MlKemVariant::MlKem512 => {
                let pk = fips203::ml_kem_512::EncapsKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM public key length")?,
                )?;
                let (ss, ct) = pk.try_encaps()?;
                let secret = Zeroizing::new(ss.into_bytes());
                Ok(EncapsulationResult {
                    ciphertext: ct.into_bytes().to_vec(),
                    shared_secret: secret.to_vec(),
                })
            }
            MlKemVariant::MlKem768 => {
                let pk = fips203::ml_kem_768::EncapsKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM public key length")?,
                )?;
                let (ss, ct) = pk.try_encaps()?;
                let secret = Zeroizing::new(ss.into_bytes());
                Ok(EncapsulationResult {
                    ciphertext: ct.into_bytes().to_vec(),
                    shared_secret: secret.to_vec(),
                })
            }
            MlKemVariant::MlKem1024 => {
                let pk = fips203::ml_kem_1024::EncapsKey::try_from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM public key length")?,
                )?;
                let (ss, ct) = pk.try_encaps()?;
                let secret = Zeroizing::new(ss.into_bytes());
                Ok(EncapsulationResult {
                    ciphertext: ct.into_bytes().to_vec(),
                    shared_secret: secret.to_vec(),
                })
            }
        }
    }
    fn decapsulate(&self, ciphertext: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, String> {
        crate::core::mlkem_validation::validate_secret_key(secret_key, self.rank())?;
        match self.variant {
            MlKemVariant::MlKem512 => {
                let sk = fips203::ml_kem_512::DecapsKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM secret key length")?,
                )?;
                let ct = fips203::ml_kem_512::CipherText::try_from_bytes(
                    ciphertext
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM ciphertext length")?,
                )?;
                let secret = Zeroizing::new(sk.try_decaps(&ct)?.into_bytes());
                Ok(secret.to_vec())
            }
            MlKemVariant::MlKem768 => {
                let sk = fips203::ml_kem_768::DecapsKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM secret key length")?,
                )?;
                let ct = fips203::ml_kem_768::CipherText::try_from_bytes(
                    ciphertext
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM ciphertext length")?,
                )?;
                let secret = Zeroizing::new(sk.try_decaps(&ct)?.into_bytes());
                Ok(secret.to_vec())
            }
            MlKemVariant::MlKem1024 => {
                let sk = fips203::ml_kem_1024::DecapsKey::try_from_bytes(
                    secret_key
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM secret key length")?,
                )?;
                let ct = fips203::ml_kem_1024::CipherText::try_from_bytes(
                    ciphertext
                        .try_into()
                        .map_err(|_| "Invalid ML-KEM ciphertext length")?,
                )?;
                let secret = Zeroizing::new(sk.try_decaps(&ct)?.into_bytes());
                Ok(secret.to_vec())
            }
        }
    }
}

impl crate::core::traits::SeededKem for MlKemStrategy {
    fn generate_from_seed(&self, seed: &[u8]) -> Result<KeyPair, String> {
        if seed.len() != 64 {
            return Err("ML-KEM seed must be 64 bytes (d || z)".into());
        }
        let d = Zeroizing::new(<[u8; 32]>::try_from(&seed[..32]).map_err(|_| "Invalid seed")?);
        let z = Zeroizing::new(<[u8; 32]>::try_from(&seed[32..]).map_err(|_| "Invalid seed")?);
        match self.variant {
            MlKemVariant::MlKem512 => {
                let (pk, sk) = fips203::ml_kem_512::KG::keygen_from_seed(*d, *z);
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(KeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: SecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            MlKemVariant::MlKem768 => {
                let (pk, sk) = fips203::ml_kem_768::KG::keygen_from_seed(*d, *z);
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(KeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: SecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
            MlKemVariant::MlKem1024 => {
                let (pk, sk) = fips203::ml_kem_1024::KG::keygen_from_seed(*d, *z);
                let secret = Zeroizing::new(sk.into_bytes());
                Ok(KeyPair {
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: SecretKeyContainer {
                        bytes: secret.to_vec(),
                    },
                })
            }
        }
    }
}
