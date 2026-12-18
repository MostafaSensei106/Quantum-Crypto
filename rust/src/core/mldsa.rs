//! FIPS204 adapter. Scheme dispatch stays inside this module.
use crate::core::{
    hash::HashAlgorithm,
    signatures::*,
    traits::{DsaKeyPair, DsaSecretKeyContainer, DsaStrategy},
};
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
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
// Bind the concrete fixed-size scheme once per operation, without exposing it to FFI.
macro_rules! with_scheme {
    ($variant:expr, $scheme:ident, $body:block) => {
        match $variant {
            MlDsaVariant::MlDsa44 => {
                use fips204::ml_dsa_44 as $scheme;
                $body
            }
            MlDsaVariant::MlDsa65 => {
                use fips204::ml_dsa_65 as $scheme;
                $body
            }
            MlDsaVariant::MlDsa87 => {
                use fips204::ml_dsa_87 as $scheme;
                $body
            }
        }
    };
}
impl MlDsaStrategy {
    pub fn new(variant: MlDsaVariant) -> Self {
        Self { variant }
    }
}
impl MlDsaVariant {
    #[must_use]
    pub fn metadata(self) -> SignatureMetadata {
        with_scheme!(self, scheme, {
            SignatureMetadata {
                name: match self {
                    Self::MlDsa44 => "ML-DSA-44",
                    Self::MlDsa65 => "ML-DSA-65",
                    Self::MlDsa87 => "ML-DSA-87",
                },
                public_key_len: scheme::PK_LEN,
                secret_key_len: scheme::SK_LEN,
                signature_len: scheme::SIG_LEN,
                seed_len: 32,
                security_category: match self {
                    Self::MlDsa44 => 2,
                    Self::MlDsa65 => 3,
                    Self::MlDsa87 => 5,
                },
            }
        })
    }
    #[must_use]
    pub fn fips_name(&self) -> &'static str {
        self.metadata().name
    }
}
impl DsaStrategy for MlDsaStrategy {
    fn generate_keypair(&self) -> Result<DsaKeyPair, String> {
        with_scheme!(self.variant, scheme, {
            let (pk, sk) = scheme::try_keygen()?;
            let secret = Zeroizing::new(sk.into_bytes());
            Ok(DsaKeyPair {
                public_key: pk.into_bytes().to_vec(),
                secret_key: DsaSecretKeyContainer {
                    bytes: secret.to_vec(),
                },
            })
        })
    }
    fn sign(&self, message: &[u8], secret_key: &[u8]) -> Result<Vec<u8>, String> {
        self.sign_with_options(message, secret_key, SignatureOptions::default())
    }
    fn verify(&self, message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, String> {
        self.verify_with_context(message, signature, public_key, &[])
    }
}
impl ContextualSignature for MlDsaStrategy {
    fn metadata(&self) -> SignatureMetadata {
        self.variant.metadata()
    }
    fn public_key_from_secret(&self, secret_key: &[u8]) -> Result<Vec<u8>, String> {
        with_scheme!(self.variant, scheme, {
            let sk = scheme::PrivateKey::try_from_bytes(
                secret_key
                    .try_into()
                    .map_err(|_| "Invalid secret key length")?,
            )?;
            let public = sk.get_public_key().into_bytes();
            // Decode again to recompute tr from the recovered public encoding.
            // Merely extracting rho/t1 would accept inconsistent imported tr/t0 fields.
            let pk = scheme::PublicKey::try_from_bytes(public)?;
            let challenge = b"Quantum-Crypto/ML-DSA/KeyImport/v1";
            let signature = sk.try_sign_with_seed(&[0; 32], challenge, &[])?;
            if !pk.verify(challenge, &signature, &[]) {
                return Err("Inconsistent ML-DSA private key".into());
            }
            Ok(public.to_vec())
        })
    }
    fn sign_with_options(
        &self,
        message: &[u8],
        secret_key: &[u8],
        options: SignatureOptions<'_>,
    ) -> Result<Vec<u8>, String> {
        options.validate()?;
        crate::core::security::bounded(message.len(), crate::core::security::MAX_PLAINTEXT)?;
        with_scheme!(self.variant, scheme, {
            let sk = scheme::PrivateKey::try_from_bytes(
                secret_key
                    .try_into()
                    .map_err(|_| "Invalid secret key length")?,
            )?;
            let signature = match options.randomness {
                SignatureRandomness::Randomized => sk.try_sign(message, options.context)?,
                SignatureRandomness::Deterministic => {
                    sk.try_sign_with_seed(&[0; 32], message, options.context)?
                }
            };
            Ok(signature.to_vec())
        })
    }
    fn verify_with_context(
        &self,
        message: &[u8],
        signature: &[u8],
        public_key: &[u8],
        context: &[u8],
    ) -> Result<bool, String> {
        SignatureOptions {
            context,
            ..Default::default()
        }
        .validate()?;
        crate::core::security::bounded(message.len(), crate::core::security::MAX_PLAINTEXT)?;
        with_scheme!(self.variant, scheme, {
            let pk = scheme::PublicKey::try_from_bytes(
                public_key
                    .try_into()
                    .map_err(|_| "Invalid public key length")?,
            )?;
            let Ok(signature) = signature.try_into() else {
                return Ok(false);
            };
            Ok(pk.verify(message, signature, context))
        })
    }
}
impl PrehashedSignature for MlDsaStrategy {
    fn sign_prehashed(
        &self,
        digest: &[u8],
        hash: HashAlgorithm,
        secret_key: &[u8],
        options: SignatureOptions<'_>,
    ) -> Result<Vec<u8>, String> {
        options.validate()?;
        validate_digest(digest, hash)?;
        with_scheme!(self.variant, scheme, {
            let sk = scheme::PrivateKey::try_from_bytes(
                secret_key
                    .try_into()
                    .map_err(|_| "Invalid secret key length")?,
            )?;
            let signature = match options.randomness {
                SignatureRandomness::Randomized => {
                    sk.try_hash_sign(digest, options.context, &hash.oid())?
                }
                SignatureRandomness::Deterministic => {
                    sk.try_hash_sign_with_seed(&[0; 32], digest, options.context, &hash.oid())?
                }
            };
            Ok(signature.to_vec())
        })
    }
    fn verify_prehashed(
        &self,
        digest: &[u8],
        hash: HashAlgorithm,
        signature: &[u8],
        public_key: &[u8],
        context: &[u8],
    ) -> Result<bool, String> {
        SignatureOptions {
            context,
            ..Default::default()
        }
        .validate()?;
        validate_digest(digest, hash)?;
        with_scheme!(self.variant, scheme, {
            let pk = scheme::PublicKey::try_from_bytes(
                public_key
                    .try_into()
                    .map_err(|_| "Invalid public key length")?,
            )?;
            let Ok(signature) = signature.try_into() else {
                return Ok(false);
            };
            Ok(pk.hash_verify(digest, signature, context, &hash.oid()))
        })
    }
}
impl SeededSignature for MlDsaStrategy {
    fn generate_from_seed(&self, seed: &[u8]) -> Result<DsaKeyPair, String> {
        with_scheme!(self.variant, scheme, {
            let seed =
                Zeroizing::new(<[u8; 32]>::try_from(seed).map_err(|_| "Seed must be 32 bytes")?);
            let (pk, sk) = scheme::KG::keygen_from_seed(&seed);
            let secret = Zeroizing::new(sk.into_bytes());
            Ok(DsaKeyPair {
                public_key: pk.into_bytes().to_vec(),
                secret_key: DsaSecretKeyContainer {
                    bytes: secret.to_vec(),
                },
            })
        })
    }
}
