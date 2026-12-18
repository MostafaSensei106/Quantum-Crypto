//! FIPS205 adapter. Scheme dispatch stays inside this module.
use crate::core::{
    hash::HashAlgorithm,
    signatures::*,
    traits::{DsaKeyPair, DsaSecretKeyContainer, DsaStrategy},
};
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::Zeroizing;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaVariant {
    Sha2_128f,
    Sha2_192f,
    Sha2_256f,
    Sha2_128s,
    Sha2_192s,
    Sha2_256s,
    Shake128f,
    Shake128s,
    Shake192f,
    Shake192s,
    Shake256f,
    Shake256s,
}
pub struct SlhDsaStrategy {
    variant: SlhDsaVariant,
}
// Bind the concrete fixed-size scheme once per operation, without exposing it to FFI.
macro_rules! with_scheme {
    ($variant:expr, $scheme:ident, $body:block) => {
        match $variant {
            SlhDsaVariant::Sha2_128f => {
                use fips205::slh_dsa_sha2_128f as $scheme;
                $body
            }
            SlhDsaVariant::Sha2_192f => {
                use fips205::slh_dsa_sha2_192f as $scheme;
                $body
            }
            SlhDsaVariant::Sha2_256f => {
                use fips205::slh_dsa_sha2_256f as $scheme;
                $body
            }
            SlhDsaVariant::Sha2_128s => {
                use fips205::slh_dsa_sha2_128s as $scheme;
                $body
            }
            SlhDsaVariant::Sha2_192s => {
                use fips205::slh_dsa_sha2_192s as $scheme;
                $body
            }
            SlhDsaVariant::Sha2_256s => {
                use fips205::slh_dsa_sha2_256s as $scheme;
                $body
            }
            SlhDsaVariant::Shake128f => {
                use fips205::slh_dsa_shake_128f as $scheme;
                $body
            }
            SlhDsaVariant::Shake128s => {
                use fips205::slh_dsa_shake_128s as $scheme;
                $body
            }
            SlhDsaVariant::Shake192f => {
                use fips205::slh_dsa_shake_192f as $scheme;
                $body
            }
            SlhDsaVariant::Shake192s => {
                use fips205::slh_dsa_shake_192s as $scheme;
                $body
            }
            SlhDsaVariant::Shake256f => {
                use fips205::slh_dsa_shake_256f as $scheme;
                $body
            }
            SlhDsaVariant::Shake256s => {
                use fips205::slh_dsa_shake_256s as $scheme;
                $body
            }
        }
    };
}
impl SlhDsaStrategy {
    pub fn new(variant: SlhDsaVariant) -> Self {
        Self { variant }
    }
}
impl SlhDsaVariant {
    #[must_use]
    pub fn metadata(self) -> SignatureMetadata {
        with_scheme!(self, scheme, {
            SignatureMetadata {
                name: match self {
                    Self::Sha2_128f => "SLH-DSA-SHA2-128f",
                    Self::Sha2_192f => "SLH-DSA-SHA2-192f",
                    Self::Sha2_256f => "SLH-DSA-SHA2-256f",
                    Self::Sha2_128s => "SLH-DSA-SHA2-128s",
                    Self::Sha2_192s => "SLH-DSA-SHA2-192s",
                    Self::Sha2_256s => "SLH-DSA-SHA2-256s",
                    Self::Shake128f => "SLH-DSA-SHAKE-128f",
                    Self::Shake128s => "SLH-DSA-SHAKE-128s",
                    Self::Shake192f => "SLH-DSA-SHAKE-192f",
                    Self::Shake192s => "SLH-DSA-SHAKE-192s",
                    Self::Shake256f => "SLH-DSA-SHAKE-256f",
                    Self::Shake256s => "SLH-DSA-SHAKE-256s",
                },
                public_key_len: scheme::PK_LEN,
                secret_key_len: scheme::SK_LEN,
                signature_len: scheme::SIG_LEN,
                seed_len: 3 * scheme::N,
                security_category: match self {
                    Self::Sha2_128f => 1,
                    Self::Sha2_192f => 3,
                    Self::Sha2_256f => 5,
                    Self::Sha2_128s => 1,
                    Self::Sha2_192s => 3,
                    Self::Sha2_256s => 5,
                    Self::Shake128f => 1,
                    Self::Shake128s => 1,
                    Self::Shake192f => 3,
                    Self::Shake192s => 3,
                    Self::Shake256f => 5,
                    Self::Shake256s => 5,
                },
            }
        })
    }
    #[must_use]
    pub fn fips_name(&self) -> &'static str {
        self.metadata().name
    }
}
impl DsaStrategy for SlhDsaStrategy {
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
impl ContextualSignature for SlhDsaStrategy {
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
            Ok(sk.get_public_key().into_bytes().to_vec())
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
            Ok(sk
                .try_sign(
                    message,
                    options.context,
                    options.randomness == SignatureRandomness::Randomized,
                )?
                .to_vec())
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
impl PrehashedSignature for SlhDsaStrategy {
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
            Ok(sk
                .try_hash_sign(
                    digest,
                    options.context,
                    &hash.oid(),
                    options.randomness == SignatureRandomness::Randomized,
                )?
                .to_vec())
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
impl SeededSignature for SlhDsaStrategy {
    fn generate_from_seed(&self, seed: &[u8]) -> Result<DsaKeyPair, String> {
        with_scheme!(self.variant, scheme, {
            if seed.len() != 3 * scheme::N {
                return Err(format!("Seed must be {} bytes", 3 * scheme::N));
            }
            let a = Zeroizing::new(
                <[u8; scheme::N]>::try_from(&seed[..scheme::N]).map_err(|_| "Invalid seed")?,
            );
            let b = Zeroizing::new(
                <[u8; scheme::N]>::try_from(&seed[scheme::N..2 * scheme::N])
                    .map_err(|_| "Invalid seed")?,
            );
            let c = Zeroizing::new(
                <[u8; scheme::N]>::try_from(&seed[2 * scheme::N..]).map_err(|_| "Invalid seed")?,
            );
            let (pk, sk) = scheme::KG::keygen_from_seed(&a, &b, &c);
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
