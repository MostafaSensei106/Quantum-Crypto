//! Cryptographic digests and their fixed FIPS prehash encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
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
impl HashAlgorithm {
    #[must_use]
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
            Self::Sha3_256 => 32,
            Self::Sha3_512 => 64,
            Self::Sha224 => 28,
            Self::Sha512_224 => 28,
            Self::Sha512_256 => 32,
            Self::Sha3_224 => 28,
            Self::Sha3_384 => 48,
            Self::Shake128 => 32,
            Self::Shake256 => 64,
        }
    }
    /// DER-encoded NIST CSOR digest identifier; no caller-controlled OID encoding.
    pub fn oid(self) -> [u8; 11] {
        let id = match self {
            Self::Sha256 => 1,
            Self::Sha384 => 2,
            Self::Sha512 => 3,
            Self::Sha3_256 => 8,
            Self::Sha3_512 => 10,
            Self::Sha224 => 4,
            Self::Sha512_224 => 5,
            Self::Sha512_256 => 6,
            Self::Sha3_224 => 7,
            Self::Sha3_384 => 9,
            Self::Shake128 => 11,
            Self::Shake256 => 12,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, id,
        ]
    }
}
pub fn digest(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        HashAlgorithm::Sha256 => {
            use sha2::Digest;
            sha2::Sha256::digest(data).to_vec()
        }
        HashAlgorithm::Sha384 => {
            use sha2::Digest;
            sha2::Sha384::digest(data).to_vec()
        }
        HashAlgorithm::Sha512 => {
            use sha2::Digest;
            sha2::Sha512::digest(data).to_vec()
        }
        HashAlgorithm::Sha3_256 => {
            use sha2::Digest;
            sha3::Sha3_256::digest(data).to_vec()
        }
        HashAlgorithm::Sha3_512 => {
            use sha2::Digest;
            sha3::Sha3_512::digest(data).to_vec()
        }
        HashAlgorithm::Sha224 => {
            use sha2::Digest;
            sha2::Sha224::digest(data).to_vec()
        }
        HashAlgorithm::Sha512_224 => {
            use sha2::Digest;
            sha2::Sha512_224::digest(data).to_vec()
        }
        HashAlgorithm::Sha512_256 => {
            use sha2::Digest;
            sha2::Sha512_256::digest(data).to_vec()
        }
        HashAlgorithm::Sha3_224 => {
            use sha2::Digest;
            sha3::Sha3_224::digest(data).to_vec()
        }
        HashAlgorithm::Sha3_384 => {
            use sha2::Digest;
            sha3::Sha3_384::digest(data).to_vec()
        }
        HashAlgorithm::Shake128 => {
            use sha3::digest::{ExtendableOutput, Update, XofReader};
            let mut state = sha3::Shake128::default();
            state.update(data);
            let mut out = vec![0; 32];
            state.finalize_xof().read(&mut out);
            out
        }
        HashAlgorithm::Shake256 => {
            use sha3::digest::{ExtendableOutput, Update, XofReader};
            let mut state = sha3::Shake256::default();
            state.update(data);
            let mut out = vec![0; 64];
            state.finalize_xof().read(&mut out);
            out
        }
    }
}
