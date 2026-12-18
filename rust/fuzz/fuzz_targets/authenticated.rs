#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_crypto::core::{
    aead::AeadAlgorithmVariant as A,
    mldsa::{MlDsaStrategy, MlDsaVariant},
    mlkem::{MlKemStrategy, MlKemVariant},
    streaming::{stream_decrypt, stream_encrypt},
    traits::{DsaStrategy, KemStrategy},
};
use std::sync::OnceLock;

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let algorithm = match data[0] % 3 {
        0 => A::Aes256Gcm,
        1 => A::ChaCha20Poly1305,
        _ => A::XChaCha20Poly1305,
    };
    let message = &data[3..data.len().min(4096)];
    let chunk = usize::from(data[1]) + 1;
    let mut wire = stream_encrypt(&[0x42; 32], message, algorithm, Some(chunk)).unwrap();
    assert_eq!(stream_decrypt(&[0x42; 32], &wire).unwrap(), message);
    let index = usize::from(data[2]) % wire.len();
    wire[index] ^= 1;
    assert!(stream_decrypt(&[0x42; 32], &wire).is_err());

    static KEYS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    let (pk, sk) = KEYS.get_or_init(|| {
        let pair = MlKemStrategy::new(MlKemVariant::MlKem768)
            .generate_keypair()
            .unwrap();
        (pair.public_key, pair.secret_key.into_bytes())
    });
    let kem = MlKemStrategy::new(MlKemVariant::MlKem768);
    let _ = kem.encapsulate(data);
    let _ = kem.decapsulate(data, sk);
    let _ = MlDsaStrategy::new(MlDsaVariant::MlDsa65).verify(message, data, pk);
});
