#![no_main]
use libfuzzer_sys::fuzz_target;
use quantum_crypto::core::{
    hash::{digest, HashAlgorithm},
    mldsa::{MlDsaStrategy, MlDsaVariant},
    signatures::*,
    slhdsa::{SlhDsaStrategy, SlhDsaVariant},
    traits::DsaKeyPair,
};
use std::sync::OnceLock;
struct Fixture {
    engine: Box<dyn SignatureStrategy>,
    pair: DsaKeyPair,
    signature: Vec<u8>,
    prehashed: Vec<u8>,
}
fn fixtures() -> &'static Vec<Fixture> {
    static FIXTURES: OnceLock<Vec<Fixture>> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let engines: Vec<Box<dyn SignatureStrategy>> = vec![
            Box::new(MlDsaStrategy::new(MlDsaVariant::MlDsa44)),
            Box::new(MlDsaStrategy::new(MlDsaVariant::MlDsa65)),
            Box::new(MlDsaStrategy::new(MlDsaVariant::MlDsa87)),
            Box::new(SlhDsaStrategy::new(SlhDsaVariant::Sha2_128f)),
            Box::new(SlhDsaStrategy::new(SlhDsaVariant::Shake128f)),
        ];
        engines
            .into_iter()
            .map(|engine| {
                let pair = engine
                    .generate_from_seed(&vec![0x35; engine.metadata().seed_len])
                    .unwrap();
                let options = SignatureOptions {
                    context: b"fuzz",
                    randomness: SignatureRandomness::Deterministic,
                };
                let signature = engine
                    .sign_with_options(b"message", &pair.secret_key.bytes, options)
                    .unwrap();
                let prehashed = engine
                    .sign_prehashed(
                        &digest(HashAlgorithm::Sha512, b"message"),
                        HashAlgorithm::Sha512,
                        &pair.secret_key.bytes,
                        options,
                    )
                    .unwrap();
                Fixture {
                    engine,
                    pair,
                    signature,
                    prehashed,
                }
            })
            .collect()
    })
}
fuzz_target!(|data: &[u8]| {
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let f = &fixtures()[usize::from(choice) % fixtures().len()];
    let mut signature = if choice & 8 == 0 {
        f.signature.clone()
    } else {
        f.prehashed.clone()
    };
    for (i, &byte) in data.iter().take(4096).enumerate() {
        let offset = (i * 251 + usize::from(byte)) % signature.len();
        signature[offset] ^= byte;
    }
    if choice & 16 != 0 {
        signature.truncate(data.len().min(signature.len()));
    }
    let context = if choice & 32 == 0 {
        b"fuzz".as_slice()
    } else {
        data
    };
    let _ = f
        .engine
        .verify_with_context(b"message", &signature, &f.pair.public_key, context);
    let _ = f.engine.verify_prehashed(
        &digest(HashAlgorithm::Sha512, b"message"),
        HashAlgorithm::Sha512,
        &signature,
        &f.pair.public_key,
        context,
    );
    let _ = f
        .engine
        .generate_from_seed(data.get(..data.len().min(96)).unwrap_or_default());
});
