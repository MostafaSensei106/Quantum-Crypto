//! Public-adapter coverage; upstream conformance is a separate release gate.
use quantum_crypto::{
    api::{
        dsa_api::*, hash_api::TargetHashAlgorithm as H, kem_api::*, native_keys_api::*,
        signature_api::TargetSignatureRandomness as R, slh_dsa_api::*,
    },
    core::{
        hash::{digest, HashAlgorithm},
        signatures::*,
        slhdsa::{SlhDsaStrategy, SlhDsaVariant},
        traits::DsaStrategy,
    },
};

#[test]
fn ml_dsa_context_prehash_and_seed_all_parameters() {
    for (algorithm, length) in [
        (TargetDsaAlgorithm::MlDsa44, 2420),
        (TargetDsaAlgorithm::MlDsa65, 3309),
        (TargetDsaAlgorithm::MlDsa87, 4627),
    ] {
        let pair = dsa_keypair_from_seed(algorithm, vec![0x73; 32]).unwrap();
        let again = dsa_keypair_from_seed(algorithm, vec![0x73; 32]).unwrap();
        assert_eq!(pair.public_key, again.public_key);
        assert_eq!(pair.secret_key, again.secret_key);
        assert_eq!(
            dsa_public_key(algorithm, pair.secret_key.clone()).unwrap(),
            pair.public_key
        );
        let sign = |context: Vec<u8>, randomness| {
            dsa_sign_with_options(
                algorithm,
                b"message".to_vec(),
                pair.secret_key.clone(),
                context,
                randomness,
            )
        };
        let signature = sign(vec![7; 255], R::Deterministic).unwrap();
        assert_eq!(signature.len(), length);
        assert_eq!(signature, sign(vec![7; 255], R::Deterministic).unwrap());
        assert_ne!(signature, sign(vec![7; 255], R::Randomized).unwrap());
        assert!(dsa_verify_with_context(
            algorithm,
            b"message".to_vec(),
            signature.clone(),
            pair.public_key.clone(),
            vec![7; 255]
        )
        .unwrap());
        assert!(!dsa_verify_with_context(
            algorithm,
            b"message".to_vec(),
            signature,
            pair.public_key.clone(),
            vec![8; 255]
        )
        .unwrap());
        assert!(sign(vec![0; 256], R::Randomized).is_err());
        let hash = digest(HashAlgorithm::Sha512, b"message");
        let signature = dsa_sign_prehashed(
            algorithm,
            hash.clone(),
            H::Sha512,
            pair.secret_key.clone(),
            vec![],
            R::Deterministic,
        )
        .unwrap();
        assert!(dsa_verify_prehashed(
            algorithm,
            hash.clone(),
            H::Sha512,
            signature.clone(),
            pair.public_key.clone(),
            vec![]
        )
        .unwrap());
        assert!(!dsa_verify_prehashed(
            algorithm,
            hash.clone(),
            H::Sha3_512,
            signature.clone(),
            pair.public_key.clone(),
            vec![]
        )
        .unwrap());
        assert!(!dsa_verify(algorithm, hash, signature, pair.public_key).unwrap());
        assert!(dsa_sign_prehashed(
            algorithm,
            vec![0; 63],
            H::Sha512,
            pair.secret_key,
            vec![],
            R::Randomized
        )
        .is_err());
        assert!(dsa_keypair_from_seed(algorithm, vec![0; 31]).is_err());
    }
}

#[test]
fn slh_dsa_all_parameter_sets_and_modes() {
    use SlhDsaVariant::*;
    for variant in [
        Sha2_128f, Sha2_192f, Sha2_256f, Sha2_128s, Sha2_192s, Sha2_256s, Shake128f, Shake128s,
        Shake192f, Shake192s, Shake256f, Shake256s,
    ] {
        let engine = SlhDsaStrategy::new(variant);
        let info = engine.metadata();
        let pair = engine
            .generate_from_seed(&vec![0x49; info.seed_len])
            .unwrap();
        assert_eq!(pair.public_key.len(), info.public_key_len);
        assert_eq!(pair.secret_key.bytes.len(), info.secret_key_len);
        assert_eq!(
            pair.public_key,
            engine
                .public_key_from_secret(&pair.secret_key.bytes)
                .unwrap()
        );
        let options = SignatureOptions {
            context: b"domain",
            randomness: SignatureRandomness::Deterministic,
        };
        let signature = engine
            .sign_with_options(b"message", &pair.secret_key.bytes, options)
            .unwrap();
        assert_eq!(signature.len(), info.signature_len);
        assert!(engine
            .verify_with_context(b"message", &signature, &pair.public_key, b"domain")
            .unwrap());
        assert!(!engine
            .verify(b"message", &signature, &pair.public_key)
            .unwrap());
        assert_eq!(
            signature,
            engine
                .sign_with_options(b"message", &pair.secret_key.bytes, options)
                .unwrap()
        );
        let hash = digest(HashAlgorithm::Sha512, b"message");
        let hashed = engine
            .sign_prehashed(
                &hash,
                HashAlgorithm::Sha512,
                &pair.secret_key.bytes,
                options,
            )
            .unwrap();
        assert!(engine
            .verify_prehashed(
                &hash,
                HashAlgorithm::Sha512,
                &hashed,
                &pair.public_key,
                b"domain"
            )
            .unwrap());
        assert!(!engine
            .verify_with_context(&hash, &hashed, &pair.public_key, b"domain")
            .unwrap());
        assert!(engine
            .generate_from_seed(&vec![0; info.seed_len - 1])
            .is_err());
    }
}

#[test]
fn kem_canonical_seed_reproduces_keys_and_operations() {
    for algorithm in [
        TargetKemAlgorithm::MlKem512,
        TargetKemAlgorithm::MlKem768,
        TargetKemAlgorithm::MlKem1024,
    ] {
        let pair = kem_keypair_from_seed(algorithm, vec![0x25; 64]).unwrap();
        let again = kem_keypair_from_seed(algorithm, vec![0x25; 64]).unwrap();
        assert_eq!(pair.public_key, again.public_key);
        assert_eq!(pair.secret_key, again.secret_key);
        let enc = kem_encapsulate(algorithm, pair.public_key).unwrap();
        assert_eq!(
            enc.shared_secret,
            kem_decapsulate(algorithm, enc.ciphertext, pair.secret_key).unwrap()
        );
        assert!(kem_keypair_from_seed(algorithm, vec![0; 63]).is_err());
    }
}

#[test]
fn native_pqc_derivation_policy_binding_and_disposal() {
    let master = import_native_key(
        NativeKeyAlgorithm::Seed,
        vec![0x11; 32],
        vec![],
        vec![],
        vec![],
        false,
        None,
    )
    .unwrap();
    let derive = |algorithm, context: &[u8], index| {
        master
            .derive_key_pair(algorithm, context.to_vec(), index, false, None)
            .unwrap()
    };
    let a = derive(NativeKeyAlgorithm::MlDsa65, b"app", 0);
    let b = derive(NativeKeyAlgorithm::MlDsa65, b"app", 0);
    assert_eq!(a.public_key().unwrap(), b.public_key().unwrap());
    assert_ne!(
        a.public_key().unwrap(),
        derive(NativeKeyAlgorithm::MlDsa65, b"other", 0)
            .public_key()
            .unwrap()
    );
    assert_ne!(
        a.public_key().unwrap(),
        derive(NativeKeyAlgorithm::MlDsa65, b"app", 1)
            .public_key()
            .unwrap()
    );
    assert!(a.export_secret().is_err());
    assert!(master
        .derive_key_pair(NativeKeyAlgorithm::MlDsa65, b"app".to_vec(), 0, true, None)
        .is_err());
    assert!(master
        .derive_key_pair(NativeKeyAlgorithm::MlDsa65, vec![], 0, false, None)
        .is_err());
    let enc_key = derive(NativeKeyAlgorithm::MlKem768, b"app", 0);
    let enc = native_encapsulate(
        NativeKeyAlgorithm::MlKem768,
        enc_key.public_key().unwrap(),
        vec![],
        false,
    )
    .unwrap();
    let ss = enc_key.decapsulate(enc.ciphertext, vec![]).unwrap();
    let sender = enc
        .shared_secret
        .derive_aead(
            TargetNativeAead::XChaCha20Poly1305,
            b"confirmation".to_vec(),
            0,
            false,
        )
        .unwrap();
    let recipient = ss
        .derive_aead(
            TargetNativeAead::XChaCha20Poly1305,
            b"confirmation".to_vec(),
            0,
            false,
        )
        .unwrap();
    assert_eq!(
        recipient
            .decrypt(sender.encrypt(b"ok".to_vec(), vec![]).unwrap(), vec![])
            .unwrap(),
        b"ok"
    );
    let restricted = master
        .derive_key_pair(
            NativeKeyAlgorithm::MlDsa65,
            b"app".to_vec(),
            0,
            false,
            Some(vec![]),
        )
        .unwrap();
    assert!(restricted
        .sign_with_options(vec![], vec![], R::Randomized)
        .is_err());
    assert!(restricted
        .sign_prehashed(vec![0; 64], H::Sha512, vec![], R::Randomized)
        .is_err());
    master.close().unwrap();
    assert!(master
        .derive_key_pair(NativeKeyAlgorithm::MlDsa65, b"app".to_vec(), 0, false, None)
        .is_err());
    let signature = a
        .sign_with_options(b"m".to_vec(), b"ctx".to_vec(), R::Deterministic)
        .unwrap();
    assert!(dsa_verify_with_context(
        TargetDsaAlgorithm::MlDsa65,
        b"m".to_vec(),
        signature,
        a.public_key().unwrap(),
        b"ctx".to_vec()
    )
    .unwrap());
    a.close().unwrap();
    assert!(a
        .sign_prehashed(vec![0; 64], H::Sha512, vec![], R::Randomized)
        .is_err());
}

#[test]
fn imported_signing_keys_can_recover_public_key() {
    let pair = dsa_keypair_from_seed(TargetDsaAlgorithm::MlDsa65, vec![4; 32]).unwrap();
    let mut malformed = pair.secret_key.clone();
    malformed[64] ^= 1;
    assert!(import_native_key(
        NativeKeyAlgorithm::MlDsa65,
        malformed,
        vec![],
        vec![],
        vec![],
        false,
        None
    )
    .is_err());
    let mut altered = pair.secret_key.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    // Malformed private input must not panic or print backend debug assertions.
    assert!(
        std::panic::catch_unwind(|| dsa_public_key(TargetDsaAlgorithm::MlDsa65, altered)).is_ok()
    );
    let imported = import_native_key(
        NativeKeyAlgorithm::MlDsa65,
        pair.secret_key.clone(),
        vec![],
        vec![],
        vec![],
        false,
        None,
    )
    .unwrap();
    assert_eq!(imported.public_key().unwrap(), pair.public_key);
    assert!(import_native_key(
        NativeKeyAlgorithm::MlDsa65,
        pair.secret_key,
        vec![],
        vec![0; 1952],
        vec![],
        false,
        None
    )
    .is_err());
    let pair =
        slh_dsa_keypair_from_seed(TargetSlhDsaAlgorithm::SlhDsaShake128f, vec![5; 48]).unwrap();
    let imported = import_native_key(
        NativeKeyAlgorithm::SlhDsaShake128f,
        pair.secret_key,
        vec![],
        vec![],
        vec![],
        false,
        None,
    )
    .unwrap();
    assert_eq!(imported.public_key().unwrap(), pair.public_key);
}
#[test]
fn digest_catalog_matches_independent_abc_answers() {
    use quantum_crypto::api::key_serialization_api::hex_to_bytes;
    use quantum_crypto::core::hash::{digest, HashAlgorithm};
    assert_eq!(
        digest(HashAlgorithm::Sha256, b"abc"),
        hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into())
            .unwrap()
    );
    assert_eq!(digest(HashAlgorithm::Sha384, b"abc"), hex_to_bytes("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7".into()).unwrap());
    assert_eq!(digest(HashAlgorithm::Sha512, b"abc"), hex_to_bytes("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f".into()).unwrap());
    assert_eq!(
        digest(HashAlgorithm::Sha3_256, b"abc"),
        hex_to_bytes("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532".into())
            .unwrap()
    );
    assert_eq!(digest(HashAlgorithm::Sha3_512, b"abc"), hex_to_bytes("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0".into()).unwrap());
    assert_eq!(
        digest(HashAlgorithm::Sha224, b"abc"),
        hex_to_bytes("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7".into()).unwrap()
    );
    assert_eq!(
        digest(HashAlgorithm::Sha512_224, b"abc"),
        hex_to_bytes("4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa".into()).unwrap()
    );
    assert_eq!(
        digest(HashAlgorithm::Sha512_256, b"abc"),
        hex_to_bytes("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23".into())
            .unwrap()
    );
    assert_eq!(
        digest(HashAlgorithm::Sha3_224, b"abc"),
        hex_to_bytes("e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf".into()).unwrap()
    );
    assert_eq!(digest(HashAlgorithm::Sha3_384, b"abc"), hex_to_bytes("ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25".into()).unwrap());
    assert_eq!(
        digest(HashAlgorithm::Shake128, b"abc"),
        hex_to_bytes("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8".into())
            .unwrap()
    );
    assert_eq!(digest(HashAlgorithm::Shake256, b"abc"), hex_to_bytes("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4".into()).unwrap());
}

#[test]
fn every_prehash_identifier_interoperates_with_backend_verifiers() {
    use fips204::pre_hash as oid;
    use fips204::traits::{SerDes as _, Verifier as _};
    use fips205::traits::{SerDes as _, Verifier as _};
    let ml = dsa_keypair_from_seed(TargetDsaAlgorithm::MlDsa44, vec![8; 32]).unwrap();
    let slh =
        slh_dsa_keypair_from_seed(TargetSlhDsaAlgorithm::SlhDsaSha2_128f, vec![9; 48]).unwrap();
    let mlpk =
        fips204::ml_dsa_44::PublicKey::try_from_bytes(ml.public_key.try_into().unwrap()).unwrap();
    let slhpk =
        fips205::slh_dsa_sha2_128f::PublicKey::try_from_bytes(slh.public_key.try_into().unwrap())
            .unwrap();
    for (hash, core, oid) in [
        (H::Sha224, HashAlgorithm::Sha224, oid::SHA2_224),
        (H::Sha256, HashAlgorithm::Sha256, oid::SHA2_256),
        (H::Sha384, HashAlgorithm::Sha384, oid::SHA2_384),
        (H::Sha512, HashAlgorithm::Sha512, oid::SHA2_512),
        (H::Sha512_224, HashAlgorithm::Sha512_224, oid::SHA2_512_224),
        (H::Sha512_256, HashAlgorithm::Sha512_256, oid::SHA2_512_256),
        (H::Sha3_224, HashAlgorithm::Sha3_224, oid::SHA3_224),
        (H::Sha3_256, HashAlgorithm::Sha3_256, oid::SHA3_256),
        (H::Sha3_384, HashAlgorithm::Sha3_384, oid::SHA3_384),
        (H::Sha3_512, HashAlgorithm::Sha3_512, oid::SHA3_512),
        (H::Shake128, HashAlgorithm::Shake128, oid::SHAKE_128),
        (H::Shake256, HashAlgorithm::Shake256, oid::SHAKE_256),
    ] {
        let input = digest(core, b"interop");
        let sig = dsa_sign_prehashed(
            TargetDsaAlgorithm::MlDsa44,
            input.clone(),
            hash,
            ml.secret_key.clone(),
            b"ctx".to_vec(),
            R::Deterministic,
        )
        .unwrap();
        assert!(mlpk.hash_verify(&input, &sig.try_into().unwrap(), b"ctx", &oid));
        let sig = slh_dsa_sign_prehashed(
            TargetSlhDsaAlgorithm::SlhDsaSha2_128f,
            input.clone(),
            hash,
            slh.secret_key.clone(),
            b"ctx".to_vec(),
            R::Deterministic,
        )
        .unwrap();
        assert!(slhpk.hash_verify(&input, &sig.try_into().unwrap(), b"ctx", &oid));
    }
}
