use quantum_crypto::{
    api::{aead_api::*, dsa_api::*, hybrid_kem_api::*, kdf_api::*, native_keys_api::*},
    core::{hybrid_kem::*, security::*},
};

#[test]
fn native_dsa_and_lifecycle() {
    for algorithm in [
        NativeKeyAlgorithm::MlDsa44,
        NativeKeyAlgorithm::MlDsa65,
        NativeKeyAlgorithm::MlDsa87,
    ] {
        let key = generate_native_key(algorithm, false, None).unwrap();
        let msg = b"native signing".to_vec();
        let sig = key.sign(msg.clone()).unwrap();
        let pk = key.public_key().unwrap();
        let target = match algorithm {
            NativeKeyAlgorithm::MlDsa44 => TargetDsaAlgorithm::MlDsa44,
            NativeKeyAlgorithm::MlDsa65 => TargetDsaAlgorithm::MlDsa65,
            _ => TargetDsaAlgorithm::MlDsa87,
        };
        assert!(dsa_verify(target, msg, sig, pk).unwrap());
        assert!(key.export_secret().is_err());
        assert!(key.encrypt(vec![], vec![]).is_err());
        let alias = key.clone();
        key.close().unwrap();
        key.close().unwrap();
        assert!(alias.sign(vec![]).is_err());
        assert!(alias.public_key().is_err());
    }
}
#[test]
fn policy_export_import_and_derivation() {
    assert!(generate_native_key(
        NativeKeyAlgorithm::MlDsa65,
        false,
        Some(vec![NativeKeyUsage::Decrypt])
    )
    .is_err());
    let key = generate_native_key(NativeKeyAlgorithm::MlDsa65, true, None).unwrap();
    let exported = key.export_secret().unwrap();
    let imported = import_native_key(
        NativeKeyAlgorithm::MlDsa65,
        exported.secret_key,
        vec![],
        key.public_key().unwrap(),
        vec![],
        false,
        None,
    )
    .unwrap();
    assert!(imported.sign(vec![]).is_ok());
    assert!(imported.export_secret().is_err());
    let seed = generate_native_key(NativeKeyAlgorithm::Seed, false, None).unwrap();
    assert!(seed
        .derive_aead(TargetNativeAead::Aes256Gcm, b"context".to_vec(), 0, true)
        .is_err());
    assert!(seed
        .derive_aead(TargetNativeAead::Aes256Gcm, vec![], 0, false)
        .is_err());
    let a = seed
        .derive_aead(
            TargetNativeAead::XChaCha20Poly1305,
            b"app".to_vec(),
            0,
            false,
        )
        .unwrap();
    let b = seed
        .derive_aead(
            TargetNativeAead::XChaCha20Poly1305,
            b"app".to_vec(),
            0,
            false,
        )
        .unwrap();
    let c = seed
        .derive_aead(
            TargetNativeAead::XChaCha20Poly1305,
            b"other".to_vec(),
            0,
            false,
        )
        .unwrap();
    let ct = a.encrypt(b"secret".to_vec(), b"metadata".to_vec()).unwrap();
    assert_eq!(
        b.decrypt(ct.clone(), b"metadata".to_vec()).unwrap(),
        b"secret"
    );
    assert!(b.decrypt(ct.clone(), vec![]).is_err());
    assert!(c.decrypt(ct, b"metadata".to_vec()).is_err());
    for chunk in [1, 64, 65536] {
        let ct = a.stream_encrypt(vec![1; 256], Some(chunk)).unwrap();
        assert_eq!(b.stream_decrypt(ct).unwrap(), vec![1; 256]);
    }
    let only_encrypt = generate_native_key(
        NativeKeyAlgorithm::Aes256Gcm,
        false,
        Some(vec![NativeKeyUsage::Encrypt]),
    )
    .unwrap();
    assert!(only_encrypt.decrypt(vec![], vec![]).is_err());
}
#[test]
fn concurrent_use_and_close() {
    let key = generate_native_key(NativeKeyAlgorithm::MlDsa44, false, None).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let mut threads = vec![];
    for _ in 0..2 {
        let k = key.clone();
        let b = barrier.clone();
        threads.push(std::thread::spawn(move || {
            b.wait();
            for _ in 0..10 {
                let _ = k.sign(b"message".to_vec());
            }
        }));
    }
    barrier.wait();
    key.close().unwrap();
    for t in threads {
        t.join().unwrap();
    }
    assert!(key.sign(vec![]).is_err());
}
#[test]
fn native_kem_secrets_stay_native() {
    for algorithm in [
        NativeKeyAlgorithm::MlKem512,
        NativeKeyAlgorithm::MlKem768,
        NativeKeyAlgorithm::MlKem1024,
        NativeKeyAlgorithm::MlKem512X25519,
        NativeKeyAlgorithm::MlKem768X25519,
        NativeKeyAlgorithm::MlKem1024X25519,
    ] {
        let key = generate_native_key(algorithm, false, None).unwrap();
        let e = native_encapsulate(
            algorithm,
            key.public_key().unwrap(),
            key.secondary_public_key().unwrap(),
            false,
        )
        .unwrap();
        let recovered = key
            .decapsulate(e.ciphertext, e.x25519_ephemeral_pk)
            .unwrap();
        assert!(e.shared_secret.export_secret().is_err());
        assert!(recovered.export_secret().is_err());
        let a = e
            .shared_secret
            .derive_aead(TargetNativeAead::Aes256Gcm, b"session".to_vec(), 0, false)
            .unwrap();
        let b = recovered
            .derive_aead(TargetNativeAead::Aes256Gcm, b"session".to_vec(), 0, false)
            .unwrap();
        let ct = a.encrypt(b"roundtrip".to_vec(), vec![]).unwrap();
        assert_eq!(b.decrypt(ct, vec![]).unwrap(), b"roundtrip");
    }
}
#[test]
fn hybrid_v2_validation_and_binding() {
    for variant in [
        HybridKemVariant::MlKem512X25519,
        HybridKemVariant::MlKem768X25519,
        HybridKemVariant::MlKem1024X25519,
    ] {
        let engine = HybridKemEngine::new(variant);
        let p = engine.generate_keypair().unwrap();
        for low in [vec![0; 32], {
            let mut v = vec![0; 32];
            v[0] = 1;
            v
        }] {
            assert!(engine.encapsulate(&p.mlkem_public_key, &low).is_err());
        }
        let e = engine
            .encapsulate(&p.mlkem_public_key, &p.x25519_public_key)
            .unwrap();
        let dec = |ct: &[u8], ep: &[u8], pk: &[u8]| {
            engine.decapsulate(
                ct,
                ep,
                &p.mlkem_secret_key,
                &p.x25519_secret_key,
                pk,
                &p.x25519_public_key,
            )
        };
        assert_eq!(
            dec(
                &e.mlkem_ciphertext,
                &e.x25519_ephemeral_pk,
                &p.mlkem_public_key
            )
            .unwrap(),
            e.shared_secret
        );
        assert!(dec(&e.mlkem_ciphertext, &[0; 32], &p.mlkem_public_key).is_err());
        let mut pk = p.mlkem_public_key.clone();
        pk[0] ^= 1;
        assert!(dec(&e.mlkem_ciphertext, &e.x25519_ephemeral_pk, &pk).is_err());
        let mut old = e.mlkem_ciphertext.clone();
        old[0] = 1;
        assert!(dec(&old, &e.x25519_ephemeral_pk, &p.mlkem_public_key).is_err());
    }
}
#[test]
fn message_v3_modes_and_context() {
    let sender = generate_native_key(NativeKeyAlgorithm::MlDsa65, false, None).unwrap();
    let recipient = generate_native_key(NativeKeyAlgorithm::MlKem768X25519, false, None).unwrap();
    for aead in [
        TargetAeadAlgorithm::Aes256Gcm,
        TargetAeadAlgorithm::ChaCha20Poly1305,
        TargetAeadAlgorithm::XChaCha20Poly1305,
    ] {
        for msg in [vec![], b"message".to_vec()] {
            let make = || {
                sender
                    .sign_and_encrypt(
                        msg.clone(),
                        TargetHybridKemAlgorithm::MlKem768X25519,
                        recipient.public_key().unwrap(),
                        recipient.secondary_public_key().unwrap(),
                        aead,
                        b"app".to_vec(),
                    )
                    .unwrap()
            };
            let p = make();
            assert_eq!(
                recipient
                    .decrypt_and_verify(p, sender.public_key().unwrap(), b"app".to_vec())
                    .unwrap(),
                msg
            );
            assert!(recipient
                .decrypt_and_verify(make(), sender.public_key().unwrap(), b"other".to_vec())
                .is_err());
            for field in 0..7 {
                let mut p = make();
                match field {
                    0 => p.version = 1,
                    1 => p.mlkem_ciphertext[3] ^= 1,
                    2 => p.x25519_ephemeral_pk[0] ^= 1,
                    3 => p.encrypted_payload[0] ^= 1,
                    4 => p.dsa_algorithm = TargetDsaAlgorithm::MlDsa44,
                    5 => p.kem_algorithm = TargetHybridKemAlgorithm::MlKem512X25519,
                    _ => {
                        p.aead_algorithm = if aead == TargetAeadAlgorithm::Aes256Gcm {
                            TargetAeadAlgorithm::XChaCha20Poly1305
                        } else {
                            TargetAeadAlgorithm::Aes256Gcm
                        }
                    }
                };
                assert!(recipient
                    .decrypt_and_verify(p, sender.public_key().unwrap(), b"app".to_vec())
                    .is_err());
            }
            let make = || {
                sender
                    .encrypt_and_sign(
                        msg.clone(),
                        TargetHybridKemAlgorithm::MlKem768X25519,
                        recipient.public_key().unwrap(),
                        recipient.secondary_public_key().unwrap(),
                        aead,
                        b"app".to_vec(),
                    )
                    .unwrap()
            };
            assert_eq!(
                recipient
                    .verify_and_decrypt(make(), sender.public_key().unwrap(), b"app".to_vec())
                    .unwrap(),
                msg
            );
            for field in 0..5 {
                let mut p = make();
                match field {
                    0 => p.version = 1,
                    1 => p.mlkem_ciphertext[3] ^= 1,
                    2 => p.x25519_ephemeral_pk[0] ^= 1,
                    3 => p.encrypted_payload[0] ^= 1,
                    _ => p.signature[0] ^= 1,
                };
                assert!(recipient
                    .verify_and_decrypt(p, sender.public_key().unwrap(), b"app".to_vec())
                    .is_err());
            }
        }
    }
}
#[test]
fn rfc5869_case1() {
    let out = hkdf_derive_with_hash(
        vec![0x0b; 22],
        (0..=12).collect(),
        (0xf0..=0xf9).collect(),
        42,
        TargetHkdfHash::Sha256,
    )
    .unwrap();
    assert_eq!(
        quantum_crypto::api::key_serialization_api::bytes_to_hex(out).unwrap(),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}
#[test]
fn malformed_hex_and_size_bounds() {
    for text in ["a€", "💣", "é00", "0xgg"] {
        assert!(quantum_crypto::api::key_serialization_api::hex_to_bytes(text.into()).is_err());
    }
    assert!(bounded(usize::MAX, MAX_PLAINTEXT).is_err());
    let mut out = vec![];
    append_field(&mut out, b"ab").unwrap();
    assert_eq!(out, vec![0, 0, 0, 2, b'a', b'b']);
}

proptest::proptest! {
 #[test]
 fn streaming_property(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..8192), chunk in 1usize..2048, variant in 0u8..3) {
  use quantum_crypto::core::{aead::AeadAlgorithmVariant as V,streaming::*};
  let v=match variant {0=>V::Aes256Gcm,1=>V::ChaCha20Poly1305,_=>V::XChaCha20Poly1305};
  let encrypted=stream_encrypt(&[0x59;32],&data,v,Some(chunk)).unwrap();
  proptest::prop_assert_eq!(stream_decrypt(&[0x59;32],&encrypted).unwrap(),data);
  let mut bad=encrypted.clone();let end=bad.len()-1;bad[end]^=1;
  proptest::prop_assert!(stream_decrypt(&[0x59;32],&bad).is_err());
 }
 #[test]
 fn parser_never_panics(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)) {
  let _=quantum_crypto::core::streaming::stream_decrypt(&[0;32],&data);
  if let Ok(text)=String::from_utf8(data){let _=quantum_crypto::api::key_serialization_api::hex_to_bytes(text);}
 }
}

#[cfg(target_os = "linux")]
mod openssl_interop {
    use std::os::raw::{c_char, c_int, c_void};

    #[link(name = "crypto")]
    extern "C" {
        fn EVP_CIPHER_CTX_new() -> *mut c_void;
        fn EVP_CIPHER_CTX_free(ctx: *mut c_void);
        fn EVP_get_cipherbyname(name: *const c_char) -> *const c_void;
        fn EVP_DecryptInit_ex(
            ctx: *mut c_void,
            cipher: *const c_void,
            engine: *const c_void,
            key: *const u8,
            iv: *const u8,
        ) -> c_int;
        fn EVP_DecryptUpdate(
            ctx: *mut c_void,
            out: *mut u8,
            outl: *mut c_int,
            input: *const u8,
            inl: c_int,
        ) -> c_int;
        fn EVP_DecryptFinal_ex(
            ctx: *mut c_void,
            outm: *mut u8,
            outl: *mut c_int,
        ) -> c_int;
        fn EVP_CIPHER_CTX_ctrl(
            ctx: *mut c_void,
            type_: c_int,
            arg: c_int,
            ptr: *mut c_void,
        ) -> c_int;
    }

    fn decrypt(
        algorithm: i32,
        key: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        assert!(algorithm == 0 || algorithm == 1);
        assert_eq!(nonce.len(), 12);
        assert!(ciphertext.len() >= 16);
        let name: &[u8] = if algorithm == 0 {
            b"aes-256-gcm\0"
        } else {
            b"chacha20-poly1305\0"
        };
        unsafe {
            let ctx = EVP_CIPHER_CTX_new();
            assert!(!ctx.is_null());
            let cipher = EVP_get_cipherbyname(name.as_ptr() as *const c_char);
            assert!(!cipher.is_null());
            let mut size: c_int = 0;
            assert_eq!(
                EVP_DecryptInit_ex(ctx, cipher, std::ptr::null(), key.as_ptr(), nonce.as_ptr()),
                1
            );
            assert_eq!(
                EVP_DecryptUpdate(ctx, std::ptr::null_mut(), &mut size, aad.as_ptr(), aad.len() as c_int),
                1
            );
            let (body, tag) = ciphertext.split_at(ciphertext.len() - 16);
            let mut output = vec![0u8; body.len() + 16];
            assert_eq!(
                EVP_DecryptUpdate(
                    ctx,
                    output.as_mut_ptr(),
                    &mut size,
                    body.as_ptr(),
                    body.len() as c_int
                ),
                1
            );
            let mut written = size as usize;
            let mut tag_buffer = tag.to_vec();
            assert_eq!(
                EVP_CIPHER_CTX_ctrl(
                    ctx,
                    0x11,
                    16,
                    tag_buffer.as_mut_ptr() as *mut c_void
                ),
                1
            );
            assert_eq!(
                EVP_DecryptFinal_ex(ctx, output.as_mut_ptr().add(written), &mut size),
                1
            );
            written += size as usize;
            EVP_CIPHER_CTX_free(ctx);
            output.truncate(written);
            output
        }
    }

    fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut block = [0u8; 64];
        if key.len() > 64 {
            block[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha256::new();
        inner.update(block.map(|b| b ^ 0x36));
        inner.update(message);
        let inner = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(block.map(|b| b ^ 0x5c));
        outer.update(inner);
        outer.finalize().into()
    }

    fn decode_stream(key: &[u8], wire: &[u8]) -> Vec<u8> {
        assert!(wire.len() >= 65 && wire[0] == 2 && wire[1] <= 1);
        let algorithm = wire[1] as i32;
        let chunk = u32::from_be_bytes(wire[2..6].try_into().unwrap()) as usize;
        let length = u32::from_be_bytes(wire[6..10].try_into().unwrap()) as usize;
        assert!((1..=1_048_576).contains(&chunk) && length <= 64 * 1024 * 1024);
        let count = std::cmp::max(1, length.div_ceil(chunk));
        let header = &wire[..49];
        assert_eq!(wire.len(), 49 + length + count * 16);
        let prk = hmac_sha256(&header[10..42], key);
        let mut mode = Vec::from(&b"Quantum-Crypto/STREAM-BE32/v2/"[..]);
        mode.extend_from_slice(&[algorithm as u8, 1]);
        let derived = hmac_sha256(&prk, &mode);
        let mut output = Vec::new();
        let mut offset = 49;
        for index in 0..count {
            let last = index == count - 1;
            let body = if last {
                length - index * chunk
            } else {
                chunk
            };
            let size = body + 16;
            let mut nonce = Vec::with_capacity(12);
            nonce.extend_from_slice(&header[42..49]);
            nonce.extend_from_slice(&(index as u32).to_be_bytes());
            nonce.push(last as u8);
            output.extend(decrypt(
                algorithm,
                &derived,
                &nonce,
                &wire[offset..offset + size],
                header,
            ));
            offset += size;
        }
        output
    }

    pub fn verify(algorithm: i32, key: &[u8], wire: &[u8], aad: &[u8], expected: &[u8], stream: bool) {
        let actual = if stream {
            decode_stream(key, wire)
        } else {
            decrypt(algorithm, key, &wire[..12], &wire[12..], aad)
        };
        assert_eq!(actual, expected, "independent OpenSSL plaintext mismatch");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn independent_openssl_interoperability() {
    use quantum_crypto::core::{
        aead::{AeadAlgorithmVariant as V, AeadEngine},
        streaming::*,
    };
    for (id, variant) in [(0, V::Aes256Gcm), (1, V::ChaCha20Poly1305)] {
        for message in [vec![], vec![0x21; 257]] {
            let key = vec![0x6b; 32];
            let aad = b"application-context".to_vec();
            for stream in [false, true] {
                let ct = if stream {
                    stream_encrypt(&key, &message, variant, Some(64)).unwrap()
                } else {
                    AeadEngine::new(variant)
                        .encrypt_with_aad(&key, &message, &aad)
                        .unwrap()
                };
                openssl_interop::verify(id, &key, &ct, &aad, &message, stream);
            }
        }
    }
}

#[test]
fn mlkem_input_checks_all_parameter_sets() {
    use quantum_crypto::{api::kem_api::*, core::mlkem_validation::*};
    for (algorithm, k) in [
        (TargetKemAlgorithm::MlKem512, 2),
        (TargetKemAlgorithm::MlKem768, 3),
        (TargetKemAlgorithm::MlKem1024, 4),
    ] {
        let pair = generate_kem_keypair(algorithm).unwrap();
        assert_eq!(
            validate_secret_key(&pair.secret_key, k).unwrap(),
            pair.public_key
        );
        let mut bad_pk = pair.public_key.clone();
        bad_pk[0] = 0xff;
        bad_pk[1] |= 0x0f;
        assert!(kem_encapsulate(algorithm, bad_pk).is_err());
        let ct = kem_encapsulate(algorithm, pair.public_key.clone())
            .unwrap()
            .ciphertext;
        for index in [384 * k, 768 * k + 32] {
            let mut sk = pair.secret_key.clone();
            sk[index] ^= 1;
            assert!(kem_decapsulate(algorithm, ct.clone(), sk).is_err());
        }
    }
}
