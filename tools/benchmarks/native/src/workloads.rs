use crate::Case;
use quantum_crypto::{
    api::{
        aead_api::TargetAeadAlgorithm, dsa_api::TargetDsaAlgorithm,
        hybrid_kem_api::TargetHybridKemAlgorithm, kdf_api::*, native_keys_api::*,
        secure_messaging_api::*,
    },
    core::{
        aead::{AeadAlgorithmVariant, AeadEngine},
        hash::{digest, HashAlgorithm},
        hybrid_kem::{
            HybridEncapsulationData, HybridKemEngine, HybridKemVariant, HybridKeyPairData,
        },
        seed_keygen::SeedKeyDerivation,
        signatures::*,
        slhdsa::{SlhDsaStrategy, SlhDsaVariant},
        streaming,
        traits::*,
    },
    factory::{
        dsa_factory::{DsaAlgorithm, DsaFactory},
        kem_factory::{KemAlgorithm, KemFactory},
    },
};
use std::sync::Arc;

pub enum Outcome {
    Bytes(Vec<u8>),
    Pair(Vec<u8>, Vec<u8>),
    Verified(bool),
    Kem(KeyPair),
    Sig(DsaKeyPair),
    Enc(EncapsulationResult),
    Hybrid(HybridKeyPairData),
    HybridEnc(HybridEncapsulationData),
    Native(NativeKey),
    StE(SecurePackageDto),
    EtS(EncryptThenSignPackageDto),
}
impl Outcome {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Bytes(v) => v,
            _ => panic!("Unexpected output type"),
        }
    }
}
pub struct Workload {
    pub run: Box<dyn FnMut() -> Result<Outcome, String>>,
    pub check: Box<dyn Fn(&Outcome) -> Result<(), String>>,
    pub signature_bytes: usize,
}
fn good(value: bool) -> Result<(), String> {
    if value {
        Ok(())
    } else {
        Err("Benchmark output validation failed".into())
    }
}
fn plain(size: usize) -> Vec<u8> {
    (0..size).map(|i| ((i * 131 + 17) % 256) as u8).collect()
}
fn bytes_check(expected: Vec<u8>) -> Box<dyn Fn(&Outcome) -> Result<(), String>> {
    Box::new(move |o| good(o.bytes() == expected))
}
fn pair_check(o: &Outcome) -> Result<(), String> {
    match o {
        Outcome::Pair(a, b) => good(a == b),
        _ => Err("Unexpected result".into()),
    }
}
fn verified(o: &Outcome) -> Result<(), String> {
    match o {
        Outcome::Verified(v) => good(*v),
        _ => Err("Unexpected result".into()),
    }
}
fn workload(
    run: impl FnMut() -> Result<Outcome, String> + 'static,
    check: impl Fn(&Outcome) -> Result<(), String> + 'static,
) -> Workload {
    Workload {
        run: Box::new(run),
        check: Box::new(check),
        signature_bytes: 0,
    }
}
fn kem(name: &str) -> Result<Arc<dyn SeededKemStrategy>, String> {
    Ok(Arc::from(KemFactory::create_strategy(match name {
        "ML-KEM-512" => KemAlgorithm::MlKem512,
        "ML-KEM-768" => KemAlgorithm::MlKem768,
        "ML-KEM-1024" => KemAlgorithm::MlKem1024,
        _ => return Err(format!("Unknown KEM {name}")),
    })))
}
fn signature(name: &str) -> Result<Arc<dyn SignatureStrategy>, String> {
    let ml = match name {
        "ML-DSA-44" => Some(DsaAlgorithm::MlDsa44),
        "ML-DSA-65" => Some(DsaAlgorithm::MlDsa65),
        "ML-DSA-87" => Some(DsaAlgorithm::MlDsa87),
        _ => None,
    };
    if let Some(ml) = ml {
        return Ok(Arc::from(DsaFactory::create_strategy(ml)));
    }
    use SlhDsaVariant::*;
    let variant = match name {
        "SLH-DSA-SHA2-128f" => Sha2_128f,
        "SLH-DSA-SHA2-128s" => Sha2_128s,
        "SLH-DSA-SHA2-192f" => Sha2_192f,
        "SLH-DSA-SHA2-192s" => Sha2_192s,
        "SLH-DSA-SHA2-256f" => Sha2_256f,
        "SLH-DSA-SHA2-256s" => Sha2_256s,
        "SLH-DSA-SHAKE-128f" => Shake128f,
        "SLH-DSA-SHAKE-128s" => Shake128s,
        "SLH-DSA-SHAKE-192f" => Shake192f,
        "SLH-DSA-SHAKE-192s" => Shake192s,
        "SLH-DSA-SHAKE-256f" => Shake256f,
        "SLH-DSA-SHAKE-256s" => Shake256s,
        _ => return Err(format!("Unknown signature {name}")),
    };
    Ok(Arc::new(SlhDsaStrategy::new(variant)))
}
fn hybrid(name: &str) -> Result<HybridKemEngine, String> {
    Ok(HybridKemEngine::new(match name {
        "ML-KEM-512+X25519" => HybridKemVariant::MlKem512X25519,
        "ML-KEM-768+X25519" => HybridKemVariant::MlKem768X25519,
        "ML-KEM-1024+X25519" => HybridKemVariant::MlKem1024X25519,
        _ => return Err("Unknown hybrid".into()),
    }))
}
fn aead(name: &str) -> Result<AeadAlgorithmVariant, String> {
    match name {
        "AES-256-GCM" => Ok(AeadAlgorithmVariant::Aes256Gcm),
        "ChaCha20-Poly1305" => Ok(AeadAlgorithmVariant::ChaCha20Poly1305),
        "XChaCha20-Poly1305" => Ok(AeadAlgorithmVariant::XChaCha20Poly1305),
        _ => Err("Unknown AEAD".into()),
    }
}
fn hash(name: &str) -> Result<HashAlgorithm, String> {
    use HashAlgorithm::*;
    Ok(match name {
        "SHA-224" => Sha224,
        "SHA-256" => Sha256,
        "SHA-384" => Sha384,
        "SHA-512" => Sha512,
        "SHA-512/224" => Sha512_224,
        "SHA-512/256" => Sha512_256,
        "SHA3-224" => Sha3_224,
        "SHA3-256" => Sha3_256,
        "SHA3-384" => Sha3_384,
        "SHA3-512" => Sha3_512,
        "SHAKE128" => Shake128,
        "SHAKE256" => Shake256,
        _ => return Err("Unknown hash".into()),
    })
}
fn native_algorithm(name: &str) -> Result<NativeKeyAlgorithm, String> {
    match name {
        "ML-DSA-65" => Ok(NativeKeyAlgorithm::MlDsa65),
        "ML-KEM-768" => Ok(NativeKeyAlgorithm::MlKem768),
        "SLH-DSA-SHAKE-128f" => Ok(NativeKeyAlgorithm::SlhDsaShake128f),
        "AES-256-GCM" => Ok(NativeKeyAlgorithm::Aes256Gcm),
        "ChaCha20-Poly1305" => Ok(NativeKeyAlgorithm::ChaCha20Poly1305),
        "XChaCha20-Poly1305" => Ok(NativeKeyAlgorithm::XChaCha20Poly1305),
        _ => Err("Unknown native algorithm".into()),
    }
}

pub fn prepare(c: &Case) -> Result<Workload, String> {
    match c.family.as_str() {
        "kem" => kem_case(c),
        "signature" => signature_case(c),
        "hybrid" => hybrid_case(c),
        "aead" | "stream" => cipher_case(c),
        "hash" => {
            let h = hash(&c.algorithm)?;
            let input = plain(c.size);
            let expected = digest(h, &input);
            Ok(workload(
                move || Ok(Outcome::Bytes(digest(h, &input))),
                bytes_check(expected),
            ))
        }
        "hkdf" => {
            let h = match c.algorithm.as_str() {
                "HKDF-SHA256" => TargetHkdfHash::Sha256,
                "HKDF-SHA384" => TargetHkdfHash::Sha384,
                "HKDF-SHA512" => TargetHkdfHash::Sha512,
                _ => return Err("Unknown HKDF".into()),
            };
            Ok(workload(
                move || {
                    Ok(Outcome::Bytes(hkdf_derive_with_hash(
                        vec![0x52; 32],
                        vec![0x53; 32],
                        vec![0x49; 32],
                        32,
                        h,
                    )?))
                },
                |o| good(o.bytes().len() == 32),
            ))
        }
        "messaging" => message_case(c),
        "native" => native_case(c),
        "seed" => seed_case(c),
        _ => Err(format!("Unknown case family {}", c.family)),
    }
}
fn kem_case(c: &Case) -> Result<Workload, String> {
    let engine = kem(&c.algorithm)?;
    let pair = Arc::new(engine.generate_keypair()?);
    let enc = engine.encapsulate(&pair.public_key)?;
    let (e, p) = (engine.clone(), pair.clone());
    Ok(match c.operation.as_str() {
        "KeyGen" | "SeededKeyGen" => {
            let seeded = c.operation == "SeededKeyGen";
            let checker = engine.clone();
            workload(
                move || {
                    Ok(Outcome::Kem(if seeded {
                        e.generate_from_seed(&[0x35; 64])?
                    } else {
                        e.generate_keypair()?
                    }))
                },
                move |o| {
                    if let Outcome::Kem(k) = o {
                        let enc = checker.encapsulate(&k.public_key)?;
                        good(
                            checker.decapsulate(&enc.ciphertext, &k.secret_key.bytes)?
                                == enc.shared_secret,
                        )
                    } else {
                        Err("Unexpected key result".into())
                    }
                },
            )
        }
        "Encapsulate" => workload(
            move || Ok(Outcome::Enc(e.encapsulate(&p.public_key)?)),
            move |o| {
                if let Outcome::Enc(enc) = o {
                    good(
                        engine.decapsulate(&enc.ciphertext, &pair.secret_key.bytes)?
                            == enc.shared_secret,
                    )
                } else {
                    Err("Unexpected encapsulation".into())
                }
            },
        ),
        "Decapsulate" => workload(
            move || {
                Ok(Outcome::Bytes(
                    e.decapsulate(&enc.ciphertext, &p.secret_key.bytes)?,
                ))
            },
            bytes_check(enc.shared_secret),
        ),
        "Roundtrip" => workload(
            move || {
                let k = e.generate_keypair()?;
                let enc = e.encapsulate(&k.public_key)?;
                Ok(Outcome::Pair(
                    e.decapsulate(&enc.ciphertext, &k.secret_key.bytes)?,
                    enc.shared_secret,
                ))
            },
            pair_check,
        ),
        _ => return Err("Unknown KEM operation".into()),
    })
}
fn signature_case(c: &Case) -> Result<Workload, String> {
    let engine = signature(&c.algorithm)?;
    let pair = Arc::new(engine.generate_keypair()?);
    let input = plain(c.size);
    let context = if matches!(
        c.operation.as_str(),
        "SignDeterministic" | "SignPrehashed" | "VerifyPrehashed"
    ) {
        vec![0x43; 32]
    } else {
        vec![]
    };
    let randomness = if c.operation == "SignDeterministic" {
        SignatureRandomness::Deterministic
    } else {
        SignatureRandomness::Randomized
    };
    let prehashed = c.operation.ends_with("Prehashed");
    let message = if prehashed {
        digest(HashAlgorithm::Sha512, &input)
    } else {
        input
    };
    let sig = if !matches!(c.operation.as_str(), "Verify" | "VerifyPrehashed") {
        vec![]
    } else if prehashed {
        engine.sign_prehashed(
            &message,
            HashAlgorithm::Sha512,
            &pair.secret_key.bytes,
            SignatureOptions {
                context: &context,
                randomness,
            },
        )?
    } else {
        engine.sign_with_options(
            &message,
            &pair.secret_key.bytes,
            SignatureOptions {
                context: &context,
                randomness,
            },
        )?
    };
    let (e, p, m, ctx) = (
        engine.clone(),
        pair.clone(),
        message.clone(),
        context.clone(),
    );
    let mut result = match c.operation.as_str() {
        "KeyGen" | "SeededKeyGen" => {
            let seeded = c.operation == "SeededKeyGen";
            let size = engine.metadata().seed_len;
            workload(
                move || {
                    Ok(Outcome::Sig(if seeded {
                        e.generate_from_seed(&vec![0x35; size])?
                    } else {
                        e.generate_keypair()?
                    }))
                },
                move |o| {
                    if let Outcome::Sig(k) = o {
                        let s = engine.sign(b"control", &k.secret_key.bytes)?;
                        good(engine.verify(b"control", &s, &k.public_key)?)
                    } else {
                        Err("Unexpected signature key".into())
                    }
                },
            )
        }
        "Sign" | "SignDeterministic" | "SignPrehashed" => workload(
            move || {
                Ok(Outcome::Bytes(if prehashed {
                    e.sign_prehashed(
                        &m,
                        HashAlgorithm::Sha512,
                        &p.secret_key.bytes,
                        SignatureOptions {
                            context: &ctx,
                            randomness,
                        },
                    )?
                } else {
                    e.sign_with_options(
                        &m,
                        &p.secret_key.bytes,
                        SignatureOptions {
                            context: &ctx,
                            randomness,
                        },
                    )?
                }))
            },
            move |o| {
                good(if prehashed {
                    engine.verify_prehashed(
                        &message,
                        HashAlgorithm::Sha512,
                        o.bytes(),
                        &pair.public_key,
                        &context,
                    )?
                } else {
                    engine.verify_with_context(&message, o.bytes(), &pair.public_key, &context)?
                })
            },
        ),
        "Verify" | "VerifyPrehashed" => workload(
            move || {
                Ok(Outcome::Verified(if prehashed {
                    e.verify_prehashed(&m, HashAlgorithm::Sha512, &sig, &p.public_key, &ctx)?
                } else {
                    e.verify_with_context(&m, &sig, &p.public_key, &ctx)?
                }))
            },
            verified,
        ),
        "Roundtrip" => workload(
            move || {
                let k = e.generate_keypair()?;
                let s = e.sign(&m, &k.secret_key.bytes)?;
                Ok(Outcome::Verified(e.verify(&m, &s, &k.public_key)?))
            },
            verified,
        ),
        _ => return Err("Unknown signature operation".into()),
    };
    result.signature_bytes = signature(&c.algorithm)?.metadata().signature_len;
    Ok(result)
}
fn hybrid_case(c: &Case) -> Result<Workload, String> {
    let e = Arc::new(hybrid(&c.algorithm)?);
    let pair = Arc::new(e.generate_keypair()?);
    let enc = e.encapsulate(&pair.mlkem_public_key, &pair.x25519_public_key)?;
    let (engine, p) = (e.clone(), pair.clone());
    Ok(match c.operation.as_str() {
        "KeyGen" => workload(
            move || Ok(Outcome::Hybrid(engine.generate_keypair()?)),
            move |o| {
                if let Outcome::Hybrid(k) = o {
                    let enc = e.encapsulate(&k.mlkem_public_key, &k.x25519_public_key)?;
                    good(
                        e.decapsulate(
                            &enc.mlkem_ciphertext,
                            &enc.x25519_ephemeral_pk,
                            &k.mlkem_secret_key,
                            &k.x25519_secret_key,
                            &k.mlkem_public_key,
                            &k.x25519_public_key,
                        )? == enc.shared_secret,
                    )
                } else {
                    Err("Unexpected hybrid key".into())
                }
            },
        ),
        "Encapsulate" => workload(
            move || {
                Ok(Outcome::HybridEnc(
                    engine.encapsulate(&p.mlkem_public_key, &p.x25519_public_key)?,
                ))
            },
            move |o| {
                if let Outcome::HybridEnc(enc) = o {
                    good(
                        e.decapsulate(
                            &enc.mlkem_ciphertext,
                            &enc.x25519_ephemeral_pk,
                            &pair.mlkem_secret_key,
                            &pair.x25519_secret_key,
                            &pair.mlkem_public_key,
                            &pair.x25519_public_key,
                        )? == enc.shared_secret,
                    )
                } else {
                    Err("Unexpected hybrid encapsulation".into())
                }
            },
        ),
        "Decapsulate" => workload(
            move || {
                Ok(Outcome::Bytes(engine.decapsulate(
                    &enc.mlkem_ciphertext,
                    &enc.x25519_ephemeral_pk,
                    &p.mlkem_secret_key,
                    &p.x25519_secret_key,
                    &p.mlkem_public_key,
                    &p.x25519_public_key,
                )?))
            },
            bytes_check(enc.shared_secret),
        ),
        "Roundtrip" => workload(
            move || {
                let k = engine.generate_keypair()?;
                let enc = engine.encapsulate(&k.mlkem_public_key, &k.x25519_public_key)?;
                Ok(Outcome::Pair(
                    engine.decapsulate(
                        &enc.mlkem_ciphertext,
                        &enc.x25519_ephemeral_pk,
                        &k.mlkem_secret_key,
                        &k.x25519_secret_key,
                        &k.mlkem_public_key,
                        &k.x25519_public_key,
                    )?,
                    enc.shared_secret,
                ))
            },
            pair_check,
        ),
        _ => return Err("Unknown hybrid operation".into()),
    })
}
fn cipher_case(c: &Case) -> Result<Workload, String> {
    let variant = aead(&c.algorithm)?;
    let e = AeadEngine::new(variant);
    let key = SeedKeyDerivation::generate_seed()?;
    let input = plain(c.size);
    let stream = c.family == "stream";
    let chunk = c.chunk;
    let wire = if stream {
        streaming::stream_encrypt(&key, &input, variant, Some(chunk))?
    } else {
        e.encrypt_with_aad(&key, &input, &[0x43; 32])?
    };
    if c.operation == "Encrypt" {
        let k = key.clone();
        let pt = input.clone();
        Ok(workload(
            move || {
                Ok(Outcome::Bytes(if stream {
                    streaming::stream_encrypt(&k, &pt, variant, Some(chunk))?
                } else {
                    e.encrypt_with_aad(&k, &pt, &[0x43; 32])?
                }))
            },
            move |o| {
                good(
                    if stream {
                        streaming::stream_decrypt(&key, o.bytes())?
                    } else {
                        AeadEngine::new(variant).decrypt_with_aad(&key, o.bytes(), &[0x43; 32])?
                    } == input,
                )
            },
        ))
    } else if c.operation == "Decrypt" {
        Ok(workload(
            move || {
                Ok(Outcome::Bytes(if stream {
                    streaming::stream_decrypt(&key, &wire)?
                } else {
                    e.decrypt_with_aad(&key, &wire, &[0x43; 32])?
                }))
            },
            bytes_check(input),
        ))
    } else {
        Err("Unknown cipher operation".into())
    }
}
fn seed_case(c: &Case) -> Result<Workload, String> {
    match c.operation.as_str() {
        "Generate" => Ok(workload(
            || Ok(Outcome::Bytes(SeedKeyDerivation::generate_seed()?)),
            |o| good(o.bytes().len() == 32),
        )),
        "DeriveBytes" => Ok(workload(
            || {
                Ok(Outcome::Bytes(SeedKeyDerivation::derive(
                    &[0x35; 32],
                    "research-benchmark",
                    0,
                    32,
                )?))
            },
            |o| good(o.bytes().len() == 32),
        )),
        "DeriveKeyPair" => {
            let master = import_native_key(
                NativeKeyAlgorithm::Seed,
                vec![0x35; 32],
                vec![],
                vec![],
                vec![],
                false,
                None,
            )?;
            let algorithm = native_algorithm(&c.algorithm)?;
            Ok(workload(
                move || {
                    Ok(Outcome::Native(master.derive_key_pair(
                        algorithm,
                        vec![0x43; 32],
                        0,
                        false,
                        None,
                    )?))
                },
                |o| {
                    if let Outcome::Native(k) = o {
                        good(!k.public_key()?.is_empty())
                    } else {
                        Err("Unexpected native key".into())
                    }
                },
            ))
        }
        _ => Err("Unknown seed operation".into()),
    }
}
fn native_case(c: &Case) -> Result<Workload, String> {
    let algorithm = native_algorithm(&c.algorithm)?;
    let key = Arc::new(generate_native_key(algorithm, false, None)?);
    let input = plain(c.size);
    match c.operation.as_str() {
        "Sign" | "SignDeterministic" | "SignPrehashed" => {
            let public = key.public_key()?;
            let prehash = c.operation == "SignPrehashed";
            let randomness = if c.operation == "SignDeterministic" {
                quantum_crypto::api::signature_api::TargetSignatureRandomness::Deterministic
            } else {
                quantum_crypto::api::signature_api::TargetSignatureRandomness::Randomized
            };
            let context = if c.operation == "Sign" {
                vec![]
            } else {
                vec![0x43; 32]
            };
            let msg = if prehash {
                digest(HashAlgorithm::Sha512, &input)
            } else {
                input
            };
            let (m, ctx) = (msg.clone(), context.clone());
            let verifier = signature(&c.algorithm)?;
            let mut work = workload(
                move || {
                    Ok(Outcome::Bytes(if prehash {
                        key.sign_prehashed(
                            m.clone(),
                            quantum_crypto::api::hash_api::TargetHashAlgorithm::Sha512,
                            ctx.clone(),
                            randomness,
                        )?
                    } else {
                        key.sign_with_options(m.clone(), ctx.clone(), randomness)?
                    }))
                },
                move |o| {
                    good(if prehash {
                        verifier.verify_prehashed(
                            &msg,
                            HashAlgorithm::Sha512,
                            o.bytes(),
                            &public,
                            &context,
                        )?
                    } else {
                        verifier.verify_with_context(&msg, o.bytes(), &public, &context)?
                    })
                },
            );
            work.signature_bytes = signature(&c.algorithm)?.metadata().signature_len;
            Ok(work)
        }
        "Encrypt" | "Decrypt" => {
            let aad = vec![0x43; 32];
            let wire = key.encrypt(input.clone(), aad.clone())?;
            if c.operation == "Encrypt" {
                let (k, pt, a) = (key.clone(), input.clone(), aad.clone());
                Ok(workload(
                    move || Ok(Outcome::Bytes(k.encrypt(pt.clone(), a.clone())?)),
                    move |o| good(key.decrypt(o.bytes().to_vec(), aad.clone())? == input),
                ))
            } else {
                Ok(workload(
                    move || Ok(Outcome::Bytes(key.decrypt(wire.clone(), aad.clone())?)),
                    bytes_check(input),
                ))
            }
        }
        _ => Err("Unknown native operation".into()),
    }
}
fn message_case(c: &Case) -> Result<Workload, String> {
    let sender = Arc::new(DsaFactory::create_strategy(DsaAlgorithm::MlDsa65).generate_keypair()?);
    let recipient =
        Arc::new(HybridKemEngine::new(HybridKemVariant::MlKem768X25519).generate_keypair()?);
    let input = plain(c.size);
    let aad = vec![0x43; 32];
    let (s, k, msg, a) = (
        sender.clone(),
        recipient.clone(),
        input.clone(),
        aad.clone(),
    );
    let ste = c.algorithm == "Sign-then-Encrypt-v3";
    if c.operation == "Protect" {
        Ok(workload(
            move || {
                if ste {
                    Ok(Outcome::StE(sign_then_encrypt(
                        TargetDsaAlgorithm::MlDsa65,
                        TargetHybridKemAlgorithm::MlKem768X25519,
                        TargetAeadAlgorithm::XChaCha20Poly1305,
                        msg.clone(),
                        s.secret_key.bytes.clone(),
                        s.public_key.clone(),
                        k.mlkem_public_key.clone(),
                        k.x25519_public_key.clone(),
                        a.clone(),
                    )?))
                } else {
                    Ok(Outcome::EtS(encrypt_then_sign(
                        TargetDsaAlgorithm::MlDsa65,
                        TargetHybridKemAlgorithm::MlKem768X25519,
                        TargetAeadAlgorithm::XChaCha20Poly1305,
                        msg.clone(),
                        s.secret_key.bytes.clone(),
                        s.public_key.clone(),
                        k.mlkem_public_key.clone(),
                        k.x25519_public_key.clone(),
                        a.clone(),
                    )?))
                }
            },
            move |o| good(open_message(o, &sender, &recipient, &aad)? == input),
        ))
    } else if c.operation == "Open" {
        let package = if ste {
            Outcome::StE(sign_then_encrypt(
                TargetDsaAlgorithm::MlDsa65,
                TargetHybridKemAlgorithm::MlKem768X25519,
                TargetAeadAlgorithm::XChaCha20Poly1305,
                msg,
                s.secret_key.bytes.clone(),
                s.public_key.clone(),
                k.mlkem_public_key.clone(),
                k.x25519_public_key.clone(),
                a,
            )?)
        } else {
            Outcome::EtS(encrypt_then_sign(
                TargetDsaAlgorithm::MlDsa65,
                TargetHybridKemAlgorithm::MlKem768X25519,
                TargetAeadAlgorithm::XChaCha20Poly1305,
                msg,
                s.secret_key.bytes.clone(),
                s.public_key.clone(),
                k.mlkem_public_key.clone(),
                k.x25519_public_key.clone(),
                a,
            )?)
        };
        Ok(workload(
            move || {
                Ok(Outcome::Bytes(open_message(
                    &package, &sender, &recipient, &aad,
                )?))
            },
            bytes_check(input),
        ))
    } else {
        Err("Unknown message operation".into())
    }
}
fn open_message(
    p: &Outcome,
    s: &DsaKeyPair,
    k: &HybridKeyPairData,
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    match p {
        Outcome::StE(p) => decrypt_then_verify(
            p.version,
            p.mlkem_ciphertext.clone(),
            p.x25519_ephemeral_pk.clone(),
            p.encrypted_payload.clone(),
            p.dsa_algorithm,
            p.kem_algorithm,
            p.aead_algorithm,
            k.mlkem_secret_key.clone(),
            k.x25519_secret_key.clone(),
            k.mlkem_public_key.clone(),
            k.x25519_public_key.clone(),
            s.public_key.clone(),
            aad.to_vec(),
        ),
        Outcome::EtS(p) => verify_then_decrypt(
            p.version,
            p.mlkem_ciphertext.clone(),
            p.x25519_ephemeral_pk.clone(),
            p.encrypted_payload.clone(),
            p.signature.clone(),
            p.dsa_algorithm,
            p.kem_algorithm,
            p.aead_algorithm,
            k.mlkem_secret_key.clone(),
            k.x25519_secret_key.clone(),
            k.mlkem_public_key.clone(),
            k.x25519_public_key.clone(),
            s.public_key.clone(),
            aad.to_vec(),
        ),
        _ => Err("Unexpected package".into()),
    }
}
