# Migrating to 0.1.0

## Dependencies and platform tools

The PQ backends are now `fips203` 0.5.0, `fips204` 0.5.1 and `fips205` 0.5.0.
X25519 uses `x25519-dalek` 3.0.0 with patched `curve25519-dalek` 5.1.0.
Dart requires 3.10+, Flutter 3.38+, Rust 1.100+, and Android compile SDK 36+.
Ship the regenerated Dart bindings and matching native binary together.

## Keys and signatures

ML-KEM expanded keys retain the FIPS 203 encoding. ML-DSA expanded keys retain
the FIPS 204 encoding. The committed reference vectors test ML-KEM decoding
and ML-DSA verification across the backend change; validate imported key pairs
before replacing an existing deployment.

ML-DSA `sign` now returns a detached signature, with lengths 2420, 3309 or
4627 bytes for ML-DSA-44, -65 or -87. Earlier output was
`detached_signature || original_message`. For known legacy records, verify the
original record using the previous version, check the appended message, and
extract exactly the parameter set's signature prefix. The current verifier
accepts only detached signatures. It never detects legacy formats by length
and silently retries them.

SLH-DSA now implements final FIPS 205, replacing the previous SPHINCS+ backend.
Reissue signatures using the new backend and publish the corresponding public
keys. Equal byte lengths do not establish compatibility between SPHINCS+ and
final SLH-DSA. Keep a separate legacy verification tool for archived SPHINCS+
records that must remain verifiable.

The historical native enum names `sphincsSha2128F`, `sphincsSha2192F` and
`sphincsSha2256F` remain source-compatible aliases for the final SHA2-f schemes.
Prefer `generateSlhDsa(algorithm: ...)` when choosing these algorithms. Native
handles cannot be persisted or moved across application restarts.

## Message packages

New Sign-then-Encrypt and Encrypt-then-Sign packages have `version=3` and a
`Quantum-Crypto/Message/v3` transcript domain. Versions 1 and 2 are rejected.
Decrypt/verify existing v2 records with the previous version in a separate
migration tool, then protect the plaintext as v3. Changing only the version
field cannot migrate a package because the authenticated context also changed.

STREAM remains v2. Hybrid KEM remains v2, retaining the ciphertext prefix,
public-key binding and HKDF transcript. STREAM-v1 remains rejected.

## Added capabilities

All existing signature calls still use randomized signing and an empty context.
`SignatureOptions` adds a context of 0–255 bytes and deterministic signing.
Verification must receive the same context.

`signPrehashed` / `verifyPrehashed` take a digest already computed with the
specified `HashAlgorithm`. Do not pass a message in place of its digest. These
are the standard HashML-DSA/HashSLH-DSA variants; they are separate from ordinary
signatures on digest bytes and from the application's messaging transcript hash.

Canonical `generateKeyPairFromSeed` uses exact algorithm seeds. Native
`deriveKeyPair` instead derives those seeds from a native master-seed handle
using HKDF-SHA256, salt `Quantum-Crypto/PQC-KeyGen/v1/extract`, and info
`Quantum-Crypto/PQC-KeyGen/v1 || field(algorithm_name) || field(context) || index:u32be`.
`field(x)` is `length:u32be || x`; algorithm names are the canonical metadata
names, not enum ordinals. Context must be nonempty and at most 1 MiB. This
new domain does not change any earlier seed or native AEAD derivation output.
