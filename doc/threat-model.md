# Threat model and operational contract  0.1.0

## Trust boundaries

Inputs may contain malformed encodings, public keys, ciphertext, signatures or
metadata. Attackers may modify, truncate, reorder, append or replay packages.
Dart owns application inputs; FFI transfers owned buffers to Rust. Rust enforces
algorithm sizes, operation limits, key usage/export policies and disposal state.
Applications bound ingress before FFI, authenticate public keys and implement
identity, replay/session policies and request-rate limits.

## Cryptographic behavior

AEAD authenticates ciphertext and application AAD. STREAM-v2 authenticates its
header, ordering, empty input and finalization before returning plaintext.
Hybrid-v2 rejects non-contributory X25519 inputs, binds both recipient keys and
KEM outputs, and derives a 32-byte shared secret with HKDF-SHA256. Raw ML-KEM
uses implicit rejection; applications confirm derived keys with authenticated
operations. Message-v3 binds algorithms, keys, KEM outputs, composition and AAD.

Signatures use final FIPS 204/205 encodings, detached signatures, explicit
contexts of at most 255 bytes, and randomized signing by default. Deterministic
signing uses each standard's deterministic mode. Prehash APIs authenticate the
selected digest identifier and require the complete fixed-length digest; they
are distinct from ordinary signing of digest bytes. Choose digest collision
strength appropriate to the parameter set.

Random key generation, randomized signatures, encapsulation and AEAD nonces use
OS randomness; reported RNG failures propagate as errors. Canonical seed-based
key generation reproduces exact algorithm keys. Native child derivation binds
algorithm name, application context and index in a separately versioned HKDF
domain. A seed compromise exposes every key derived from that seed. Seed inputs
must have cryptographic entropy; HKDF is not a password-hardening function.

Static recipient keys do not provide forward secrecy after their compromise.
The library does not implement ratchets, post-compromise recovery or identity
infrastructure. Hybrid/message composition details are published in the
[protocol specification](protocols-v2.md); review evidence and certification
status are in the [verification record](security-verification.md).

## Native key lifecycle and memory

Generated native private keys stay in Rust unless explicitly created/imported
as exportable and then exported. A non-exportable parent cannot derive an
exportable child. Child keys have independent lifetimes. Usage restrictions
cover ordinary signatures, prehash signatures, decapsulation, derivation and
AEAD. Import checks key decoding, a signing self-check and supplied public-key binding; signing
public keys can also be recovered from the private key.

Handles share synchronized secret storage: disposal waits for active operations,
clears project-owned secret buffers and invalidates aliases. Explicit disposal
is the primary lifecycle control; bridge finalization is a backup. Native handles
are process-local rather than persistent or hardware-backed keys.

Backend secret types and owned temporary seed/secret arrays use zeroization.
This does not erase Dart import/export copies, all intermediate cryptographic
state, compiler spills, allocator history, swap or crash dumps. Read-only Dart
snapshots protect against mutation, not memory inspection. A compromised process
or OS is outside this boundary. Dependency timing properties require suitable
compiler/target configurations; release Rust builds are used for measurements.

## Resource and nonce budgets

Public operations bound plaintext/hash/decoded encoding inputs to 64 MiB,
application AAD to 1 MiB, signature context to 255 bytes, stream chunks to 1 MiB,
and encoded streams to 66 MiB. Hex and Base64 text have corresponding encoding
bounds. Internal AEAD permits 66 MiB plaintext for signed-message framing.
Seed and key APIs additionally enforce exact per-algorithm lengths.

FFI may allocate an input before Rust validation. Parallel calls multiply memory
usage and can require several simultaneous buffers. Allocation errors are
reported where recoverable; OOM aborts, signals and native crashes terminate the
process. Applications set concurrency and workload budgets for their environment.

There is no persistent AEAD key-usage counter. For 96-bit random nonces, use at
most 2^16 encryptions per key across its copies as a conservative collision
budget (approximately 2^-65 collision probability). Message volumes and failed
verification attempts also affect authentication budgets. XChaCha20-Poly1305
provides a larger random-nonce space; rotate keys according to application policy.
